"""FastAPI ingestion gateway for AegisStream."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import random
import time
import uuid
from contextlib import asynccontextmanager
from typing import Any

import asyncpg
import grpc
import httpx
import redis.asyncio as aioredis
from aiokafka import AIOKafkaProducer
from aiokafka.errors import KafkaError
from cachetools import TTLCache
from fastapi import FastAPI, HTTPException, Query, Request, Response, status
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest
from pydantic import BaseModel, Field

from shared.observability import configure_logging, setup_telemetry
from shared.proto import threat_intel_pb2, threat_intel_pb2_grpc

logger = configure_logging("ingestion-api", os.getenv("LOG_LEVEL", "INFO"))

EVENTS_INGESTED = Counter(
    "aegis_events_ingested_total", "Total events accepted", ["status"]
)
BLOCKLIST_HITS = Counter(
    "aegis_blocklist_hits_total", "Blocked requests by cache layer", ["layer"]
)
INGEST_LATENCY = Histogram(
    "aegis_ingest_latency_seconds", "Ingestion endpoint latency"
)

HIGH_RISK_PREFIXES = ("/login", "/admin", "/api/auth")
INVALIDATE_CHANNEL = "aegis:cache:invalidate"


class SecurityEvent(BaseModel):
    event_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    source_ip: str | None = None
    endpoint: str
    method: str = "GET"
    status_code: int = 200
    user_agent: str = ""
    payload_snippet: str = ""
    timestamp: float = Field(default_factory=time.time)


class BatchEventRequest(BaseModel):
    events: list[SecurityEvent] = Field(..., min_length=1, max_length=500)


class CopilotAskRequest(BaseModel):
    question: str = Field(..., min_length=1, max_length=1000)


class CircuitBreaker:
    """Simple async circuit breaker for gRPC threat-intel calls."""

    def __init__(self, failure_threshold: int = 5, recovery_timeout: float = 15.0) -> None:
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self._failures = 0
        self._opened_at: float | None = None

    def is_open(self) -> bool:
        if self._opened_at is None:
            return False
        if time.monotonic() - self._opened_at >= self.recovery_timeout:
            self._opened_at = None
            self._failures = 0
            return False
        return True

    def record_success(self) -> None:
        self._failures = 0
        self._opened_at = None

    def record_failure(self) -> None:
        self._failures += 1
        if self._failures >= self.failure_threshold:
            self._opened_at = time.monotonic()


def _parse_cidrs(env_val: str) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    nets = []
    for item in env_val.split(","):
        item = item.strip()
        if item:
            nets.append(ipaddress.ip_network(item, strict=False))
    return nets


def _ip_in_nets(
    ip_str: str, nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network]
) -> bool:
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in nets)
    except ValueError:
        return False


def extract_source_ip(
    request: Request,
    trusted_proxies: list[ipaddress.IPv4Network | ipaddress.IPv6Network],
    explicit_ip: str | None = None,
) -> str:
    """Extract client IP, honoring explicit_ip or X-Forwarded-For only from trusted proxy CIDRs."""
    peer_ip = request.client.host if request.client else "127.0.0.1"
    if _ip_in_nets(peer_ip, trusted_proxies):
        if explicit_ip:
            return explicit_ip
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
    return peer_ip


class AppState:
    l1_cache: TTLCache[str, bool] = TTLCache(maxsize=100_000, ttl=5)
    redis: aioredis.Redis
    kafka: AIOKafkaProducer
    pg_pool: asyncpg.Pool | None = None
    grpc_channel: grpc.aio.Channel
    grpc_stub: threat_intel_pb2_grpc.RiskScorerStub
    breaker: CircuitBreaker = CircuitBreaker()
    trusted_proxies: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    allowlist: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    pubsub_task: asyncio.Task[None] | None = None
    kafka_topic: str = "raw-security-events"
    grpc_timeout_sec: float = 0.01


state = AppState()


async def _listen_invalidations() -> None:
    """Subscribe to Redis Pub/Sub to evict newly blocked IPs from L1 immediately."""
    backoff = 1.0
    while True:
        pubsub = state.redis.pubsub()
        try:
            await pubsub.subscribe(INVALIDATE_CHANNEL)
            backoff = 1.0
            async for msg in pubsub.listen():
                if msg.get("type") == "message":
                    ip = msg.get("data")
                    if isinstance(ip, bytes):
                        ip = ip.decode("utf-8", errors="ignore")
                    if ip:
                        state.l1_cache[ip] = True
        except asyncio.CancelledError:
            await pubsub.unsubscribe(INVALIDATE_CHANNEL)
            raise
        except Exception:
            logger.exception("Redis Pub/Sub listener error; reconnecting in %.1fs", backoff)
            await asyncio.sleep(backoff)
            backoff = min(backoff * 2, 30.0)
        finally:
            await pubsub.aclose()


@asynccontextmanager
async def lifespan(app: FastAPI):
    state.trusted_proxies = _parse_cidrs(
        os.getenv("TRUSTED_PROXY_CIDRS", "10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,127.0.0.1/32")
    )
    state.allowlist = _parse_cidrs(os.getenv("CIDR_ALLOWLIST", "127.0.0.1/32"))
    state.kafka_topic = os.getenv("KAFKA_TOPIC_RAW", "raw-security-events")
    state.grpc_timeout_sec = float(os.getenv("GRPC_TIMEOUT_MS", "10")) / 1000.0

    redis_url = os.getenv("REDIS_URL", "redis://localhost:6379/0")
    state.redis = aioredis.from_url(redis_url, decode_responses=True)

    kafka_servers = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    state.kafka = AIOKafkaProducer(
        bootstrap_servers=kafka_servers,
        acks=1,
        linger_ms=5,
        compression_type="lz4",
        max_request_size=1_048_576,
    )
    await state.kafka.start()

    pg_dsn = os.getenv("POSTGRES_DSN")
    if pg_dsn:
        state.pg_pool = await asyncpg.create_pool(dsn=pg_dsn, min_size=1, max_size=10)

    grpc_target = os.getenv("THREAT_INTEL_GRPC_ADDR", "localhost:50051")
    state.grpc_channel = grpc.aio.insecure_channel(grpc_target)
    state.grpc_stub = threat_intel_pb2_grpc.RiskScorerStub(state.grpc_channel)

    state.pubsub_task = asyncio.create_task(_listen_invalidations())
    logger.info("ingestion-api started")
    try:
        yield
    finally:
        if state.pubsub_task:
            state.pubsub_task.cancel()
            try:
                await state.pubsub_task
            except asyncio.CancelledError:
                pass
        await state.kafka.stop()
        await state.grpc_channel.close()
        await state.redis.aclose()
        if state.pg_pool:
            await state.pg_pool.close()


app = FastAPI(title="AegisStream Ingestion API", lifespan=lifespan)
setup_telemetry("ingestion-api", app)


async def _is_blocked(ip: str) -> bool:
    if _ip_in_nets(ip, state.allowlist):
        return False
    if state.l1_cache.get(ip):
        BLOCKLIST_HITS.labels(layer="l1").inc()
        return True
    blocked = await state.redis.exists(f"blocklist:{ip}")
    if blocked:
        state.l1_cache[ip] = True
        BLOCKLIST_HITS.labels(layer="l2").inc()
        return True
    return False


async def _score_events(events: list[SecurityEvent]) -> dict[str, dict[str, Any]]:
    high_risk = [
        ev for ev in events if ev.endpoint.startswith(HIGH_RISK_PREFIXES)
    ]
    scores: dict[str, dict[str, Any]] = {}
    if not high_risk:
        return scores

    if state.breaker.is_open():
        for ev in high_risk:
            scores[ev.event_id] = {"risk_score": -1, "tags": ["INTEL_UNAVAILABLE"]}
        return scores

    req = threat_intel_pb2.BatchEventRequest(
        events=[
            threat_intel_pb2.EventRequest(
                event_id=ev.event_id,
                source_ip=ev.source_ip or "",
                endpoint=ev.endpoint,
                user_agent=ev.user_agent,
                payload_snippet=ev.payload_snippet,
            )
            for ev in high_risk
        ]
    )
    try:
        resp = await state.grpc_stub.EvaluateEventsBatch(
            req, timeout=state.grpc_timeout_sec
        )
        state.breaker.record_success()
        for res in resp.results:
            scores[res.event_id] = {
                "risk_score": res.risk_score,
                "is_malicious": res.is_malicious,
                "tags": list(res.tags),
            }
    except Exception:
        state.breaker.record_failure()
        for ev in high_risk:
            scores[ev.event_id] = {"risk_score": -1, "tags": ["INTEL_UNAVAILABLE"]}
    return scores


async def _produce_event(payload: dict[str, Any], key: str) -> None:
    try:
        await asyncio.wait_for(
            state.kafka.send(
                state.kafka_topic,
                value=json.dumps(payload).encode("utf-8"),
                key=key.encode("utf-8"),
            ),
            timeout=0.05,
        )
    except (asyncio.TimeoutError, KafkaError) as exc:
        EVENTS_INGESTED.labels(status="backpressure").inc()
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Kafka producer buffer full or unavailable",
        ) from exc


@app.post("/api/v1/events", status_code=status.HTTP_202_ACCEPTED)
async def ingest_event(event: SecurityEvent, request: Request) -> dict[str, Any]:
    with INGEST_LATENCY.time():
        source_ip = extract_source_ip(request, state.trusted_proxies, event.source_ip)
        event.source_ip = source_ip

        if await _is_blocked(source_ip):
            EVENTS_INGESTED.labels(status="blocked").inc()
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="IP blocked")

        scores = await _score_events([event])
        payload = event.model_dump()
        payload.update(scores.get(event.event_id, {"risk_score": 0, "tags": []}))

        await _produce_event(payload, source_ip)
        EVENTS_INGESTED.labels(status="accepted").inc()
        return {"status": "accepted", "event_id": event.event_id}


@app.post("/api/v1/events/batch", status_code=status.HTTP_202_ACCEPTED)
async def ingest_batch(
    batch: BatchEventRequest, request: Request
) -> dict[str, Any]:
    with INGEST_LATENCY.time():
        accepted = 0
        for ev in batch.events:
            ev.source_ip = extract_source_ip(request, state.trusted_proxies, ev.source_ip)

        scores = await _score_events(batch.events)
        for ev in batch.events:
            ip = ev.source_ip or "127.0.0.1"
            if await _is_blocked(ip):
                EVENTS_INGESTED.labels(status="blocked").inc()
                continue
            payload = ev.model_dump()
            payload.update(scores.get(ev.event_id, {"risk_score": 0, "tags": []}))
            await _produce_event(payload, ip)
            EVENTS_INGESTED.labels(status="accepted").inc()
            accepted += 1

        return {"status": "accepted", "accepted_count": accepted}


@app.get("/api/v1/alerts")
async def get_alerts(
    severity: str | None = None,
    source_ip: str | None = None,
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
) -> dict[str, Any]:
    cache_key = f"alerts_cache:{severity}:{source_ip}:{limit}:{offset}"
    cached = await state.redis.get(cache_key)
    if cached:
        return json.loads(cached)

    if not state.pg_pool:
        return {"alerts": [], "limit": limit, "offset": offset}

    clauses: list[str] = []
    params: list[Any] = []
    if severity:
        params.append(severity.upper())
        clauses.append(f"severity = ${len(params)}")
    if source_ip:
        try:
            ipaddress.ip_address(source_ip)
        except ValueError as exc:
            raise HTTPException(status_code=422, detail="Invalid source_ip") from exc
        params.append(source_ip)
        clauses.append(f"source_ip = ${len(params)}::inet")

    where_sql = f"WHERE {' AND '.join(clauses)}" if clauses else ""
    params.extend([limit, offset])
    query = (
        f"SELECT alert_id::text, source_ip::text, rule_triggered, severity, "
        f"risk_score, event_count, metadata, created_at "
        f"FROM security_alerts {where_sql} "
        f"ORDER BY created_at DESC LIMIT ${len(params) - 1} OFFSET ${len(params)}"
    )

    async with state.pg_pool.acquire() as conn:
        rows = await conn.fetch(query, *params)

    alerts = [
        {
            "alert_id": r["alert_id"],
            "source_ip": r["source_ip"],
            "rule_triggered": r["rule_triggered"],
            "severity": r["severity"],
            "risk_score": r["risk_score"],
            "event_count": r["event_count"],
            "metadata": json.loads(r["metadata"]) if isinstance(r["metadata"], str) else r["metadata"],
            "created_at": r["created_at"].isoformat(),
        }
        for r in rows
    ]
    result = {"alerts": alerts, "limit": limit, "offset": offset}
    ttl = 30 + random.randint(-5, 5)
    await state.redis.set(cache_key, json.dumps(result), ex=ttl)
    return result


def _deterministic_copilot_summary(question: str, alerts: list[dict[str, Any]]) -> str:
    if not alerts:
        return (
            f"No recent security alerts were found to answer: '{question}'. "
            "System status appears nominal."
        )
    severities: dict[str, int] = {}
    rules: dict[str, int] = {}
    ips: set[str] = set()
    for a in alerts:
        sev = str(a.get("severity") or "UNKNOWN")
        severities[sev] = severities.get(sev, 0) + 1
        rule = str(a.get("rule_triggered") or "UNKNOWN")
        rules[rule] = rules.get(rule, 0) + 1
        if a.get("source_ip"):
            ips.add(str(a["source_ip"]))
    top_rules = ", ".join(f"{k} ({v})" for k, v in sorted(rules.items(), key=lambda x: -x[1])[:3])
    sev_summary = ", ".join(f"{k}: {v}" for k, v in severities.items())
    return (
        f"Analyzed {len(alerts)} recent alerts across {len(ips)} unique source IPs. "
        f"Severities: {sev_summary}. Top rules: {top_rules}."
    )


@app.post("/api/v1/copilot/ask")
async def copilot_ask(payload: CopilotAskRequest) -> dict[str, Any]:
    """SOC Copilot endpoint summarizing recent security alerts."""
    if not state.pg_pool:
        return {
            "answer": "PostgreSQL is not configured (pg_pool is unavailable), so recent alerts cannot be queried.",
            "alerts_analyzed": 0,
            "mode": "unavailable",
        }

    query = (
        "SELECT alert_id::text, source_ip::text, rule_triggered, severity, "
        "risk_score, event_count, metadata, created_at "
        "FROM security_alerts ORDER BY created_at DESC LIMIT 20"
    )
    async with state.pg_pool.acquire() as conn:
        rows = await conn.fetch(query)

    alerts = [
        {
            "alert_id": r["alert_id"],
            "source_ip": r["source_ip"],
            "rule_triggered": r["rule_triggered"],
            "severity": r["severity"],
            "risk_score": r["risk_score"],
            "event_count": r["event_count"],
            "metadata": json.loads(r["metadata"]) if isinstance(r["metadata"], str) else r["metadata"],
            "created_at": r["created_at"].isoformat(),
        }
        for r in rows
    ]

    llm_api_key = os.getenv("LLM_API_KEY", "")
    if not llm_api_key:
        return {
            "answer": _deterministic_copilot_summary(payload.question, alerts),
            "alerts_analyzed": len(alerts),
            "mode": "heuristic",
        }

    llm_api_url = os.getenv("LLM_API_URL", "https://api.openai.com/v1/chat/completions")
    llm_model = os.getenv("LLM_MODEL", "gpt-4o-mini")
    prompt = (
        f"You are AegisStream SOC Copilot. Answer the analyst's question concisely "
        f"using only the recent alerts below.\n"
        f"Question: {payload.question}\n"
        f"Recent Alerts: {json.dumps(alerts, default=str)}"
    )
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                llm_api_url,
                headers={
                    "Authorization": f"Bearer {llm_api_key}",
                    "Content-Type": "application/json",
                },
                json={
                    "model": llm_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.2,
                },
            )
            resp.raise_for_status()
            answer = resp.json()["choices"][0]["message"]["content"]
        return {
            "answer": answer,
            "alerts_analyzed": len(alerts),
            "mode": "llm",
        }
    except Exception as exc:
        logger.warning("Copilot LLM call failed (%s); using deterministic fallback", exc)
        return {
            "answer": _deterministic_copilot_summary(payload.question, alerts),
            "alerts_analyzed": len(alerts),
            "mode": "heuristic",
        }


@app.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/metrics")
async def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)
