"""Stateful Kafka + Redis detection worker for AegisStream."""

from __future__ import annotations

import asyncio
import json
import os
import signal
import time
from typing import Any

import asyncpg
import redis.asyncio as aioredis
from aiokafka import AIOKafkaConsumer, AIOKafkaProducer

from shared.observability import configure_logging, setup_telemetry

logger = configure_logging("detection-worker", os.getenv("LOG_LEVEL", "INFO"))

INVALIDATE_CHANNEL = "aegis:cache:invalidate"
BLOCK_TTL_SEC = int(os.getenv("BLOCKLIST_TTL_SEC", "900"))
COOLDOWN_TTL_SEC = int(os.getenv("ALERT_COOLDOWN_TTL_SEC", "60"))


class DetectionEngine:
    """Executes stateful Redis detection rules and emits blocks + alerts."""

    def __init__(
        self,
        redis_client: aioredis.Redis,
        pg_pool: asyncpg.Pool | None,
        triage_producer: AIOKafkaProducer | None = None,
        triage_topic: str | None = None,
    ) -> None:
        self.redis = redis_client
        self.pg_pool = pg_pool
        self.triage_producer = triage_producer
        self.triage_topic = triage_topic or os.getenv("AI_TRIAGE_TOPIC", "ai-triage-events")

    async def evaluate(self, event: dict[str, Any]) -> None:
        ip = event.get("source_ip")
        if not ip:
            return
        event_id = str(event.get("event_id") or time.time_ns())
        endpoint = str(event.get("endpoint") or "/")
        status_code = int(event.get("status_code") or 200)
        risk_score = int(event.get("risk_score") or 0)
        now = time.time()

        # Rule 1: Credential Stuffing / Brute Force (failed logins >= 10 in 60s)
        if endpoint.startswith(("/login", "/api/auth")) and status_code in (401, 403):
            zkey = f"brute:{ip}"
            pipe = self.redis.pipeline()
            pipe.zadd(zkey, {event_id: now})
            pipe.zremrangebyscore(zkey, 0, now - 60)
            pipe.zcard(zkey)
            pipe.expire(zkey, 65)
            _, _, count, _ = await pipe.execute()
            if count >= 10:
                await self._trigger_alert(
                    ip, "BRUTE_FORCE", "HIGH", max(risk_score, 80), count, {"endpoint": endpoint}
                )

        # Rule 2: Reconnaissance / API Scraping (distinct endpoints >= 25 in 10s bucket)
        bucket = int(now // 10)
        hll_key = f"hll:{ip}:{bucket}"
        await self.redis.pfadd(hll_key, endpoint)
        await self.redis.expire(hll_key, 20)
        distinct_endpoints = await self.redis.pfcount(hll_key)
        if distinct_endpoints >= 25:
            await self._trigger_alert(
                ip, "API_SCRAPING", "MEDIUM", max(risk_score, 70), distinct_endpoints, {"bucket": bucket}
            )

        # Rule 3: Volumetric DDoS Spike (> 200 req / 10s)
        ddos_key = f"ddos:{ip}:{bucket}"
        async with self.redis.pipeline(transaction=True) as pipe:
            pipe.incr(ddos_key)
            pipe.expire(ddos_key, 10)
            req_count, _ = await pipe.execute()
        if req_count > 200:
            await self._trigger_alert(
                ip, "VOLUMETRIC_DDOS", "CRITICAL", max(risk_score, 95), req_count, {"bucket": bucket}
            )

    async def _trigger_alert(
        self,
        ip: str,
        rule: str,
        severity: str,
        risk_score: int,
        event_count: int,
        metadata: dict[str, Any],
    ) -> None:
        # Block IP in Redis and notify all ingestion-api pods via Pub/Sub
        await self.redis.set(f"blocklist:{ip}", "1", ex=BLOCK_TTL_SEC)
        await self.redis.publish(INVALIDATE_CHANNEL, ip)

        # Guard PostgreSQL inserts with short cooldown key
        cooldown_key = f"alert_cooldown:{ip}:{rule}"
        acquired = await self.redis.set(cooldown_key, "1", ex=COOLDOWN_TTL_SEC, nx=True)
        if not acquired or not self.pg_pool:
            return

        query = """
            INSERT INTO security_alerts
                (source_ip, rule_triggered, severity, risk_score, event_count, metadata)
            VALUES ($1::inet, $2, $3, $4, $5, $6::jsonb)
        """
        async with self.pg_pool.acquire() as conn:
            await conn.execute(
                query, ip, rule, severity, risk_score, event_count, json.dumps(metadata)
            )
        logger.warning(
            "Alert triggered: rule=%s ip=%s count=%d",
            rule,
            ip,
            event_count,
            extra={"source_ip": ip, "rule": rule},
        )

        if self.triage_producer is not None:
            triage_payload = json.dumps(
                {
                    "source_ip": ip,
                    "rule_triggered": rule,
                    "severity": severity,
                    "risk_score": risk_score,
                    "event_count": event_count,
                    "metadata": metadata,
                    "payload_snippet": str(metadata.get("payload_snippet", "")),
                }
            ).encode("utf-8")
            try:
                await self.triage_producer.send_and_wait(
                    self.triage_topic, value=triage_payload
                )
            except Exception as exc:
                logger.warning("Best-effort triage publish failed: %s", exc)


async def _send_to_dlq(
    dlq_producer: AIOKafkaProducer, dlq_topic: str, raw_value: bytes, error: str
) -> None:
    envelope = json.dumps(
        {"error": error, "raw": raw_value.decode("utf-8", errors="replace")}
    ).encode("utf-8")
    await dlq_producer.send_and_wait(dlq_topic, value=envelope)


async def run_worker() -> None:
    setup_telemetry("detection-worker")

    kafka_servers = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    raw_topic = os.getenv("KAFKA_TOPIC_RAW", "raw-security-events")
    dlq_topic = os.getenv("KAFKA_TOPIC_DLQ", "raw-security-events-dlq")
    group_id = os.getenv("KAFKA_CONSUMER_GROUP", "aegis-detection-workers")

    redis_client = aioredis.from_url(
        os.getenv("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True
    )
    pg_dsn = os.getenv("POSTGRES_DSN")
    pg_pool = (
        await asyncpg.create_pool(dsn=pg_dsn, min_size=1, max_size=5) if pg_dsn else None
    )

    consumer = AIOKafkaConsumer(
        raw_topic,
        bootstrap_servers=kafka_servers,
        group_id=group_id,
        auto_offset_reset="latest",
        enable_auto_commit=False,
    )
    dlq_producer = AIOKafkaProducer(bootstrap_servers=kafka_servers)

    await consumer.start()
    await dlq_producer.start()
    triage_topic = os.getenv("AI_TRIAGE_TOPIC", "ai-triage-events")
    engine = DetectionEngine(
        redis_client,
        pg_pool,
        triage_producer=dlq_producer,
        triage_topic=triage_topic,
    )
    logger.info("detection-worker started, consuming %s", raw_topic)

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    try:
        async for msg in consumer:
            if stop_event.is_set():
                break
            try:
                event = json.loads(msg.value.decode("utf-8"))
                await engine.evaluate(event)
            except Exception as exc:
                logger.exception("Failed to process event; routing to DLQ")
                try:
                    await _send_to_dlq(dlq_producer, dlq_topic, msg.value, str(exc))
                except Exception:
                    logger.exception("Failed to send event to DLQ")
            await consumer.commit()
    finally:
        await consumer.stop()
        await dlq_producer.stop()
        await redis_client.aclose()
        if pg_pool:
            await pg_pool.close()


if __name__ == "__main__":
    asyncio.run(run_worker())
