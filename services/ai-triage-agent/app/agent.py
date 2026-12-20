"""Autonomous AI threat triage and response agent for AegisStream."""

from __future__ import annotations

import asyncio
import json
import os
import signal
from typing import Any

import asyncpg
import httpx
import redis.asyncio as aioredis
from aiokafka import AIOKafkaConsumer

from shared.observability import configure_logging, setup_telemetry

logger = configure_logging("ai-triage-agent", os.getenv("LOG_LEVEL", "INFO"))

INVALIDATE_CHANNEL = "aegis:cache:invalidate"
THREAT_FEED_CIDRS_KEY = "aegis:threat_feed:cidrs"
AUTONOMOUS_BLOCK_TTL_SEC = int(os.getenv("AUTONOMOUS_BLOCK_TTL_SEC", "86400"))
AUTONOMOUS_CONFIDENCE_THRESHOLD = float(
    os.getenv("AUTONOMOUS_CONFIDENCE_THRESHOLD", "0.85")
)

_MALICIOUS_PATTERNS = (
    "union select",
    "or 1=1",
    "../",
    "<script",
    "169.254.169.254",
    "cmd=",
    "whoami",
    "eval(",
)


def _heuristic_triage(event: dict[str, Any]) -> dict[str, Any]:
    """Deterministic offline fallback when LLM_API_KEY is unset or unavailable."""
    rule = str(event.get("rule_triggered") or "UNKNOWN").upper()
    severity = str(event.get("severity") or "LOW").upper()
    risk_score = int(event.get("risk_score") or 0)
    payload = str(event.get("payload_snippet") or "").lower()
    source_ip = str(event.get("source_ip") or "unknown")

    has_exploit_pattern = any(pat in payload for pat in _MALICIOUS_PATTERNS)

    if severity == "CRITICAL" or risk_score >= 90 or has_exploit_pattern:
        verdict = "malicious"
        confidence = 0.92 if has_exploit_pattern or risk_score >= 95 else 0.87
        summary = (
            f"Heuristic triage classified {source_ip} ({rule}) as malicious "
            f"(risk_score={risk_score}, severity={severity})."
        )
    elif severity == "HIGH" or risk_score >= 75:
        verdict = "suspicious"
        confidence = 0.78
        summary = (
            f"Heuristic triage flagged {source_ip} ({rule}) as suspicious "
            f"(risk_score={risk_score}, severity={severity})."
        )
    else:
        verdict = "benign"
        confidence = 0.65
        summary = (
            f"Heuristic triage assessed {source_ip} ({rule}) as low-risk/benign "
            f"(risk_score={risk_score}, severity={severity})."
        )

    return {
        "ai_verdict": verdict,
        "ai_confidence": confidence,
        "ai_summary": summary,
    }


class TriageAgent:
    """Consumes triage events, runs LLM/heuristic analysis, and executes autonomous response."""

    def __init__(
        self,
        redis_client: aioredis.Redis,
        pg_pool: asyncpg.Pool | None,
        llm_api_url: str | None = None,
        llm_api_key: str | None = None,
        llm_model: str | None = None,
    ) -> None:
        self.redis = redis_client
        self.pg_pool = pg_pool
        self.llm_api_url = llm_api_url or os.getenv(
            "LLM_API_URL", "https://api.openai.com/v1/chat/completions"
        )
        self.llm_api_key = llm_api_key if llm_api_key is not None else os.getenv("LLM_API_KEY", "")
        self.llm_model = llm_model or os.getenv("LLM_MODEL", "gpt-4o-mini")

    async def analyze_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Analyze an alert + payload_snippet via LLM, falling back to heuristics."""
        if not self.llm_api_key:
            return _heuristic_triage(event)

        prompt = (
            "You are a SOC threat triage agent. Analyze this security alert and respond "
            "with strict JSON containing keys: ai_verdict (malicious|suspicious|benign), "
            "ai_confidence (float 0.0-1.0), ai_summary (concise string).\n"
            f"Alert: {json.dumps(event, default=str)}"
        )
        headers = {
            "Authorization": f"Bearer {self.llm_api_key}",
            "Content-Type": "application/json",
        }
        body = {
            "model": self.llm_model,
            "messages": [{"role": "user", "content": prompt}],
            "temperature": 0.1,
        }

        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                resp = await client.post(self.llm_api_url, headers=headers, json=body)
                resp.raise_for_status()
                data = resp.json()
            content = data["choices"][0]["message"]["content"]
            parsed = json.loads(content)
            verdict = str(parsed.get("ai_verdict", "suspicious")).lower()
            if verdict not in ("malicious", "suspicious", "benign"):
                verdict = "suspicious"
            confidence = float(parsed.get("ai_confidence", 0.5))
            confidence = max(0.0, min(1.0, confidence))
            summary = str(parsed.get("ai_summary") or "LLM triage completed.")
            return {
                "ai_verdict": verdict,
                "ai_confidence": confidence,
                "ai_summary": summary,
            }
        except Exception as exc:
            logger.warning("LLM triage failed (%s); using heuristic fallback", exc)
            return _heuristic_triage(event)

    async def process_event(self, event: dict[str, Any]) -> dict[str, Any]:
        """Analyze event, persist AI verdict to PostgreSQL, and autonomously block if high-confidence."""
        triage = await self.analyze_event(event)
        ip = str(event.get("source_ip") or "")
        rule = str(event.get("rule_triggered") or "")

        if self.pg_pool and ip:
            await self._update_alert_metadata(ip, rule, triage)

        if (
            ip
            and triage["ai_verdict"] == "malicious"
            and float(triage["ai_confidence"]) >= AUTONOMOUS_CONFIDENCE_THRESHOLD
        ):
            await self._autonomous_block(ip)

        logger.info(
            "Triage completed: ip=%s rule=%s verdict=%s confidence=%.2f",
            ip,
            rule,
            triage["ai_verdict"],
            triage["ai_confidence"],
        )
        return triage

    async def _update_alert_metadata(
        self, ip: str, rule: str, triage: dict[str, Any]
    ) -> None:
        query = """
            UPDATE security_alerts
            SET metadata = COALESCE(metadata, '{}'::jsonb) || $1::jsonb
            WHERE id = (
                SELECT id
                FROM security_alerts
                WHERE source_ip = $2::inet
                  AND ($3 = '' OR rule_triggered = $3)
                ORDER BY triggered_at DESC
                LIMIT 1
            )
        """
        async with self.pg_pool.acquire() as conn:  # type: ignore[union-attr]
            await conn.execute(query, json.dumps(triage), ip, rule)

    async def _autonomous_block(self, ip: str) -> None:
        await self.redis.set(f"blocklist:{ip}", "1", ex=AUTONOMOUS_BLOCK_TTL_SEC)
        await self.redis.publish(INVALIDATE_CHANNEL, ip)
        await self.redis.sadd(THREAT_FEED_CIDRS_KEY, f"{ip}/32")
        logger.warning(
            "Autonomous response: extended blocklist:%s TTL=%ds and added %s/32",
            ip,
            AUTONOMOUS_BLOCK_TTL_SEC,
            ip,
        )


async def run_agent() -> None:
    setup_telemetry("ai-triage-agent")

    kafka_servers = os.getenv("KAFKA_BOOTSTRAP_SERVERS", "localhost:9092")
    triage_topic = os.getenv("AI_TRIAGE_TOPIC", "ai-triage-events")
    group_id = os.getenv("AI_TRIAGE_CONSUMER_GROUP", "aegis-ai-triage-agents")

    redis_client = aioredis.from_url(
        os.getenv("REDIS_URL", "redis://localhost:6379/0"), decode_responses=True
    )
    pg_dsn = os.getenv("POSTGRES_DSN")
    pg_pool = (
        await asyncpg.create_pool(dsn=pg_dsn, min_size=1, max_size=5) if pg_dsn else None
    )

    consumer = AIOKafkaConsumer(
        triage_topic,
        bootstrap_servers=kafka_servers,
        group_id=group_id,
        auto_offset_reset="latest",
        enable_auto_commit=False,
    )
    await consumer.start()
    agent = TriageAgent(redis_client, pg_pool)
    logger.info("ai-triage-agent started, consuming %s", triage_topic)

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
                await agent.process_event(event)
            except Exception:
                logger.exception("Failed to process triage event")
            await consumer.commit()
    finally:
        await consumer.stop()
        await redis_client.aclose()
        if pg_pool:
            await pg_pool.close()


if __name__ == "__main__":
    asyncio.run(run_agent())
