"""Threat-Intel gRPC server implementing RiskScorer."""

from __future__ import annotations

import asyncio
import ipaddress
import os
import signal
from typing import Iterable

import grpc

try:
    import redis.asyncio as aioredis  # type: ignore[import-untyped]

    _HAS_REDIS = True
except ImportError:
    _HAS_REDIS = False

from shared.observability import configure_logging, setup_telemetry
from shared.proto import threat_intel_pb2, threat_intel_pb2_grpc

try:
    import pytricia  # type: ignore[import-untyped]

    _HAS_PYTRICIA = True
except ImportError:
    _HAS_PYTRICIA = False

try:
    import re2 as re_engine  # type: ignore[import-untyped]

    _HAS_RE2 = True
except ImportError:
    import re as re_engine

    _HAS_RE2 = False

logger = configure_logging("threat-intel-grpc", os.getenv("LOG_LEVEL", "INFO"))

if not _HAS_RE2:
    if os.getenv("AEGIS_REQUIRE_RE2", "").lower() in ("1", "true", "yes"):
        raise RuntimeError("google-re2 is required (AEGIS_REQUIRE_RE2=true) but not installed")
    logger.critical("google-re2 is unavailable; falling back to stdlib re (vulnerable to ReDoS)")

DEFAULT_TOR_CIDRS = (
    "185.220.100.0/24",
    "185.220.101.0/24",
    "199.249.230.0/24",
    "204.85.191.0/24",
)

SQLI_PATTERNS = (
    r"(?i)(\bunion\b\s+\bselect\b|\bor\b\s+1\s*=\s*1|\bdrop\b\s+\btable\b|'\s*or\s*'1'\s*=\s*'1)",
    r"(?i)(--\s|/\*|\*/|;\s*exec\b|xp_cmdshell)",
)

XSS_PATTERNS = (
    r"(?i)(<\s*script\b|javascript:|on\w+\s*=|<\s*iframe\b)",
)


class CidrMatcher:
    """Fast CIDR prefix matcher using pytricia with ipaddress fallback."""

    def __init__(self, cidrs: Iterable[str]) -> None:
        self._pyt = pytricia.PyTricia() if _HAS_PYTRICIA else None
        self._networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for cidr in cidrs:
            cidr = cidr.strip()
            if not cidr:
                continue
            if self._pyt is not None:
                self._pyt[cidr] = True
            else:
                self._networks.append(ipaddress.ip_network(cidr, strict=False))

    def contains(self, ip_str: str) -> bool:
        try:
            if self._pyt is not None:
                return ip_str in self._pyt
            addr = ipaddress.ip_address(ip_str)
            return any(addr in net for net in self._networks)
        except ValueError:
            return False


class RiskScorerServicer(threat_intel_pb2_grpc.RiskScorerServicer):
    """Evaluates security events against threat feeds and payload signatures."""

    def __init__(self, cidr_matcher: CidrMatcher) -> None:
        self._cidr_matcher = cidr_matcher
        self._sqli_regexes = [re_engine.compile(p) for p in SQLI_PATTERNS]
        self._xss_regexes = [re_engine.compile(p) for p in XSS_PATTERNS]

    def update_cidr_matcher(self, matcher: CidrMatcher) -> None:
        """Atomically swap the active CidrMatcher instance."""
        self._cidr_matcher = matcher

    def _score_event(
        self, req: threat_intel_pb2.EventRequest
    ) -> threat_intel_pb2.RiskResponse:
        score = 0
        tags: list[str] = []

        if self._cidr_matcher.contains(req.source_ip):
            score += 60
            tags.append("TOR_EXIT_NODE")

        payload = f"{req.endpoint} {req.user_agent} {req.payload_snippet}"
        if any(rx.search(payload) for rx in self._sqli_regexes):
            score += 50
            tags.append("SQLI_PATTERN")

        if any(rx.search(payload) for rx in self._xss_regexes):
            score += 40
            tags.append("XSS_PATTERN")

        score = min(score, 100)
        return threat_intel_pb2.RiskResponse(
            event_id=req.event_id,
            risk_score=score,
            is_malicious=score >= 50,
            tags=tags,
        )

    async def EvaluateEvent(
        self,
        request: threat_intel_pb2.EventRequest,
        context: grpc.aio.ServicerContext,
    ) -> threat_intel_pb2.RiskResponse:
        return self._score_event(request)

    async def EvaluateEventsBatch(
        self,
        request: threat_intel_pb2.BatchEventRequest,
        context: grpc.aio.ServicerContext,
    ) -> threat_intel_pb2.BatchRiskResponse:
        results = [self._score_event(ev) for ev in request.events]
        return threat_intel_pb2.BatchRiskResponse(results=results)


async def _refresh_cidrs_loop(
    servicer: RiskScorerServicer,
    baseline_cidrs: Iterable[str],
    redis_url: str,
    interval_s: float,
    stop_event: asyncio.Event,
) -> None:
    """Periodically refresh threat-feed CIDRs from Redis while preserving baseline."""
    client = aioredis.from_url(redis_url, decode_responses=True)
    baseline = list(baseline_cidrs)
    try:
        while not stop_event.is_set():
            try:
                redis_cidrs = await client.smembers("aegis:threat_feed:cidrs")
                if redis_cidrs:
                    servicer.update_cidr_matcher(CidrMatcher([*baseline, *redis_cidrs]))
                    logger.info("Refreshed %d CIDRs from Redis threat feed", len(redis_cidrs))
            except Exception as exc:
                logger.warning("Failed to refresh CIDRs from Redis: %s", exc)
            try:
                await asyncio.wait_for(stop_event.wait(), timeout=interval_s)
            except asyncio.TimeoutError:
                continue
    finally:
        await client.aclose()


async def serve() -> None:
    setup_telemetry("threat-intel-grpc")

    raw_cidrs = os.getenv("THREAT_FEED_CIDRS", "")
    cidrs = raw_cidrs.split(",") if raw_cidrs else DEFAULT_TOR_CIDRS
    matcher = CidrMatcher(cidrs)
    servicer = RiskScorerServicer(matcher)

    server = grpc.aio.server()
    threat_intel_pb2_grpc.add_RiskScorerServicer_to_server(servicer, server)
    listen_addr = os.getenv("GRPC_LISTEN_ADDR", "[::]:50051")
    server.add_insecure_port(listen_addr)
    await server.start()
    logger.info(
        "threat-intel-grpc listening on %s (pytricia=%s)", listen_addr, _HAS_PYTRICIA
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    refresh_task: asyncio.Task[None] | None = None
    redis_url = os.getenv("REDIS_URL", "")
    if redis_url and _HAS_REDIS:
        interval_s = float(os.getenv("THREAT_FEED_REFRESH_SECONDS", "60"))
        refresh_task = asyncio.create_task(
            _refresh_cidrs_loop(servicer, cidrs, redis_url, interval_s, stop_event)
        )

    await stop_event.wait()
    logger.info("Shutting down threat-intel-grpc...")
    if refresh_task is not None:
        await refresh_task
    await server.stop(grace=5)


if __name__ == "__main__":
    asyncio.run(serve())
