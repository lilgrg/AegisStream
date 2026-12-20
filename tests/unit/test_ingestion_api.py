"""Unit tests for services/ingestion-api/app/main.py."""

from __future__ import annotations

import importlib.util
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import pytest
from aiokafka.errors import KafkaError
from cachetools import TTLCache
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from shared.proto import threat_intel_pb2  # noqa: E402


def _load_ingestion_module():
    spec = importlib.util.spec_from_file_location(
        "ingestion_api_main",
        ROOT / "services" / "ingestion-api" / "app" / "main.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


api_mod = _load_ingestion_module()


class TestTrustedProxyExtraction:
    def test_explicit_ip_wins(self):
        req = SimpleNamespace(
            client=SimpleNamespace(host="10.0.0.1"),
            headers={"x-forwarded-for": "198.51.100.5"},
        )
        proxies = api_mod._parse_cidrs("10.0.0.0/8")
        assert api_mod.extract_source_ip(req, proxies, explicit_ip="203.0.113.9") == "203.0.113.9"

    def test_xff_honored_from_trusted_proxy(self):
        req = SimpleNamespace(
            client=SimpleNamespace(host="10.1.2.3"),
            headers={"x-forwarded-for": "198.51.100.5, 10.1.2.3"},
        )
        proxies = api_mod._parse_cidrs("10.0.0.0/8")
        assert api_mod.extract_source_ip(req, proxies) == "198.51.100.5"

    def test_xff_ignored_from_untrusted_peer(self):
        req = SimpleNamespace(
            client=SimpleNamespace(host="203.0.113.77"),
            headers={"x-forwarded-for": "198.51.100.5"},
        )
        proxies = api_mod._parse_cidrs("10.0.0.0/8")
        assert api_mod.extract_source_ip(req, proxies) == "203.0.113.77"

    def test_explicit_ip_rejected_from_untrusted_peer(self):
        req = SimpleNamespace(
            client=SimpleNamespace(host="203.0.113.77"),
            headers={"x-forwarded-for": "198.51.100.5"},
        )
        proxies = api_mod._parse_cidrs("10.0.0.0/8")
        assert api_mod.extract_source_ip(req, proxies, explicit_ip="198.51.100.99") == "203.0.113.77"


class TestCircuitBreaker:
    def test_opens_after_threshold_and_resets_on_success(self):
        cb = api_mod.CircuitBreaker(failure_threshold=3, recovery_timeout=10.0)
        assert cb.is_open() is False
        cb.record_failure()
        cb.record_failure()
        assert cb.is_open() is False
        cb.record_failure()
        assert cb.is_open() is True
        cb.record_success()
        assert cb.is_open() is False

    def test_recovers_after_timeout(self, monkeypatch):
        now = 100.0
        monkeypatch.setattr(api_mod.time, "monotonic", lambda: now)
        cb = api_mod.CircuitBreaker(failure_threshold=1, recovery_timeout=5.0)
        cb.record_failure()
        assert cb.is_open() is True
        now = 106.0
        assert cb.is_open() is False


class TestAllowlistAndBlocklist:
    @pytest.mark.asyncio
    async def test_allowlist_bypasses_blocklist(self):
        api_mod.state.allowlist = api_mod._parse_cidrs("127.0.0.1/32,10.0.0.0/8")
        api_mod.state.l1_cache = TTLCache(maxsize=100, ttl=5)
        api_mod.state.l1_cache["10.0.0.5"] = True
        api_mod.state.redis = AsyncMock()

        assert await api_mod._is_blocked("10.0.0.5") is False
        api_mod.state.redis.exists.assert_not_called()

    @pytest.mark.asyncio
    async def test_l1_and_l2_blocklist_hits(self):
        api_mod.state.allowlist = []
        api_mod.state.l1_cache = TTLCache(maxsize=100, ttl=5)
        api_mod.state.redis = AsyncMock()
        api_mod.state.redis.exists = AsyncMock(return_value=1)

        # L2 hit populates L1
        assert await api_mod._is_blocked("198.51.100.10") is True
        assert api_mod.state.l1_cache.get("198.51.100.10") is True
        api_mod.state.redis.exists.assert_awaited_once_with("blocklist:198.51.100.10")

        # Subsequent check hits L1 without calling Redis
        api_mod.state.redis.exists.reset_mock()
        assert await api_mod._is_blocked("198.51.100.10") is True
        api_mod.state.redis.exists.assert_not_called()


@pytest.fixture
def client():
    api_mod.state.l1_cache = TTLCache(maxsize=1000, ttl=5)
    api_mod.state.allowlist = api_mod._parse_cidrs("127.0.0.1/32")
    api_mod.state.trusted_proxies = api_mod._parse_cidrs("10.0.0.0/8")
    api_mod.state.breaker = api_mod.CircuitBreaker()
    api_mod.state.redis = AsyncMock()
    api_mod.state.redis.exists = AsyncMock(return_value=0)
    api_mod.state.redis.get = AsyncMock(return_value=None)
    api_mod.state.redis.set = AsyncMock(return_value=True)
    api_mod.state.kafka = AsyncMock()
    api_mod.state.kafka.send = AsyncMock(return_value=None)
    api_mod.state.grpc_stub = MagicMock()
    api_mod.state.grpc_stub.EvaluateEventsBatch = AsyncMock(
        return_value=threat_intel_pb2.BatchRiskResponse(results=[])
    )
    api_mod.state.pg_pool = None
    return TestClient(api_mod.app)


class TestIngestionEndpoints:
    def test_health(self, client):
        resp = client.get("/health")
        assert resp.status_code == 200
        assert resp.json() == {"status": "ok"}

    def test_ingest_event_accepted(self, client):
        resp = client.post(
            "/api/v1/events",
            json={
                "event_id": "ev-123",
                "source_ip": "203.0.113.5",
                "endpoint": "/api/v1/items",
                "method": "GET",
                "status_code": 200,
            },
        )
        assert resp.status_code == 202
        assert resp.json() == {"status": "accepted", "event_id": "ev-123"}
        api_mod.state.kafka.send.assert_awaited_once()

    def test_ingest_event_blocked_returns_403(self, client):
        api_mod.state.l1_cache["testclient"] = True
        resp = client.post(
            "/api/v1/events",
            json={"source_ip": "203.0.113.99", "endpoint": "/home"},
        )
        assert resp.status_code == 403
        assert resp.json()["detail"] == "IP blocked"

    def test_ingest_high_risk_event_calls_grpc(self, client):
        api_mod.state.grpc_stub.EvaluateEventsBatch = AsyncMock(
            return_value=threat_intel_pb2.BatchRiskResponse(
                results=[
                    threat_intel_pb2.RiskResponse(
                        event_id="ev-hr",
                        risk_score=60,
                        is_malicious=True,
                        tags=["TOR_EXIT_NODE"],
                    )
                ]
            )
        )
        resp = client.post(
            "/api/v1/events",
            json={
                "event_id": "ev-hr",
                "source_ip": "185.220.100.5",
                "endpoint": "/login",
                "method": "POST",
                "status_code": 401,
            },
        )
        assert resp.status_code == 202
        api_mod.state.grpc_stub.EvaluateEventsBatch.assert_awaited_once()
        sent_bytes = api_mod.state.kafka.send.call_args.kwargs["value"]
        sent_payload = json.loads(sent_bytes.decode("utf-8"))
        assert sent_payload["risk_score"] == 60
        assert sent_payload["tags"] == ["TOR_EXIT_NODE"]

    def test_ingest_kafka_error_returns_503(self, client):
        api_mod.state.kafka.send = AsyncMock(side_effect=KafkaError("broker down"))
        resp = client.post(
            "/api/v1/events",
            json={"source_ip": "203.0.113.5", "endpoint": "/home"},
        )
        assert resp.status_code == 503

    def test_ingest_batch_skips_blocked_ips(self, client, monkeypatch):
        monkeypatch.setattr(
            api_mod,
            "extract_source_ip",
            lambda req, proxies, explicit_ip=None: explicit_ip or "testclient",
        )
        api_mod.state.l1_cache["203.0.113.88"] = True
        resp = client.post(
            "/api/v1/events/batch",
            json={
                "events": [
                    {"source_ip": "203.0.113.88", "endpoint": "/home"},
                    {"source_ip": "203.0.113.10", "endpoint": "/home"},
                    {"source_ip": "203.0.113.11", "endpoint": "/about"},
                ]
            },
        )
        assert resp.status_code == 202
        assert resp.json() == {"status": "accepted", "accepted_count": 2}
        assert api_mod.state.kafka.send.await_count == 2

    def test_get_alerts_from_redis_cache(self, client):
        cached_payload = {"alerts": [{"alert_id": "a1"}], "limit": 50, "offset": 0}
        api_mod.state.redis.get = AsyncMock(return_value=json.dumps(cached_payload))
        resp = client.get("/api/v1/alerts")
        assert resp.status_code == 200
        assert resp.json() == cached_payload

    def test_get_alerts_invalid_source_ip_returns_422(self, client):
        api_mod.state.redis.get = AsyncMock(return_value=None)
        api_mod.state.pg_pool = MagicMock()
        resp = client.get("/api/v1/alerts?source_ip=not-an-ip")
        assert resp.status_code == 422

    def test_get_alerts_from_postgres_and_caches(self, client):
        now = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
        fake_conn = AsyncMock()
        fake_conn.fetch = AsyncMock(
            return_value=[
                {
                    "alert_id": "uuid-1",
                    "source_ip": "198.51.100.2",
                    "rule_triggered": "BRUTE_FORCE",
                    "severity": "HIGH",
                    "risk_score": 80,
                    "event_count": 12,
                    "metadata": '{"endpoint": "/login"}',
                    "created_at": now,
                }
            ]
        )
        acquire_ctx = MagicMock()
        acquire_ctx.__aenter__ = AsyncMock(return_value=fake_conn)
        acquire_ctx.__aexit__ = AsyncMock(return_value=False)
        fake_pool = MagicMock()
        fake_pool.acquire = MagicMock(return_value=acquire_ctx)
        api_mod.state.pg_pool = fake_pool

        resp = client.get("/api/v1/alerts?severity=high&limit=10&offset=0")
        assert resp.status_code == 200
        body = resp.json()
        assert len(body["alerts"]) == 1
        assert body["alerts"][0]["rule_triggered"] == "BRUTE_FORCE"
        api_mod.state.redis.set.assert_awaited_once()

    def test_copilot_ask_pg_unavailable(self, client):
        api_mod.state.pg_pool = None
        resp = client.post(
            "/api/v1/copilot/ask",
            json={"question": "What are the latest alerts?"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["mode"] == "unavailable"
        assert body["alerts_analyzed"] == 0
        assert "pg_pool" in body["answer"]

    def test_copilot_ask_with_mocked_pg_pool(self, client, monkeypatch):
        monkeypatch.delenv("LLM_API_KEY", raising=False)
        now = datetime(2026, 12, 20, 12, 0, 0, tzinfo=timezone.utc)
        fake_conn = AsyncMock()
        fake_conn.fetch = AsyncMock(
            return_value=[
                {
                    "alert_id": "uuid-2",
                    "source_ip": "198.51.100.77",
                    "rule_triggered": "SQLI_DETECTED",
                    "severity": "CRITICAL",
                    "risk_score": 95,
                    "event_count": 5,
                    "metadata": '{"ai_verdict": "malicious"}',
                    "created_at": now,
                }
            ]
        )
        acquire_ctx = MagicMock()
        acquire_ctx.__aenter__ = AsyncMock(return_value=fake_conn)
        acquire_ctx.__aexit__ = AsyncMock(return_value=False)
        fake_pool = MagicMock()
        fake_pool.acquire = MagicMock(return_value=acquire_ctx)
        api_mod.state.pg_pool = fake_pool

        resp = client.post(
            "/api/v1/copilot/ask",
            json={"question": "Summarize critical alerts"},
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["mode"] == "heuristic"
        assert body["alerts_analyzed"] == 1
        assert "SQLI_DETECTED" in body["answer"]
        assert "CRITICAL" in body["answer"]
