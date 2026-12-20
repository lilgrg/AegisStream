"""Unit tests for services/threat-intel-grpc/app/server.py."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from unittest.mock import MagicMock

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from shared.proto import threat_intel_pb2  # noqa: E402


def _load_server_module():
    spec = importlib.util.spec_from_file_location(
        "threat_intel_server",
        ROOT / "services" / "threat-intel-grpc" / "app" / "server.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


server_mod = _load_server_module()
CidrMatcher = server_mod.CidrMatcher
RiskScorerServicer = server_mod.RiskScorerServicer


class TestCidrMatcher:
    def test_matches_and_misses_cidr(self):
        matcher = CidrMatcher(["185.220.100.0/24", " ", ""])
        assert matcher.contains("185.220.100.42") is True
        assert matcher.contains("185.220.101.42") is False
        assert matcher.contains("8.8.8.8") is False

    def test_invalid_ip_returns_false(self):
        matcher = CidrMatcher(["10.0.0.0/8"])
        assert matcher.contains("not-an-ip") is False
        assert matcher.contains("") is False

    def test_ipaddress_fallback(self, monkeypatch):
        monkeypatch.setattr(server_mod, "_HAS_PYTRICIA", False)
        matcher = CidrMatcher(["192.168.1.0/24"])
        assert matcher._pyt is None
        assert matcher.contains("192.168.1.100") is True
        assert matcher.contains("192.168.2.100") is False
        assert matcher.contains("invalid") is False


class TestRiskScorerServicer:
    @pytest.fixture
    def servicer(self):
        matcher = CidrMatcher(server_mod.DEFAULT_TOR_CIDRS)
        return RiskScorerServicer(matcher)

    @pytest.mark.asyncio
    async def test_clean_event(self, servicer):
        req = threat_intel_pb2.EventRequest(
            event_id="ev-1",
            source_ip="203.0.113.10",
            endpoint="/api/v1/health",
            user_agent="Mozilla/5.0",
            payload_snippet="",
        )
        resp = await servicer.EvaluateEvent(req, MagicMock())
        assert resp.event_id == "ev-1"
        assert resp.risk_score == 0
        assert resp.is_malicious is False
        assert list(resp.tags) == []

    @pytest.mark.asyncio
    async def test_tor_exit_node_scoring(self, servicer):
        req = threat_intel_pb2.EventRequest(
            event_id="ev-tor",
            source_ip="185.220.100.99",
            endpoint="/login",
            user_agent="curl/8.0",
            payload_snippet="",
        )
        resp = await servicer.EvaluateEvent(req, MagicMock())
        assert resp.risk_score == 60
        assert resp.is_malicious is True
        assert list(resp.tags) == ["TOR_EXIT_NODE"]

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "payload",
        [
            "username=admin' OR '1'='1",
            "id=1 UNION SELECT username, password FROM users",
            "q=1; DROP TABLE users-- ",
            "cmd=xp_cmdshell('whoami')",
        ],
    )
    async def test_sqli_scoring(self, servicer, payload):
        req = threat_intel_pb2.EventRequest(
            event_id="ev-sqli",
            source_ip="203.0.113.10",
            endpoint="/login",
            user_agent="Mozilla/5.0",
            payload_snippet=payload,
        )
        resp = await servicer.EvaluateEvent(req, MagicMock())
        assert resp.risk_score == 50
        assert resp.is_malicious is True
        assert "SQLI_PATTERN" in resp.tags

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "payload",
        [
            "<script>alert(1)</script>",
            "javascript:alert(document.cookie)",
            "<img src=x onerror=alert(1)>",
            "<iframe src='https://evil.example'></iframe>",
        ],
    )
    async def test_xss_scoring_below_malicious_threshold(self, servicer, payload):
        req = threat_intel_pb2.EventRequest(
            event_id="ev-xss",
            source_ip="203.0.113.10",
            endpoint="/search",
            user_agent="Mozilla/5.0",
            payload_snippet=payload,
        )
        resp = await servicer.EvaluateEvent(req, MagicMock())
        assert resp.risk_score == 40
        assert resp.is_malicious is False
        assert "XSS_PATTERN" in resp.tags

    @pytest.mark.asyncio
    async def test_combined_score_capped_at_100(self, servicer):
        req = threat_intel_pb2.EventRequest(
            event_id="ev-combo",
            source_ip="185.220.101.5",
            endpoint="/login",
            user_agent="<script>alert(1)</script>",
            payload_snippet="UNION SELECT * FROM users",
        )
        resp = await servicer.EvaluateEvent(req, MagicMock())
        assert resp.risk_score == 100
        assert resp.is_malicious is True
        assert set(resp.tags) == {"TOR_EXIT_NODE", "SQLI_PATTERN", "XSS_PATTERN"}

    @pytest.mark.asyncio
    async def test_evaluate_events_batch(self, servicer):
        batch = threat_intel_pb2.BatchEventRequest(
            events=[
                threat_intel_pb2.EventRequest(
                    event_id="b-1",
                    source_ip="203.0.113.1",
                    endpoint="/home",
                ),
                threat_intel_pb2.EventRequest(
                    event_id="b-2",
                    source_ip="199.249.230.12",
                    endpoint="/login",
                    payload_snippet="OR 1=1",
                ),
            ]
        )
        resp = await servicer.EvaluateEventsBatch(batch, MagicMock())
        assert len(resp.results) == 2
        assert resp.results[0].event_id == "b-1"
        assert resp.results[0].risk_score == 0
        assert resp.results[1].event_id == "b-2"
        assert resp.results[1].risk_score == 100
        assert resp.results[1].is_malicious is True
