"""Unit tests for services/ai-triage-agent/app/agent.py."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock, patch

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_agent_module():
    spec = importlib.util.spec_from_file_location(
        "ai_triage_agent_app",
        ROOT / "services" / "ai-triage-agent" / "app" / "agent.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


agent_mod = _load_agent_module()
TriageAgent = agent_mod.TriageAgent


def _make_pg_pool():
    fake_conn = AsyncMock()
    fake_conn.execute = AsyncMock()
    acquire_ctx = MagicMock()
    acquire_ctx.__aenter__ = AsyncMock(return_value=fake_conn)
    acquire_ctx.__aexit__ = AsyncMock(return_value=False)
    fake_pool = MagicMock()
    fake_pool.acquire = MagicMock(return_value=acquire_ctx)
    return fake_pool, fake_conn


def _make_redis():
    r = AsyncMock()
    r.set = AsyncMock()
    r.publish = AsyncMock()
    r.sadd = AsyncMock()
    return r


class TestTriageAgentHeuristics:
    @pytest.mark.asyncio
    async def test_heuristic_malicious_on_exploit_pattern(self):
        agent = TriageAgent(redis_client=_make_redis(), pg_pool=None, llm_api_key="")
        res = await agent.analyze_event(
            {
                "source_ip": "198.51.100.10",
                "rule_triggered": "SQLI_DETECTED",
                "severity": "HIGH",
                "risk_score": 80,
                "payload_snippet": "id=1 UNION SELECT username, password FROM users",
            }
        )
        assert res["ai_verdict"] == "malicious"
        assert res["ai_confidence"] == 0.92
        assert "198.51.100.10" in res["ai_summary"]

    @pytest.mark.asyncio
    async def test_heuristic_suspicious_and_benign(self):
        agent = TriageAgent(redis_client=_make_redis(), pg_pool=None, llm_api_key="")
        suspicious = await agent.analyze_event(
            {
                "source_ip": "198.51.100.11",
                "rule_triggered": "BRUTE_FORCE",
                "severity": "HIGH",
                "risk_score": 78,
                "payload_snippet": "POST /login",
            }
        )
        assert suspicious["ai_verdict"] == "suspicious"
        assert suspicious["ai_confidence"] == 0.78

        benign = await agent.analyze_event(
            {
                "source_ip": "198.51.100.12",
                "rule_triggered": "INFO_EVENT",
                "severity": "LOW",
                "risk_score": 15,
                "payload_snippet": "GET /health",
            }
        )
        assert benign["ai_verdict"] == "benign"
        assert benign["ai_confidence"] == 0.65

    @pytest.mark.asyncio
    async def test_llm_error_falls_back_to_heuristic(self):
        agent = TriageAgent(
            redis_client=_make_redis(),
            pg_pool=None,
            llm_api_key="sk-test-key",
        )
        with patch.object(
            agent_mod.httpx.AsyncClient,
            "post",
            new=AsyncMock(side_effect=RuntimeError("LLM timeout")),
        ):
            res = await agent.analyze_event(
                {
                    "source_ip": "198.51.100.13",
                    "rule_triggered": "CRITICAL_RULE",
                    "severity": "CRITICAL",
                    "risk_score": 96,
                    "payload_snippet": "",
                }
            )
        assert res["ai_verdict"] == "malicious"
        assert res["ai_confidence"] == 0.92


class TestTriageAgentPersistenceAndResponse:
    @pytest.mark.asyncio
    async def test_process_event_updates_pg_and_blocks_malicious_ip(self):
        fake_redis = _make_redis()
        fake_pool, fake_conn = _make_pg_pool()
        agent = TriageAgent(redis_client=fake_redis, pg_pool=fake_pool, llm_api_key="")

        triage = await agent.process_event(
            {
                "source_ip": "203.0.113.50",
                "rule_triggered": "SQLI_DETECTED",
                "severity": "CRITICAL",
                "risk_score": 95,
                "payload_snippet": "q=1; union select 1",
            }
        )

        assert triage["ai_verdict"] == "malicious"
        fake_conn.execute.assert_awaited_once()
        sql, metadata_json, ip, rule = fake_conn.execute.await_args.args
        assert "UPDATE security_alerts" in sql
        assert json.loads(metadata_json)["ai_verdict"] == "malicious"
        assert ip == "203.0.113.50"
        assert rule == "SQLI_DETECTED"

        fake_redis.set.assert_awaited_once_with(
            "blocklist:203.0.113.50", "1", ex=86400
        )
        fake_redis.publish.assert_awaited_once_with(
            "aegis:cache:invalidate", "203.0.113.50"
        )
        fake_redis.sadd.assert_awaited_once_with(
            "aegis:threat_feed:cidrs", "203.0.113.50/32"
        )

    @pytest.mark.asyncio
    async def test_process_event_does_not_block_benign_ip(self):
        fake_redis = _make_redis()
        fake_pool, fake_conn = _make_pg_pool()
        agent = TriageAgent(redis_client=fake_redis, pg_pool=fake_pool, llm_api_key="")

        triage = await agent.process_event(
            {
                "source_ip": "203.0.113.51",
                "rule_triggered": "INFO_EVENT",
                "severity": "LOW",
                "risk_score": 10,
                "payload_snippet": "GET /",
            }
        )

        assert triage["ai_verdict"] == "benign"
        fake_conn.execute.assert_awaited_once()
        fake_redis.set.assert_not_awaited()
        fake_redis.publish.assert_not_awaited()
        fake_redis.sadd.assert_not_awaited()
