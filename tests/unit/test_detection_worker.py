"""Unit tests for services/detection-worker/app/worker.py."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from unittest.mock import AsyncMock, MagicMock

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def _load_worker_module():
    spec = importlib.util.spec_from_file_location(
        "detection_worker_mod",
        ROOT / "services" / "detection-worker" / "app" / "worker.py",
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


worker_mod = _load_worker_module()
DetectionEngine = worker_mod.DetectionEngine


def _make_redis_mock(zcard_count=1, pfcount=1, incr_count=1, cooldown_acquired=True):
    redis = MagicMock()
    def _make_pipe(*args, **kwargs):
        pipe = MagicMock()
        pipe._is_ddos = False
        pipe.__aenter__ = AsyncMock(return_value=pipe)
        pipe.__aexit__ = AsyncMock(return_value=False)
        pipe.zadd = MagicMock()
        pipe.zremrangebyscore = MagicMock()
        pipe.zcard = MagicMock()
        pipe.expire = MagicMock()

        def _incr(*a, **kw):
            pipe._is_ddos = True

        pipe.incr = MagicMock(side_effect=_incr)
        pipe.execute = AsyncMock(
            side_effect=lambda: [incr_count, True] if pipe._is_ddos else [1, 0, zcard_count, True]
        )
        return pipe

    redis.pipeline = MagicMock(side_effect=_make_pipe)

    redis.pfadd = AsyncMock(return_value=1)
    redis.expire = AsyncMock(return_value=True)
    redis.pfcount = AsyncMock(return_value=pfcount)
    redis.incr = AsyncMock(return_value=incr_count)
    redis.set = AsyncMock(
        side_effect=lambda key, *args, **kwargs: (
            cooldown_acquired if str(key).startswith("alert_cooldown:") else True
        )
    )
    redis.publish = AsyncMock(return_value=1)
    return redis


def _make_pg_pool_mock():
    conn = AsyncMock()
    conn.execute = AsyncMock(return_value="INSERT 0 1")
    acquire_ctx = MagicMock()
    acquire_ctx.__aenter__ = AsyncMock(return_value=conn)
    acquire_ctx.__aexit__ = AsyncMock(return_value=False)
    pool = MagicMock()
    pool.acquire = MagicMock(return_value=acquire_ctx)
    return pool, conn


class TestDetectionEngine:
    @pytest.mark.asyncio
    async def test_rule1_brute_force_triggers_alert(self):
        redis = _make_redis_mock(zcard_count=10)
        pool, conn = _make_pg_pool_mock()
        engine = DetectionEngine(redis, pool)

        await engine.evaluate(
            {
                "event_id": "e1",
                "source_ip": "198.51.100.10",
                "endpoint": "/login",
                "status_code": 401,
                "risk_score": 20,
            }
        )

        redis.publish.assert_awaited_once_with(worker_mod.INVALIDATE_CHANNEL, "198.51.100.10")
        conn.execute.assert_awaited_once()
        args = conn.execute.call_args.args
        assert args[1] == "198.51.100.10"
        assert args[2] == "BRUTE_FORCE"
        assert args[3] == "HIGH"
        assert args[4] == 80  # max(20, 80)

    @pytest.mark.asyncio
    async def test_rule1_below_threshold_no_alert(self):
        redis = _make_redis_mock(zcard_count=9)
        pool, conn = _make_pg_pool_mock()
        engine = DetectionEngine(redis, pool)

        await engine.evaluate(
            {
                "event_id": "e2",
                "source_ip": "198.51.100.10",
                "endpoint": "/api/auth/token",
                "status_code": 403,
            }
        )

        redis.publish.assert_not_called()
        conn.execute.assert_not_called()

    @pytest.mark.asyncio
    async def test_rule2_reconnaissance_triggers_alert(self):
        redis = _make_redis_mock(pfcount=25)
        pool, conn = _make_pg_pool_mock()
        engine = DetectionEngine(redis, pool)

        await engine.evaluate(
            {
                "event_id": "e3",
                "source_ip": "203.0.113.50",
                "endpoint": "/api/v1/users/25",
                "status_code": 404,
                "risk_score": 10,
            }
        )

        conn.execute.assert_awaited_once()
        args = conn.execute.call_args.args
        assert args[2] == "API_SCRAPING"
        assert args[3] == "MEDIUM"
        assert args[4] == 70

    @pytest.mark.asyncio
    async def test_rule3_volumetric_ddos_triggers_alert(self):
        redis = _make_redis_mock(incr_count=201)
        pool, conn = _make_pg_pool_mock()
        engine = DetectionEngine(redis, pool)

        await engine.evaluate(
            {
                "event_id": "e4",
                "source_ip": "203.0.113.99",
                "endpoint": "/",
                "status_code": 200,
                "risk_score": 0,
            }
        )

        conn.execute.assert_awaited_once()
        args = conn.execute.call_args.args
        assert args[2] == "VOLUMETRIC_DDOS"
        assert args[3] == "CRITICAL"
        assert args[4] == 95

    @pytest.mark.asyncio
    async def test_alert_cooldown_deduplicates_pg_insert(self):
        redis = _make_redis_mock(incr_count=250, cooldown_acquired=False)
        pool, conn = _make_pg_pool_mock()
        engine = DetectionEngine(redis, pool)

        await engine.evaluate(
            {
                "event_id": "e5",
                "source_ip": "203.0.113.99",
                "endpoint": "/",
                "status_code": 200,
            }
        )

        # Still blocks & publishes invalidation, but skips PG insert
        redis.publish.assert_awaited_once()
        conn.execute.assert_not_called()

    @pytest.mark.asyncio
    async def test_dlq_routing(self):
        producer = AsyncMock()
        producer.send_and_wait = AsyncMock(return_value=None)
        raw = b"{bad-json"

        await worker_mod._send_to_dlq(
            producer, "raw-security-events-dlq", raw, "JSONDecodeError"
        )

        producer.send_and_wait.assert_awaited_once()
        topic = producer.send_and_wait.call_args.args[0]
        value = producer.send_and_wait.call_args.kwargs["value"]
        assert topic == "raw-security-events-dlq"
        decoded = json.loads(value.decode("utf-8"))
        assert decoded["error"] == "JSONDecodeError"
        assert decoded["raw"] == "{bad-json"
