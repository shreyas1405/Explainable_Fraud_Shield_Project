import asyncio
import hashlib
import io
import json
import logging
from pathlib import Path

import pytest
import redis
from fastapi.testclient import TestClient

from api import security
from api.main import app
from api.observability import JsonFormatter

client = TestClient(app)
ROOT = Path(__file__).resolve().parent.parent
AT = {"timestamp": "2026-08-25T14:00:00"}


def value(name):
    for line in client.get("/metrics").text.splitlines():
        if line.startswith(name + " "):
            return float(line.split()[-1])
    return 0.0


def test_predictions_and_latency_are_counted():
    body = {**AT, "user_id": "USR0001", "sender": "+91-9876543210", "content": "Reached home, call you later"}
    decision = 'fraud_predictions_total{decision="ALLOW",modality="text"}'
    seconds = 'fraud_latency_seconds_count{modality="text"}'
    before = value(decision), value(seconds)
    assert client.post("/predict/text", json=body).json()["action"] == "ALLOW"
    assert (value(decision), value(seconds)) == (before[0] + 1, before[1] + 1)


def test_apk_signals_are_counted():
    apk = {"sha256": "a" * 64, "status": "scanned", "permissions": ["android.permission.READ_SMS", "android.permission.RECEIVE_SMS"]}
    signals = [f["feature"] for f in client.post("/predict/apk", json=apk).json()["top_features"]]
    assert signals
    before = value(f'apk_indicators_scored_total{{indicator="{signals[0]}"}}')
    client.post("/predict/apk", json=apk)
    assert value(f'apk_indicators_scored_total{{indicator="{signals[0]}"}}') == before + 1


def test_refusals_are_counted(monkeypatch):
    before = value("rate_limit_hits_total")
    monkeypatch.setattr(security, "limiter", security.RateLimiter(0))
    assert client.get("/stats").status_code == 429
    monkeypatch.undo()
    assert value("rate_limit_hits_total") == before + 1


def test_metrics_need_the_key_and_hold_no_personal_data(monkeypatch):
    client.post("/predict/upi", json={**AT, "sender_id": "9876543210", "receiver_id": "ravi@okaxis", "amount": 5})
    text = client.get("/metrics").text
    assert "9876543210" not in text and "ravi" not in text
    monkeypatch.setenv("FRAUD_SHIELD_API_KEY", "test-key")
    assert client.get("/metrics").status_code == 401
    assert client.get("/metrics", headers={"X-API-Key": "test-key"}).status_code == 200


def test_logs_are_json_and_masked_wherever_the_data_hides():
    out = io.StringIO()
    handler = logging.StreamHandler(out)
    handler.setFormatter(JsonFormatter())
    log = logging.Logger("fraud_shield")
    log.addHandler(handler)
    log.info("call from %s", "+91-9876543210", extra={"fields": {"payee": "ravi.kumar@okaxis", "request_id": "1234567890ab"}})
    try:
        raise ValueError("card 4111 1111 1111 1111, OTP is 482913\nsecond line")
    except ValueError:
        log.exception("failed")
    lines = out.getvalue().splitlines()
    assert len(lines) == 2  # a line break in the data cannot forge a second entry
    first, second = map(json.loads, lines)
    assert first["request_id"] == "1234567890ab" and first["payee"] == "ra***@okaxis"
    assert {"time", "level", "logger", "message"} <= first.keys() and "ValueError" in second["trace"]
    for secret in ("9876543210", "ravi.kumar", "4111 1111", "482913"):
        assert secret not in out.getvalue()


class FakeRedis:
    def __init__(self, broken=False):
        self.sets, self.calls, self.broken = {}, [], broken

    def pipeline(self):
        return self

    async def __aenter__(self):
        self.calls = []
        return self

    async def __aexit__(self, *_):
        pass

    def zremrangebyscore(self, key, low, high):
        self.calls.append(lambda: self.sets.update({key: {m: s for m, s in self.sets.get(key, {}).items() if s > high}}))
        return self

    def zcard(self, key):
        self.calls.append(lambda: len(self.sets.get(key, {})))
        return self

    def zadd(self, key, members):
        self.calls.append(lambda: self.sets.setdefault(key, {}).update(members))
        return self

    def expire(self, *_):
        self.calls.append(lambda: None)
        return self

    async def execute(self):
        if self.broken:
            raise redis.ConnectionError("down")
        return [call() for call in self.calls]


@pytest.mark.parametrize("broken", [False, True])
def test_shared_limit_and_fallback_when_redis_is_down(monkeypatch, broken):
    monkeypatch.setattr(security, "shared", FakeRedis(broken))
    monkeypatch.setattr(security, "limiter", security.RateLimiter(2))

    async def ask():
        return [await security.allowed(c) for c in ("a", "a", "a", "b")]
    assert asyncio.run(ask()) == [True, True, False, True]


def test_the_model_manifest_matches_the_files():
    """The container refuses to start when this does not hold."""
    lines = dict(reversed(line.split("  ")) for line in (ROOT / "models/models.sha256").read_text().splitlines())
    assert lines == {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (ROOT / "models").glob("*.json")}
