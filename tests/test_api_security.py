import json

import pytest
from fastapi.testclient import TestClient

from api import security
from api.main import app, state
from api.observability import JsonFormatter, redact
from api.security import RateLimiter
from api.store import AlertStore

client = TestClient(app)
UPI = {"timestamp": "2026-08-25T14:00:00", "sender_id": "USR0001", "receiver_id": "M1", "amount": 500}
CALL = {"timestamp": "2026-08-25T14:00:00", "user_id": "USR0001", "caller_number": "+92-3001234567",
        "transcript": "Please share OTP 483920 now"}
APK = {"sha256": "a" * 64, "status": "scanned", "permissions": ["android.permission.INTERNET"]}


@pytest.mark.parametrize("origin,allowed", [
    ("http://127.0.0.1:8501", True), ("https://evil.example", False), ("null", False)])
def test_cors_only_allows_local_origins(origin, allowed):
    r = client.get("/health", headers={"Origin": origin})
    assert r.headers.get("access-control-allow-origin") == (origin if allowed else None)
    assert "access-control-allow-credentials" not in r.headers


def test_preflight_works_and_carries_headers(monkeypatch):
    monkeypatch.setenv("FRAUD_SHIELD_API_KEY", "k")
    r = client.options("/predict/upi", headers={
        "Origin": "http://localhost:8501", "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type,x-api-key"})
    assert r.status_code == 200
    assert r.headers["x-frame-options"] == "DENY"


def test_security_headers_and_request_id():
    a, b = client.get("/health").headers, client.get("/health").headers
    assert (a["x-content-type-options"], a["x-frame-options"], a["referrer-policy"]) == ("nosniff", "DENY", "no-referrer")
    assert a["x-request-id"] != b["x-request-id"]


@pytest.mark.parametrize("configured,sent,status", [
    (None, None, 200), ("s3cret", None, 401), ("s3cret", "wrong", 401), ("s3cret", "s3cret", 200),
    ("", "", 401), ("", None, 401)])
def test_api_key(monkeypatch, configured, sent, status):
    if configured is not None:
        monkeypatch.setenv("FRAUD_SHIELD_API_KEY", configured)
    headers = {} if sent is None else {"X-API-Key": sent}
    assert client.get("/stats", headers=headers).status_code == status
    assert client.post("/predict/upi", json=UPI, headers=headers).status_code == status
    assert client.get("/docs", headers=headers).status_code == status
    assert client.get("/health").status_code == 200


def test_rate_limiter_window(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(security.time, "monotonic", lambda: now[0])
    limiter = RateLimiter(2, 60)
    assert [limiter.allow("a"), limiter.allow("a"), limiter.allow("a"), limiter.allow("b")] == [True, True, False, True]
    now[0] = 60
    assert limiter.allow("a")


def test_rate_limit_covers_key_guessing(monkeypatch):
    monkeypatch.setattr(security, "limiter", RateLimiter(1))
    monkeypatch.setenv("FRAUD_SHIELD_API_KEY", "k")
    assert [client.get("/stats").status_code for _ in range(2)] == [401, 429]


def test_body_limits():
    assert client.post("/predict/text", content=b"x" * 1_000_001).status_code == 413
    assert client.post("/predict/text", content=iter([b"{}"])).status_code == 411


@pytest.mark.parametrize("text,expected", [
    ("call +91-9876543210 now", "call ***10 now"),
    ("pay ravi.kumar@oksbi", "pay ra***@oksbi"),
    ("9876543210@ybl", "98***@ybl"),
    ("Aadhaar 1234 5678 9012", "Aadhaar ***12"),
    ("483920 is your OTP for Rs 5000", "*** is your OTP for Rs 5000"),
    ("OTP: 48-39-20", "OTP: ***"),
    ("Amount Rs 75,000 is 5.0x your average (Rs 15,000)", "Amount Rs 75,000 is 5.0x your average (Rs 15,000)"),
    ("Transaction at 23:30 on 2026-08-25T23:30:00", "Transaction at 23:30 on 2026-08-25T23:30:00"),
])
def test_redact(text, expected):
    assert redact({"a": [text]}) == {"a": [expected]}


def test_stored_alerts_are_masked_but_the_reply_is_not():
    assert "+92-3001234567" in client.post("/predict/voice", json=CALL).text
    stored = client.get("/alerts/recent?limit=1").text
    assert "3001234567" not in stored and "483920" not in stored
    assert "***67" in stored
    assert client.get("/alerts/export").json()["alerts"][-1]["type"] == "voice"
    assert client.get("/alerts/recent?limit=0").status_code == 422


def test_alerts_survive_a_restart(tmp_path):
    path = str(tmp_path / "a.db")
    AlertStore(path).add("upi", "t", "9876543210", {"is_fraud": True, "risk_score": 0.9})
    again = AlertStore(path)
    assert again.recent() == [{"type": "upi", "timestamp": "t", "user_id": "***10",
                               "result": {"is_fraud": True, "risk_score": 0.9}}]
    assert again.counts()["fraud_detected"] == 1


def test_errors_reveal_nothing(monkeypatch, caplog):
    def boom(_):
        raise RuntimeError("failed for +91-9876543210")
    monkeypatch.setattr(state.upi_detector, "predict", boom)
    r = client.post("/predict/upi", json=UPI)
    assert r.status_code == 500 and set(r.json()) == {"detail", "request_id"}
    lines = [json.loads(JsonFormatter().format(rec)) for rec in caplog.records if rec.name == "fraud_shield"]
    failure = next(line for line in lines if line["message"] == "unhandled error")
    assert failure["request_id"] == r.json()["request_id"]
    assert "9876543210" not in json.dumps(lines) and "***10" in failure["trace"]


def test_browser_utc_time_is_read_as_indian_time():
    client.post("/predict/upi", json=UPI)
    r = client.post("/predict/upi", json={**UPI, "timestamp": "2026-08-25T19:00:00.000Z"})
    assert r.status_code == 200
    late = next(f for f in state.upi_detector.predict({**UPI, "timestamp": "2026-08-26T00:30:00"})["top_features"]
                if f["feature"] == "late_night")
    assert late in r.json()["top_features"]


@pytest.mark.parametrize("change", [
    {"timestamp": "yesterday"}, {"timestamp": "0001-01-01T00:00:00Z"}, {"amount": -1}, {"amount": "NaN"},
    {"receiver_name": "x" * 201}])
def test_bad_input_is_refused(change):
    assert client.post("/predict/upi", json={**UPI, **change}).status_code == 422


def test_predict_apk():
    r = client.post("/predict/apk", json={
        **APK, "permissions": ["android.permission." + p for p in ("INTERNET", "READ_SMS")],
        "indicators": {"suspicious_endpoint": ["telegram_bot: hxxps://api[.]telegram[.]org/"]}, "urls": [], "size": 1})
    assert r.status_code == 200 and r.json()["is_fraud"] and r.json()["sha256"] == APK["sha256"]
    assert {"sms_exfil_combo", "hardcoded_webhook"} == {f["feature"] for f in r.json()["top_features"]}
    assert client.get("/alerts/recent?limit=1").json()["alerts"][0]["result"]["sha256"] == APK["sha256"]


@pytest.mark.parametrize("bad", [
    {"urls": [{"url": "https://bad.example"}]}, {"sha256": "x"}, {"indicators": {"a": ["x" * 501]}}])
def test_predict_apk_refuses(bad):
    assert client.post("/predict/apk", json={**APK, **bad}).status_code == 422


def test_unified_accepts_an_app_and_refuses_nothing():
    r = client.post("/predict/unified", json={"upi_transaction": UPI, "apk": APK})
    assert r.status_code == 200 and set(r.json()["modal_scores"]) == {"upi", "apk"}
    assert client.post("/predict/unified", json={}).status_code == 422


def test_indian_mobile_with_hyphen_is_normal():
    r = client.post("/predict/voice", json={**CALL, "caller_number": "+91-9876543210"}).json()
    assert "caller_number" not in {f["feature"] for f in r["top_features"] if f["contribution"] > 0}


def test_dashboard_is_served():
    assert "<!DOCTYPE html>" in client.get("/").text


def test_upi_history_is_loaded():
    """Needs data/: run scripts/bootstrap_data.py first."""
    assert state.upi_detector.user_profiles["USR0001"].transaction_count == 50
