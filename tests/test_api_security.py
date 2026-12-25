import pytest
from fastapi.testclient import TestClient

from api.main import app, state

client = TestClient(app)


@pytest.mark.parametrize("origin,allowed", [
    ("http://127.0.0.1:8080", True), ("https://evil.example", False), ("null", False)])
def test_cors_only_allows_local_origins(origin, allowed):
    r = client.get("/health", headers={"Origin": origin})
    assert r.headers.get("access-control-allow-origin") == (origin if allowed else None)
    assert "access-control-allow-credentials" not in r.headers


def test_frontend_post_preflight_works():
    r = client.options("/predict/upi", headers={
        "Origin": "http://localhost:8080", "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type"})
    assert r.status_code == 200
    assert r.headers["x-frame-options"] == "DENY"


def test_security_headers():
    h = client.get("/health").headers
    assert (h["x-content-type-options"], h["x-frame-options"], h["referrer-policy"]) == ("nosniff", "DENY", "no-referrer")


def test_upi_history_is_loaded():
    """Needs data/: run scripts/bootstrap_data.py first."""
    assert state.upi_detector.user_profiles["USR0001"].transaction_count == 50
