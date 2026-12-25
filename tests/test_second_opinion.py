import json
import shutil

import pytest
from fastapi.testclient import TestClient

from api.main import app, state
from ml import ml_model
from ml.second_opinion import SecondOpinion

client = TestClient(app)
AT = {"timestamp": "2026-08-25T14:00:00"}
# A victim sending money from their own phone: the rules allow it, the model does not.
PAY = {**AT, "sender_id": "USR0001", "receiver_id": "M1", "amount": 90000, "is_new_beneficiary": True, "device_id": "DEV_0001_001"}
CALL = {**AT, "user_id": "USR0001", "caller_number": "+91-9876543210", "is_known_contact": False,
        "transcript": "You are under digital arrest. Transfer your balance to the safe account."}
TEXT = {**AT, "user_id": "USR0001", "sender": "+91-9876543210", "content": "Your KYC is expired, account blocked today https://kyc-update.in"}
CASES = [("upi", PAY), ("voice", CALL), ("text", TEXT), ("unified", {"upi_transaction": PAY, "voice_call": CALL}),
         ("unified", {"upi_transaction": PAY, "voice_call": CALL, "text_message": TEXT}), ("unified", {"text_message": TEXT})]


class Fixed(SecondOpinion):
    """A model that is always completely sure of one answer."""
    def __init__(self, scam):
        super().__init__()
        for model in self.models.values():
            model.weights, model.bias = {}, 700.0 if scam else -700.0


def decide(monkeypatch, opinion, path, body):
    monkeypatch.setattr(state, "second_opinion", opinion)
    state.upi_detector.recent_transactions.clear()
    state.voice_detector.recent_calls.clear()
    state.fusion_engine.recent_events.clear()
    r = client.post(f"/predict/{path}", json=body)
    assert r.status_code == 200
    reply = r.json()
    reply.pop("processing_time_ms")
    return reply.pop("second_opinion"), reply


@pytest.mark.parametrize("path,body", CASES)
def test_it_cannot_change_the_decision(monkeypatch, tmp_path, path, body):
    nothing, rules = decide(monkeypatch, SecondOpinion(tmp_path), path, body)
    assert nothing is None
    for scam in (True, False):
        opinion, reply = decide(monkeypatch, Fixed(scam), path, body)
        assert opinion["leans_scam"] is scam and reply == rules
        assert opinion["agrees_with_rules"] == (scam == rules["is_fraud"])


def test_it_can_disagree_and_says_why(monkeypatch):
    opinion, reply = decide(monkeypatch, SecondOpinion(), "upi", PAY)
    assert opinion["leans_scam"] and not reply["is_fraud"] and not opinion["agrees_with_rules"]
    assert opinion["score"] >= opinion["cutoff"] and "new payee" in opinion["reasons"]


def test_no_opinion_where_the_model_has_no_training(monkeypatch):
    assert decide(monkeypatch, SecondOpinion(), "unified", {"voice_call": CALL, "text_message": TEXT})[0] is None
    apk = {"sha256": "a" * 64, "status": "scanned"}
    assert decide(monkeypatch, SecondOpinion(), "unified", {"apk": apk})[0] is None
    assert client.post("/predict/apk", json=apk).json()["second_opinion"] is None


def test_an_altered_model_or_a_crash_only_removes_the_opinion(monkeypatch, tmp_path, caplog):
    for f in ml_model.MODEL_DIR.glob("*.json"):
        shutil.copy(f, tmp_path)
    spec = json.loads((tmp_path / "text.json").read_text())
    (tmp_path / "text.json").write_text(json.dumps({**spec, "bias": 99}))
    assert decide(monkeypatch, SecondOpinion(tmp_path), "text", TEXT)[0] is None
    assert "SHA-256" in caplog.text
    broken = SecondOpinion()
    monkeypatch.setattr(broken, "_judge", lambda *a: 1 / 0)
    assert decide(monkeypatch, broken, "text", TEXT)[0] is None


def test_it_is_stored_with_the_alert_and_masked(monkeypatch):
    decide(monkeypatch, SecondOpinion(), "text", {**TEXT, "content": TEXT["content"] + " call 9876543210"})
    stored = client.get("/alerts/recent?limit=1")
    assert stored.json()["alerts"][0]["result"]["second_opinion"]["leans_scam"] in (True, False)
    assert "9876543210" not in stored.text
