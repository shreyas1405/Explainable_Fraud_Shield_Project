import json

import pytest

from ml.apk_indicator_adapter import load_report, score_apk, score_report

P = "android.permission."


def apk(perms=(), status="scanned", **indicators):
    return {"file": "a.apk", "sha256": "0" * 64, "status": status,
            "permissions": [P + p for p in perms], "indicators": indicators}


def names(result):
    return {f["feature"] for f in result["top_features"]}


def test_clean_app_is_minimal():
    r = score_apk(apk(["INTERNET"]))
    assert (r["risk_score"], r["risk_level"], r["action"], r["explanations"]) == (0, "MINIMAL", "ALLOW", [])


def test_sms_needs_a_way_out_to_be_an_exfil_combo():
    assert score_apk(apk(["RECEIVE_SMS"]))["risk_level"] == "LOW"
    assert score_apk(apk(["RECEIVE_SMS", "INTERNET"]))["risk_level"] == "MEDIUM"


def test_sms_stealer_with_telegram_is_fraud():
    r = score_apk(apk(["READ_SMS", "INTERNET"], suspicious_endpoint=["telegram_bot: hxxps://api[.]telegram[.]org/"]))
    assert r["is_fraud"] and r["risk_level"] == "HIGH"
    assert names(r) == {"sms_exfil_combo", "hardcoded_webhook"}
    assert any("telegram bot" in e for e in r["explanations"])


def test_banking_trojan_is_blocked():
    r = score_apk(apk(["READ_SMS", "INTERNET", "SYSTEM_ALERT_WINDOW", "REQUEST_INSTALL_PACKAGES"],
                      accessibility_service=["x"], dynamic_dex_loading=["x"], upi_hardcoded_payee=["x"]))
    assert r["action"] == "BLOCK_INSTALL"
    assert {"accessibility_overlay_combo", "upi_intent_redirect"} <= names(r)


def test_shop_that_starts_upi_payments_is_not_flagged():
    r = score_apk(apk(["INTERNET"], upi_payment_link=["x"], upi_app_reference=["com.phonepe.app"]))
    assert r["action"] == "ALLOW" and not r["is_fraud"]


@pytest.mark.parametrize("signature,flagged", [
    ({"verified": True, "debug_certificate": False}, False), ({"verified": True, "debug_certificate": True}, True),
    ({"verified": False}, True), (None, False)])
def test_signature(signature, flagged):
    r = score_apk({**apk(["INTERNET"]), "signature": signature})
    assert ("debug_or_test_cert" in names(r)) == flagged
    assert r["action"] == "ALLOW"


def test_code_loader():
    assert "dynamic_dex_loader" in names(score_apk(apk(dynamic_dex_loading=["x"])))


@pytest.mark.parametrize("status", ["failed", "partial", None])
def test_unreadable_app_never_looks_safe(status):
    r = score_apk(apk(status=status))
    assert (r["risk_level"], r["action"]) == ("UNKNOWN", "REVIEW")


def test_report_loading(tmp_path):
    path = tmp_path / "r.json"
    path.write_text(json.dumps({"status": "awaiting_samples", "apks": []}))
    assert score_report(load_report(path)) == {"scan_status": "awaiting_samples", "results": []}
    path.write_text(json.dumps({"apks": [{"urls": ["HTTPS://bad.example"]}]}))
    with pytest.raises(ValueError, match="live URLs"):
        load_report(path)
    path.write_text("[]")
    with pytest.raises(ValueError, match="apks"):
        load_report(path)
