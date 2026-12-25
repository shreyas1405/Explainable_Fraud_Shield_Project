"""End-to-end test that validates all modules work together."""
import sys
import os
os.environ.setdefault("FRAUD_SHIELD_DB", ":memory:")
import json
import time
from datetime import datetime

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from fastapi.testclient import TestClient
from api.main import app

client = TestClient(app)


def print_header(text):
    print("\n" + "=" * 60)
    print(f"  {text}")
    print("=" * 60)


def test_module(name, fn):
    print(f"\n[TEST] {name}...", end=" ")
    try:
        fn()
        print("PASS")
        return True
    except Exception as e:
        print(f"FAIL: {e}")
        return False


def t_health():
    r = client.get("/health")
    assert r.status_code == 200
    assert r.json()["status"] == "healthy"


def t_upi_fraud():
    payload = {
        "timestamp": datetime.now().isoformat(),
        "sender_id": "USR0001",
        "receiver_id": "UNK99999",
        "receiver_name": "Unknown",
        "amount": 75000,
        "currency": "INR",
        "merchant_category": "transfer_p2p",
        "location": "Dubai",
        "is_new_beneficiary": True,
        "is_new_device": True,
        "device_id": "DEV_NEW",
        "is_international": True,
        "is_late_night": True,
        "transaction_type": "p2p"
    }
    r = client.post("/predict/upi", json=payload)
    assert r.status_code == 200
    result = r.json()
    assert result["risk_score"] > 0.5, f"Expected risk > 0.5, got {result['risk_score']}"
    assert result["is_fraud"] == True
    assert len(result["explanations"]) > 0


def t_upi_legit():
    payload = {
        "timestamp": "2026-08-25T14:00:00",
        "sender_id": "USR0001",
        "receiver_id": "MERCH12345",
        "receiver_name": "Grocery Store",
        "amount": 500,
        "currency": "INR",
        "merchant_category": "grocery",
        "location": "Mumbai",
        "is_new_beneficiary": False,
        "is_new_device": False,
        "device_id": "DEV_0001_001",
        "is_international": False,
        "is_late_night": False,
        "transaction_type": "p2m"
    }
    r = client.post("/predict/upi", json=payload)
    assert r.status_code == 200
    result = r.json()
    assert result["risk_score"] < 0.4, f"Expected risk < 0.4, got {result['risk_score']}"


def t_voice_fraud():
    payload = {
        "timestamp": datetime.now().isoformat(),
        "user_id": "USR0001",
        "caller_number": "+92-3001234567",
        "direction": "incoming",
        "duration_seconds": 600,
        "sim_swap_detected": False,
        "caller_location": "International",
        "is_international": True,
        "is_known_contact": False,
        "call_frequency_24h": 8,
        "is_robocall_likely": False,
        "audio_features": {
            "voice_morphing_detected": True,
            "background_noise_level": 0.2,
            "speech_rate_wpm": 210,
            "pitch_variance": 0.1
        },
        "transcript": "I am from CBI. Pay Rs 50000 immediately or face arrest for money laundering."
    }
    r = client.post("/predict/voice", json=payload)
    assert r.status_code == 200
    result = r.json()
    assert result["risk_score"] > 0.5
    assert result["is_fraud"] == True


def t_text_fraud():
    payload = {
        "timestamp": datetime.now().isoformat(),
        "user_id": "USR0001",
        "channel": "sms",
        "sender": "VK-RBIKYC",
        "content": "URGENT: Your SBI account will be BLOCKED. Update KYC immediately: http://kyc-update.in or share your Aadhaar and OTP."
    }
    r = client.post("/predict/text", json=payload)
    assert r.status_code == 200
    result = r.json()
    assert result["risk_score"] > 0.5
    assert result["is_fraud"] == True


def t_text_legit():
    payload = {
        "timestamp": datetime.now().isoformat(),
        "user_id": "USR0001",
        "channel": "sms",
        "sender": "HDFCBK",
        "content": "Your account XX1234 has been credited with Rs 5000 on 25-08-2026. Available balance: Rs 25000."
    }
    r = client.post("/predict/text", json=payload)
    assert r.status_code == 200
    result = r.json()
    assert result["risk_score"] < 0.4, f"Legit message should have low risk, got {result['risk_score']}"


def t_unified():
    upi_payload = {
        "timestamp": datetime.now().isoformat(),
        "sender_id": "USR0001",
        "receiver_id": "UNK99999",
        "receiver_name": "Unknown",
        "amount": 75000,
        "currency": "INR",
        "merchant_category": "transfer_p2p",
        "location": "Dubai",
        "is_new_beneficiary": True,
        "is_new_device": True,
        "device_id": "DEV_NEW",
        "is_international": True,
        "is_late_night": True,
        "transaction_type": "p2p"
    }
    voice_payload = {
        "timestamp": datetime.now().isoformat(),
        "user_id": "USR0001",
        "caller_number": "+92-3001234567",
        "direction": "incoming",
        "duration_seconds": 600,
        "sim_swap_detected": False,
        "caller_location": "International",
        "is_international": True,
        "is_known_contact": False,
        "call_frequency_24h": 8,
        "is_robocall_likely": False,
        "audio_features": {"voice_morphing_detected": True, "background_noise_level": 0.2, "speech_rate_wpm": 210, "pitch_variance": 0.1},
        "transcript": "I am from CBI. Pay Rs 50000 immediately or face arrest for money laundering."
    }
    text_payload = {
        "timestamp": datetime.now().isoformat(),
        "user_id": "USR0001",
        "channel": "sms",
        "sender": "VK-RBIKYC",
        "content": "URGENT: Your SBI account will be BLOCKED. Update KYC: http://kyc-update.in or share Aadhaar and OTP."
    }
    r = client.post("/predict/unified", json={
        "upi_transaction": upi_payload,
        "voice_call": voice_payload,
        "text_message": text_payload
    })
    assert r.status_code == 200
    result = r.json()
    assert "fused_risk_score" in result
    assert "modal_scores" in result
    assert len(result["modal_scores"]) == 3


def t_latency():
    payload = {
        "timestamp": datetime.now().isoformat(),
        "sender_id": "USR0001",
        "receiver_id": "MERCH123",
        "receiver_name": "Test",
        "amount": 1000,
        "currency": "INR",
        "merchant_category": "grocery",
        "location": "Mumbai",
        "is_new_beneficiary": False,
        "is_new_device": False,
        "device_id": "DEV_0001_001",
        "is_international": False,
        "is_late_night": False,
        "transaction_type": "p2m"
    }
    times = []
    for _ in range(20):
        start = time.time()
        r = client.post("/predict/upi", json=payload)
        elapsed = (time.time() - start) * 1000
        times.append(elapsed)
    avg_time = sum(times) / len(times)
    max_time = max(times)
    print(f"   Avg: {avg_time:.2f}ms, Max: {max_time:.2f}ms")
    assert avg_time < 500, f"Avg latency {avg_time}ms exceeds 500ms target"


def t_stats():
    r = client.get("/stats")
    assert r.status_code == 200
    stats = r.json()
    assert "total_alerts" in stats


def t_dashboard_imports():
    dashboard_path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "dashboard", "app.py")
    with open(dashboard_path, encoding='utf-8') as f:
        code = f.read()
    compile(code, dashboard_path, "exec")


def t_data_files():
    data_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "data")
    required = ['user_history_USR0001.json', 'test_transactions.json',
                'voice_calls.json', 'text_messages.json']
    for f in required:
        path = os.path.join(data_dir, f)
        assert os.path.exists(path), f"Missing data file: {f}"
        with open(path) as fp:
            data = json.load(fp)
        assert len(data) > 0, f"Empty data file: {f}"


def main():
    print_header("EXPLAINABLE FRAUD SHIELD - FULL E2E TEST")
    print(f"Started: {datetime.now().isoformat()}")

    tests = [
        ("Health Check", t_health),
        ("UPI Fraud Detection", t_upi_fraud),
        ("UPI Legitimate Detection", t_upi_legit),
        ("Voice Phishing Detection", t_voice_fraud),
        ("Text Scam Detection", t_text_fraud),
        ("Text Legitimate Detection", t_text_legit),
        ("Unified Cross-Modal Detection", t_unified),
        ("Latency Benchmark (<500ms)", t_latency),
        ("Stats Endpoint", t_stats),
        ("Dashboard Module", t_dashboard_imports),
        ("Data Files", t_data_files),
    ]

    results = []
    for name, fn in tests:
        results.append(test_module(name, fn))

    print_header("RESULTS")
    passed = sum(results)
    total = len(results)
    print(f"\n{passed}/{total} tests passed")

    if passed == total:
        print("\nALL SYSTEMS GO - Project ready for demo!")
    else:
        print(f"\n{total - passed} test(s) failed")
        sys.exit(1)


if __name__ == "__main__":
    main()
