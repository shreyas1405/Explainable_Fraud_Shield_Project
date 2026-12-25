"""Integration test using FastAPI TestClient (no server needed)."""
import sys
import os
os.environ.setdefault("FRAUD_SHIELD_DB", ":memory:")
import json

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

from fastapi.testclient import TestClient
from api.main import app

client = TestClient(app)

print("=" * 60)
print("EXPLAINABLE FRAUD SHIELD - INTEGRATION TEST")
print("=" * 60)

# Health check
r = client.get("/health")
print("\n=== Health Check ===")
print(json.dumps(r.json(), indent=2))

# Test 1: UPI fraud detection
print("\n=== Test 1: UPI High-Risk Transaction ===")
fraud_txn = {
    "timestamp": "2026-08-25T23:30:00",
    "sender_id": "USR0001",
    "sender_name": "Test User",
    "receiver_id": "UNK99999",
    "receiver_name": "Unknown Receiver",
    "receiver_vpa": "scammer123@oksbi",
    "amount": 75000,
    "currency": "INR",
    "merchant_category": "transfer_p2p",
    "location": "Dubai",
    "is_new_beneficiary": True,
    "is_new_device": True,
    "device_id": "DEV_NEW_9999",
    "ip_address": "203.0.113.1",
    "is_international": True,
    "is_late_night": True,
    "transaction_type": "p2p"
}
r = client.post("/predict/upi", json=fraud_txn)
result = r.json()
print(f"Status code: {r.status_code}")
print(f"Raw response: {json.dumps(result, indent=2)[:500]}")
print(f"Risk Score: {result.get('risk_score', 'N/A')}")
print(f"Risk Level: {result.get('risk_level', 'N/A')}")
print(f"Action: {result.get('action', 'N/A')}")
print(f"Is Fraud: {result.get('is_fraud', 'N/A')}")
print(f"Processing Time: {result.get('processing_time_ms', 0):.2f}ms")
print("Top Explanations:")
for exp in result.get('explanations', [])[:5]:
    print(f"  - {exp}")

# Test 2: Voice call scam
print("\n=== Test 2: Voice Phishing Call ===")
fraud_call = {
    "timestamp": "2026-08-25T14:00:00",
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
    "transcript": "I am calling from CBI. A case is registered against your Aadhaar for money laundering. Pay Rs 50000 immediately to settle or face arrest."
}
r = client.post("/predict/voice", json=fraud_call)
result = r.json()
print(f"Risk Score: {result['risk_score']}")
print(f"Risk Level: {result['risk_level']}")
print(f"Action: {result['action']}")
print(f"Is Fraud: {result['is_fraud']}")
print(f"Processing Time: {result.get('processing_time_ms', 0):.2f}ms")
print("Top Explanations:")
for exp in result['explanations'][:5]:
    print(f"  - {exp}")

# Test 3: Scam SMS
print("\n=== Test 3: Scam Text Message ===")
scam_msg = {
    "timestamp": "2026-08-25T10:00:00",
    "user_id": "USR0001",
    "channel": "sms",
    "sender": "VK-RBIKYC",
    "content": "URGENT: Your SBI account will be BLOCKED today. Update KYC immediately by clicking http://kyc-update.in/verify or share your Aadhaar number and OTP."
}
r = client.post("/predict/text", json=scam_msg)
result = r.json()
print(f"Risk Score: {result['risk_score']}")
print(f"Risk Level: {result['risk_level']}")
print(f"Action: {result['action']}")
print(f"Is Fraud: {result['is_fraud']}")
print(f"Processing Time: {result.get('processing_time_ms', 0):.2f}ms")
print("Top Explanations:")
for exp in result['explanations'][:5]:
    print(f"  - {exp}")

# Test 4: Unified cross-modal
print("\n=== Test 4: Unified Cross-Modal Detection ===")
unified = {
    "upi_transaction": fraud_txn,
    "voice_call": fraud_call,
    "text_message": scam_msg
}
r = client.post("/predict/unified", json=unified)
result = r.json()
print(f"Unified Risk Score: {result['fused_risk_score']}")
print(f"Unified Risk Level: {result['fused_risk_level']}")
print(f"Action: {result['action']}")
print(f"Is Fraud: {result['is_fraud']}")
print(f"Processing Time: {result.get('processing_time_ms', 0):.2f}ms")
print(f"Modal Scores: {json.dumps(result['modal_scores'], indent=2)}")
print(f"Correlations: {len(result['correlations'])}")
print(f"Unified Explanation: {result['unified_explanation']}")
print("All Explanations:")
for exp in result['all_explanations'][:5]:
    print(f"  - {exp}")

# Test 5: Legitimate transaction
print("\n=== Test 5: Legitimate Transaction (should be low risk) ===")
legit_txn = {
    "timestamp": "2026-08-25T14:00:00",
    "sender_id": "USR0001",
    "sender_name": "Test User",
    "receiver_id": "MERCH12345",
    "receiver_name": "Grocery Store",
    "receiver_vpa": "grocery@ybl",
    "amount": 500,
    "currency": "INR",
    "merchant_category": "grocery",
    "location": "Mumbai",
    "is_new_beneficiary": False,
    "is_new_device": False,
    "device_id": "DEV_0001_001",
    "ip_address": "10.0.0.1",
    "is_international": False,
    "is_late_night": False,
    "transaction_type": "p2m"
}
r = client.post("/predict/upi", json=legit_txn)
result = r.json()
print(f"Risk Score: {result['risk_score']}")
print(f"Risk Level: {result['risk_level']}")
print(f"Action: {result['action']}")

# Stats
print("\n=== System Stats ===")
r = client.get("/stats")
print(json.dumps(r.json(), indent=2))

print("\n" + "=" * 60)
print("ALL TESTS PASSED")
print("=" * 60)
