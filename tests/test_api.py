import os
import requests
import json

BASE_URL = os.environ.get("FRAUD_SHIELD_URL", "http://127.0.0.1:8010")

print("=" * 60)
print("EXPLAINABLE FRAUD SHIELD - API TEST")
print("=" * 60)

# Health check
r = requests.get(f"{BASE_URL}/health")
print("\n=== Health Check ===")
print(json.dumps(r.json(), indent=2))

# Test 1: UPI fraud detection (high-risk international transfer)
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
r = requests.post(f"{BASE_URL}/predict/upi", json=fraud_txn)
result = r.json()
print(f"Risk Score: {result['risk_score']}")
print(f"Risk Level: {result['risk_level']}")
print(f"Action: {result['action']}")
print(f"Is Fraud: {result['is_fraud']}")
print(f"Processing Time: {result.get('processing_time_ms', 0):.2f}ms")
print("Top Explanations:")
for exp in result['explanations'][:5]:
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
r = requests.post(f"{BASE_URL}/predict/voice", json=fraud_call)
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
r = requests.post(f"{BASE_URL}/predict/text", json=scam_msg)
result = r.json()
print(f"Risk Score: {result['risk_score']}")
print(f"Risk Level: {result['risk_level']}")
print(f"Action: {result['action']}")
print(f"Is Fraud: {result['is_fraud']}")
print(f"Processing Time: {result.get('processing_time_ms', 0):.2f}ms")
print("Top Explanations:")
for exp in result['explanations'][:5]:
    print(f"  - {exp}")

# Test 4: Unified cross-modal detection
print("\n=== Test 4: Unified Cross-Modal Detection ===")
unified_request = {
    "upi_transaction": fraud_txn,
    "voice_call": fraud_call,
    "text_message": scam_msg
}
r = requests.post(f"{BASE_URL}/predict/unified", json=unified_request)
result = r.json()
print(f"Unified Risk Score: {result['fused_risk_score']}")
print(f"Unified Risk Level: {result['fused_risk_level']}")
print(f"Action: {result['action']}")
print(f"Is Fraud: {result['is_fraud']}")
print(f"Processing Time: {result.get('processing_time_ms', 0):.2f}ms")
print(f"Modal Scores: {json.dumps(result['modal_scores'], indent=2)}")
print(f"Correlation Boost: {result['correlation_boost']}")
print(f"Correlations Detected: {len(result['correlations'])}")
print(f"Unified Explanation: {result['unified_explanation']}")
print("All Explanations:")
for exp in result['all_explanations'][:5]:
    print(f"  - {exp}")

# Stats
print("\n=== System Stats ===")
r = requests.get(f"{BASE_URL}/stats")
print(json.dumps(r.json(), indent=2))
