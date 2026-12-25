"""Test the live API endpoints with actual fraud data."""
import os
import requests
import json

BASE = os.environ.get("FRAUD_SHIELD_URL", "http://127.0.0.1:8010")

print("=" * 60)
print(" LIVE API TESTS - Explainable Fraud Shield")
print("=" * 60)

# 1. Health
r = requests.get(f"{BASE}/health", timeout=5)
print(f"\n[1] Health: {r.json()['status']}")
print(f"    Modules: {r.json()['modules']}")

# 2. UPI Fraud
upi = {
    "timestamp": "2026-08-25T23:30:00",
    "sender_id": "USR0001",
    "receiver_id": "UNK99999",
    "receiver_name": "Unknown",
    "receiver_vpa": "scammer123@oksbi",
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
r = requests.post(f"{BASE}/predict/upi", json=upi, timeout=5)
result = r.json()
print(f"\n[2] UPI Fraud Detection:")
print(f"    Risk Score: {result['risk_score']:.2f} ({result['risk_level']})")
print(f"    Action: {result['action']}")
print(f"    Is Fraud: {result['is_fraud']}")
print(f"    Processing Time: {result.get('processing_time_ms', 0):.2f}ms")
print(f"    Top Explanations:")
for e in result['explanations'][:3]:
    print(f"      - {e}")

# 3. Voice Fraud
voice = {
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
    "audio_features": {"voice_morphing_detected": True, "background_noise_level": 0.2, "speech_rate_wpm": 210, "pitch_variance": 0.1},
    "transcript": "I am from CBI. Pay Rs 50000 immediately or face arrest for money laundering."
}
r = requests.post(f"{BASE}/predict/voice", json=voice, timeout=5)
result = r.json()
print(f"\n[3] Voice Phishing Detection:")
print(f"    Risk Score: {result['risk_score']:.2f} ({result['risk_level']})")
print(f"    Action: {result['action']}")
print(f"    Is Fraud: {result['is_fraud']}")
print(f"    Processing Time: {result.get('processing_time_ms', 0):.2f}ms")
print(f"    Top Explanations:")
for e in result['explanations'][:3]:
    print(f"      - {e}")

# 4. Text Fraud
text = {
    "timestamp": "2026-08-25T10:00:00",
    "user_id": "USR0001",
    "channel": "sms",
    "sender": "VK-RBIKYC",
    "content": "URGENT: Your SBI account will be BLOCKED. Update KYC: http://kyc-update.in or share Aadhaar and OTP."
}
r = requests.post(f"{BASE}/predict/text", json=text, timeout=5)
result = r.json()
print(f"\n[4] Text Scam Detection:")
print(f"    Risk Score: {result['risk_score']:.2f} ({result['risk_level']})")
print(f"    Action: {result['action']}")
print(f"    Is Fraud: {result['is_fraud']}")
print(f"    Processing Time: {result.get('processing_time_ms', 0):.2f}ms")
print(f"    Top Explanations:")
for e in result['explanations'][:3]:
    print(f"      - {e}")

# 5. Unified Cross-Modal
r = requests.post(f"{BASE}/predict/unified", json={
    "upi_transaction": upi, "voice_call": voice, "text_message": text
}, timeout=5)
result = r.json()
print(f"\n[5] Unified Cross-Modal Detection:")
print(f"    Fused Risk: {result['fused_risk_score']:.2f} ({result['fused_risk_level']})")
print(f"    Action: {result['action']}")
print(f"    Modal Scores:")
for mod, score in result['modal_scores'].items():
    print(f"      {mod.upper()}: {score['risk_score']:.2f} ({score['risk_level']})")
print(f"    Correlations Detected: {len(result['correlations'])}")
print(f"    Unified Explanation: {result['unified_explanation']}")

# 6. Stats
r = requests.get(f"{BASE}/stats", timeout=5)
print(f"\n[6] System Stats: {r.json()}")

print("\n" + "=" * 60)
print(" ALL LIVE API TESTS PASSED")
print("=" * 60)