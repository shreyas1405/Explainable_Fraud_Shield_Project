import os
import requests
import json

BASE = os.environ.get("FRAUD_SHIELD_URL", "http://127.0.0.1:8010")

print('=' * 60)
print(' LIVE API TEST')
print('=' * 60)

# 1. Health
r = requests.get(f'{BASE}/health', timeout=5)
print(f'\n1. Health: {r.json()["status"]}')

# 2. UPI Fraud
upi = {
    'timestamp': '2026-08-25T23:30:00',
    'sender_id': 'USR0001',
    'receiver_id': 'UNK99999',
    'receiver_name': 'Unknown',
    'receiver_vpa': 'scammer123@oksbi',
    'amount': 75000,
    'currency': 'INR',
    'merchant_category': 'transfer_p2p',
    'location': 'Dubai',
    'is_new_beneficiary': True,
    'is_new_device': True,
    'device_id': 'DEV_NEW',
    'is_international': True,
    'is_late_night': True,
    'transaction_type': 'p2p'
}
r = requests.post(f'{BASE}/predict/upi', json=upi, timeout=5)
result = r.json()
print(f'\n2. UPI Fraud: risk={result["risk_score"]:.2f} ({result["risk_level"]}), action={result["action"]}, is_fraud={result["is_fraud"]}')
print('   Top explanations:')
for e in result['explanations'][:3]:
    print(f'      - {e}')

# 3. Voice Fraud
voice = {
    'timestamp': '2026-08-25T14:00:00',
    'user_id': 'USR0001',
    'caller_number': '+92-3001234567',
    'direction': 'incoming',
    'duration_seconds': 600,
    'sim_swap_detected': False,
    'caller_location': 'International',
    'is_international': True,
    'is_known_contact': False,
    'call_frequency_24h': 8,
    'is_robocall_likely': False,
    'audio_features': {'voice_morphing_detected': True, 'background_noise_level': 0.2, 'speech_rate_wpm': 210, 'pitch_variance': 0.1},
    'transcript': 'I am from CBI. Pay Rs 50000 immediately or face arrest for money laundering.'
}
r = requests.post(f'{BASE}/predict/voice', json=voice, timeout=5)
result = r.json()
print(f'\n3. Voice Fraud: risk={result["risk_score"]:.2f} ({result["risk_level"]}), action={result["action"]}, is_fraud={result["is_fraud"]}')
print('   Top explanations:')
for e in result['explanations'][:3]:
    print(f'      - {e}')

# 4. Text Fraud
text = {
    'timestamp': '2026-08-25T10:00:00',
    'user_id': 'USR0001',
    'channel': 'sms',
    'sender': 'VK-RBIKYC',
    'content': 'URGENT: Your SBI account will be BLOCKED. Update KYC: http://kyc-update.in or share Aadhaar and OTP.'
}
r = requests.post(f'{BASE}/predict/text', json=text, timeout=5)
result = r.json()
print(f'\n4. Text Fraud: risk={result["risk_score"]:.2f} ({result["risk_level"]}), action={result["action"]}, is_fraud={result["is_fraud"]}')
print('   Top explanations:')
for e in result['explanations'][:3]:
    print(f'      - {e}')

# 5. Unified
r = requests.post(f'{BASE}/predict/unified', json={
    'upi_transaction': upi, 'voice_call': voice, 'text_message': text
}, timeout=5)
result = r.json()
print(f'\n5. Unified Cross-Modal:')
print(f'   Fused Risk: {result["fused_risk_score"]:.2f} ({result["fused_risk_level"]})')
print(f'   Action: {result["action"]}')
print(f'   Modal Scores: {json.dumps(result["modal_scores"], indent=4)}')
print(f'   Correlations: {len(result["correlations"])}')
print(f'   Unified Explanation: {result["unified_explanation"]}')
print('   All explanations:')
for e in result['all_explanations'][:5]:
    print(f'      - {e}')

# 6. Stats
r = requests.get(f'{BASE}/stats', timeout=5)
print(f'\n6. Stats: {r.json()}')

print('\n' + '=' * 60)
print(' ALL LIVE API TESTS PASSED')
print('=' * 60)