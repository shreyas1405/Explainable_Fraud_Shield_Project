import json
import sys
import os
sys.path.insert(0, r'C:\Users\shrey\OneDrive\Desktop\New folder\explainable-fraud-shield\src')
from ml.upi_detector import UPIFraudDetector

data_dir = r'C:\Users\shrey\OneDrive\Desktop\New folder\explainable-fraud-shield\data'

with open(os.path.join(data_dir, 'user_history_USR0001.json')) as f:
    history = json.load(f)
with open(os.path.join(data_dir, 'test_transactions.json')) as f:
    test_data = json.load(f)

detector = UPIFraudDetector()
detector.load_user_history(history)

fraud_txns = [t for t in test_data if t['is_fraud'] and t['sender_id'] == 'USR0001'][:5]
legit_txns = [t for t in test_data if not t['is_fraud'] and t['sender_id'] == 'USR0001'][:3]

print("=== FRAUD TRANSACTIONS ===")
for t in fraud_txns:
    r = detector.predict(t)
    print(f"[{t['fraud_type']}] risk={r['risk_score']:.2f}, level={r['risk_level']}, action={r['action']}")
    for e in r['explanations'][:3]:
        print(f"   - {e}")
    print()

print("\n=== LEGIT TRANSACTIONS ===")
for t in legit_txns:
    r = detector.predict(t)
    print(f"[{t['merchant_category']}] risk={r['risk_score']:.2f}, level={r['risk_level']}, action={r['action']}")
    print()
