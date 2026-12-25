"""
Synthetic UPI transaction data generator.

Generates realistic-looking UPI transactions with both legitimate and fraudulent patterns.
Fraudulent transactions follow common UPI scam patterns observed in India.
"""

import random
import json
import os
from datetime import datetime, timedelta
from typing import List, Dict, Any


INDIAN_CITIES = [
    "Mumbai", "Delhi", "Bangalore", "Hyderabad", "Ahmedabad", "Chennai",
    "Kolkata", "Pune", "Jaipur", "Lucknow", "Kanpur", "Nagpur",
    "Indore", "Thane", "Bhopal", "Visakhapatnam", "Patna", "Vadodara"
]

MERCHANT_CATEGORIES = [
    "grocery", "restaurant", "fuel", "pharmacy", "electronics", "fashion",
    "utility_bill", "mobile_recharge", "travel", "entertainment", "education",
    "medical", "insurance", "rent", "transfer_p2p"
]

LEGIT_AMOUNT_RANGES = {
    "grocery": (50, 2000),
    "restaurant": (200, 3000),
    "fuel": (500, 5000),
    "pharmacy": (50, 1500),
    "electronics": (500, 50000),
    "fashion": (300, 10000),
    "utility_bill": (100, 5000),
    "mobile_recharge": (10, 1000),
    "travel": (500, 30000),
    "entertainment": (200, 2000),
    "education": (1000, 100000),
    "medical": (200, 20000),
    "insurance": (500, 50000),
    "rent": (5000, 50000),
    "transfer_p2p": (50, 10000)
}

SCAM_AMOUNT_RANGES = {
    "low_scam": (1, 100),
    "medium_scam": (500, 5000),
    "high_scam": (10000, 200000)
}

BENEFICIARY_BANK_DOMAINS = [
    "@oksbi", "@okhdfcbank", "@okicici", "@okaxis", "@okpnb",
    "@ybl", "@paytm", "@ibl", "@axl", "@upi"
]


def generate_legitimate_transaction(timestamp: datetime, user_id: str) -> Dict[str, Any]:
    """Generate a single legitimate UPI transaction."""
    category = random.choice(MERCHANT_CATEGORIES)
    low, high = LEGIT_AMOUNT_RANGES[category]
    amount = round(random.uniform(low, high), 2)

    hour = timestamp.hour
    is_late_night = hour < 6 or hour >= 23

    return {
        "transaction_id": f"TXN{random.randint(100000, 999999)}",
        "timestamp": timestamp.isoformat(),
        "sender_id": user_id,
        "sender_name": f"User_{user_id[-4:]}",
        "receiver_id": f"MERCH{random.randint(10000, 99999)}",
        "receiver_name": f"{category.title()} Store {random.randint(1, 100)}",
        "receiver_vpa": f"merchant{random.randint(1000, 9999)}{random.choice(BENEFICIARY_BANK_DOMAINS)}",
        "amount": amount,
        "currency": "INR",
        "merchant_category": category,
        "location": random.choice(INDIAN_CITIES),
        "is_new_beneficiary": random.random() < 0.1,
        "is_new_device": random.random() < 0.05,
        "device_id": f"DEV_{user_id[-4:]}_001",
        "ip_address": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
        "is_international": False,
        "is_late_night": is_late_night,
        "transaction_type": random.choice(["p2m", "p2p", "p2m"]),
        "status": "success",
        "is_fraud": False,
        "fraud_type": None
    }


def generate_fraudulent_transaction(timestamp: datetime, user_id: str) -> Dict[str, Any]:
    """Generate a fraudulent UPI transaction following common scam patterns."""
    scam_type = random.choice([
        "new_beneficiary_high_amount",
        "repeated_small_amounts",
        "late_night_high_value",
        "international_transfer",
        "new_device_unusual_location",
        "collect_request_abuse",
        "qr_tampering",
        "sim_swap_followed_transfer"
    ])

    hour = timestamp.hour
    is_late_night = hour < 6 or hour >= 23

    base_txn = {
        "transaction_id": f"TXN{random.randint(100000, 999999)}",
        "timestamp": timestamp.isoformat(),
        "sender_id": user_id,
        "sender_name": f"User_{user_id[-4:]}",
        "is_late_night": is_late_night,
        "currency": "INR",
        "status": "success",
        "is_fraud": True,
        "fraud_type": scam_type
    }

    if scam_type == "new_beneficiary_high_amount":
        low, high = SCAM_AMOUNT_RANGES["high_scam"]
        base_txn.update({
            "receiver_id": f"UNK{random.randint(10000, 99999)}",
            "receiver_name": f"Unknown Receiver {random.randint(1, 100)}",
            "receiver_vpa": f"scammer{random.randint(1000, 9999)}{random.choice(BENEFICIARY_BANK_DOMAINS)}",
            "amount": round(random.uniform(low, high), 2),
            "merchant_category": "transfer_p2p",
            "location": random.choice(INDIAN_CITIES),
            "is_new_beneficiary": True,
            "is_new_device": random.random() < 0.5,
            "device_id": f"DEV_{user_id[-4:]}_{random.randint(1, 5):03d}",
            "ip_address": f"203.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
            "is_international": False,
            "transaction_type": "p2p"
        })

    elif scam_type == "repeated_small_amounts":
        low, high = SCAM_AMOUNT_RANGES["low_scam"]
        base_txn.update({
            "receiver_id": f"UNK{random.randint(10000, 99999)}",
            "receiver_name": f"Unknown Receiver {random.randint(1, 100)}",
            "receiver_vpa": f"scammer{random.randint(1000, 9999)}{random.choice(BENEFICIARY_BANK_DOMAINS)}",
            "amount": round(random.uniform(low, high), 2),
            "merchant_category": "transfer_p2p",
            "location": random.choice(INDIAN_CITIES),
            "is_new_beneficiary": True,
            "is_new_device": False,
            "device_id": f"DEV_{user_id[-4:]}_001",
            "ip_address": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
            "is_international": False,
            "transaction_type": "p2p"
        })

    elif scam_type == "late_night_high_value":
        low, high = SCAM_AMOUNT_RANGES["high_scam"]
        base_txn.update({
            "receiver_id": f"UNK{random.randint(10000, 99999)}",
            "receiver_name": f"Unknown Receiver {random.randint(1, 100)}",
            "receiver_vpa": f"scammer{random.randint(1000, 9999)}{random.choice(BENEFICIARY_BANK_DOMAINS)}",
            "amount": round(random.uniform(low, high), 2),
            "merchant_category": "transfer_p2p",
            "location": random.choice(INDIAN_CITIES),
            "is_new_beneficiary": True,
            "is_new_device": True,
            "device_id": f"DEV_NEW_{random.randint(1000, 9999)}",
            "ip_address": f"49.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
            "is_international": False,
            "transaction_type": "p2p"
        })

    elif scam_type == "international_transfer":
        low, high = SCAM_AMOUNT_RANGES["medium_scam"]
        base_txn.update({
            "receiver_id": f"INTL{random.randint(10000, 99999)}",
            "receiver_name": f"International Receiver {random.randint(1, 100)}",
            "receiver_vpa": f"scammer{random.randint(1000, 9999)}@intl",
            "amount": round(random.uniform(low, high), 2),
            "merchant_category": "transfer_p2p",
            "location": "International",
            "is_new_beneficiary": True,
            "is_new_device": True,
            "device_id": f"DEV_NEW_{random.randint(1000, 9999)}",
            "ip_address": f"185.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
            "is_international": True,
            "transaction_type": "p2p"
        })

    elif scam_type == "new_device_unusual_location":
        low, high = SCAM_AMOUNT_RANGES["high_scam"]
        base_txn.update({
            "receiver_id": f"UNK{random.randint(10000, 99999)}",
            "receiver_name": f"Unknown Receiver {random.randint(1, 100)}",
            "receiver_vpa": f"scammer{random.randint(1000, 9999)}{random.choice(BENEFICIARY_BANK_DOMAINS)}",
            "amount": round(random.uniform(low, high), 2),
            "merchant_category": "transfer_p2p",
            "location": random.choice(["Lagos", "Karachi", "Dubai", "Singapore"]),
            "is_new_beneficiary": True,
            "is_new_device": True,
            "device_id": f"DEV_NEW_{random.randint(1000, 9999)}",
            "ip_address": f"41.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
            "is_international": True,
            "transaction_type": "p2p"
        })

    elif scam_type == "collect_request_abuse":
        low, high = SCAM_AMOUNT_RANGES["high_scam"]
        base_txn.update({
            "receiver_id": f"UNK{random.randint(10000, 99999)}",
            "receiver_name": f"Unknown Receiver {random.randint(1, 100)}",
            "receiver_vpa": f"scammer{random.randint(1000, 9999)}{random.choice(BENEFICIARY_BANK_DOMAINS)}",
            "amount": round(random.uniform(low, high), 2),
            "merchant_category": "transfer_p2p",
            "location": random.choice(INDIAN_CITIES),
            "is_new_beneficiary": True,
            "is_new_device": False,
            "device_id": f"DEV_{user_id[-4:]}_001",
            "ip_address": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
            "is_international": False,
            "transaction_type": "collect_request"
        })

    elif scam_type == "qr_tampering":
        low, high = SCAM_AMOUNT_RANGES["medium_scam"]
        base_txn.update({
            "receiver_id": f"FAKE{random.randint(10000, 99999)}",
            "receiver_name": f"Fake Merchant {random.randint(1, 100)}",
            "receiver_vpa": f"fakemrch{random.randint(1000, 9999)}@upi",
            "amount": round(random.uniform(low, high), 2),
            "merchant_category": "merchant_p2m",
            "location": random.choice(INDIAN_CITIES),
            "is_new_beneficiary": True,
            "is_new_device": False,
            "device_id": f"DEV_{user_id[-4:]}_001",
            "ip_address": f"10.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
            "is_international": False,
            "transaction_type": "p2m"
        })

    else:  # sim_swap
        low, high = SCAM_AMOUNT_RANGES["high_scam"]
        base_txn.update({
            "receiver_id": f"UNK{random.randint(10000, 99999)}",
            "receiver_name": f"Unknown Receiver {random.randint(1, 100)}",
            "receiver_vpa": f"simswap{random.randint(1000, 9999)}{random.choice(BENEFICIARY_BANK_DOMAINS)}",
            "amount": round(random.uniform(low, high), 2),
            "merchant_category": "transfer_p2p",
            "location": random.choice(INDIAN_CITIES),
            "is_new_beneficiary": True,
            "is_new_device": True,
            "device_id": f"DEV_SIMSWAP_{random.randint(1000, 9999)}",
            "ip_address": f"103.{random.randint(0, 255)}.{random.randint(0, 255)}.{random.randint(1, 254)}",
            "is_international": False,
            "transaction_type": "p2p"
        })

    return base_txn


def generate_lookalike_transaction(timestamp: datetime, user_id: str) -> Dict[str, Any]:
    """A legitimate payment that shares signals with a scam."""
    txn = generate_legitimate_transaction(timestamp, user_id)
    kind = random.choice(["large_new_payee", "travelling", "new_phone", "genuine_collect"])
    if kind == "large_new_payee":  # rent deposit, school fees, hospital bill
        txn.update(is_new_beneficiary=True, transaction_type="p2p", amount=round(random.uniform(15000, 150000), 2),
                   merchant_category=random.choice(["rent", "education", "medical", "transfer_p2p"]))
    elif kind == "travelling":
        txn.update(is_international=True, location=random.choice(["Dubai", "Singapore"]), is_new_beneficiary=True,
                   amount=round(random.uniform(300, 20000), 2))
    elif kind == "new_phone":
        txn.update(is_new_device=True, device_id=f"DEV_NEW_{random.randint(1000, 9999)}")
    else:
        txn.update(transaction_type="collect_request", is_new_beneficiary=random.random() < 0.5)
    return txn


def generate_subtle_fraud_transaction(timestamp: datetime, user_id: str) -> Dict[str, Any]:
    """A scam payment without the usual giveaways: the victim pays from their own phone, at home, by day."""
    txn = generate_legitimate_transaction(timestamp, user_id)
    kind = random.choice(["digital_arrest_transfer", "warmed_up_payee", "fake_merchant_qr", "fake_refund_collect"])
    txn.update(is_fraud=True, fraud_type=kind, is_new_beneficiary=True, is_new_device=False)
    if kind == "digital_arrest_transfer":
        txn.update(amount=round(random.uniform(20000, 200000), 2), merchant_category="transfer_p2p", transaction_type="p2p")
    elif kind == "warmed_up_payee":  # a small first payment made the payee "known"
        txn.update(amount=round(random.uniform(10000, 80000), 2), merchant_category="transfer_p2p",
                   transaction_type="p2p", is_new_beneficiary=False)
    elif kind == "fake_merchant_qr":
        txn.update(amount=round(random.uniform(500, 15000), 2), transaction_type="p2m")
    else:
        txn.update(amount=round(random.uniform(500, 8000), 2), merchant_category="transfer_p2p",
                   transaction_type="collect_request")
    return txn


def generate_user_history(user_id: str, num_transactions: int = 50) -> List[Dict[str, Any]]:
    """Generate a user's transaction history (mostly legitimate)."""
    history = []
    base_time = datetime.now() - timedelta(days=30)

    for i in range(num_transactions):
        ts = base_time + timedelta(
            days=random.randint(0, 30),
            hours=random.randint(8, 22),
            minutes=random.randint(0, 59)
        )
        history.append(generate_legitimate_transaction(ts, user_id))

    return history


def generate_test_dataset(num_users: int = 10, txns_per_user: int = 100, fraud_rate: float = 0.15) -> List[Dict[str, Any]]:
    """Generate a test dataset with multiple users, transactions, and a configurable fraud rate."""
    all_transactions = []
    end_time = datetime.now()
    start_time = end_time - timedelta(days=7)

    for user_idx in range(num_users):
        user_id = f"USR{user_idx:04d}"

        for i in range(txns_per_user):
            ts = start_time + timedelta(
                days=random.randint(0, 7),
                hours=random.randint(0, 23),
                minutes=random.randint(0, 59)
            )

            if random.random() < fraud_rate:
                txn = generate_fraudulent_transaction(ts, user_id)
            else:
                txn = generate_legitimate_transaction(ts, user_id)

            all_transactions.append(txn)

    all_transactions.sort(key=lambda x: x["timestamp"])
    return all_transactions


def save_to_json(data: Any, filepath: str) -> None:
    """Save data to a JSON file."""
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"Saved {len(data) if isinstance(data, list) else 'data'} records to {filepath}")


if __name__ == "__main__":
    output_dir = os.path.join(os.path.dirname(__file__), "..", "..", "data")
    output_dir = os.path.abspath(output_dir)

    # Generate user history (for baseline profiling)
    user_id = "USR0001"
    history = generate_user_history(user_id, num_transactions=50)
    save_to_json(history, os.path.join(output_dir, f"user_history_{user_id}.json"))

    # Generate test dataset
    test_data = generate_test_dataset(num_users=5, txns_per_user=100, fraud_rate=0.15)
    save_to_json(test_data, os.path.join(output_dir, "test_transactions.json"))

    # Generate a single fraud example for demos
    fraud_demo = generate_fraudulent_transaction(datetime.now(), "USR0001")
    save_to_json([fraud_demo], os.path.join(output_dir, "fraud_demo.json"))

    print(f"\nGenerated {len(test_data)} transactions with ~{sum(1 for t in test_data if t['is_fraud'])} fraudulent")
