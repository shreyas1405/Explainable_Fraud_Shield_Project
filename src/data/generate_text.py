"""
Synthetic social engineering / scam text data generator.

Generates synthetic SMS, WhatsApp, and email messages that represent
common social engineering attack patterns observed in India.
"""

import random
import json
import os
from datetime import datetime, timedelta
from typing import List, Dict, Any


LEGITIMATE_TEMPLATES = [
    "Your order #{order_id} has been shipped. Track at: {link}",
    "Hi {name}, your appointment is confirmed for {date} at {time}",
    "Your {bank} account XX{last4} has been credited with Rs {amount} on {date}. Available balance: Rs {balance}",
    "OTP for transaction of Rs {amount} is {otp}. Do not share with anyone. - {bank}",
    "Hi {name}, thanks for your payment of Rs {amount}. Your receipt: {link}",
    "Your {service} subscription has been renewed. Next billing on {date}",
    "Reminder: Your {service} bill of Rs {amount} is due on {date}. Pay at {link}",
    "Welcome to {bank}! Your account has been activated successfully.",
    "Your cab has arrived. Driver: {name}, Vehicle: {vehicle}",
    "Hi {name}, your test results are ready. View at: {link}"
]


SCAM_TEMPLATES = {
    "kyc_update": [
        "URGENT: Your {bank} account will be BLOCKED today. Update KYC immediately: {malicious_link}",
        "Dear customer, your KYC is expired. Click here to update: {malicious_link} or your account will be deactivated in 24 hours",
        "Your {bank} KYC verification is pending. Share Aadhaar and PAN immediately: {malicious_link}",
        "FINAL NOTICE: Update your KYC by clicking {malicious_link} or your account will be frozen"
    ],
    "lottery_prize": [
        "CONGRATULATIONS! You have won Rs 25,00,000 in {lottery_name} lottery. Claim now: {malicious_link}",
        "Your mobile number has won Rs 50 lakh in international lottery. Send processing fee Rs 5000 to claim prize",
        "WINNER! Your number was selected in KBC lottery. Pay Rs 2500 to claim Rs 25 lakh. Call {phone}",
        "You won Rs 1 crore in lucky draw. To receive money, share your bank details and pay processing fee"
    ],
    "job_offer": [
        "Earn Rs 5000 daily from home! No investment required. WhatsApp: {phone}",
        "URGENT HIRING: Work from home, earn Rs 50000/week. Just 2 hours daily. Register: {malicious_link}",
        "Part time job offer: Like YouTube videos and earn Rs 500/day. Telegram: {phone}",
        "Make Rs 20000 daily with just your phone. No experience needed. Click {malicious_link}"
    ],
    "delivery_scam": [
        "Your {service} package could not be delivered due to wrong address. Pay Rs 50 to reschedule: {malicious_link}",
        "Customs duty of Rs 3500 pending for your international parcel. Pay now to receive: {malicious_link}",
        "Your Amazon package is held at customs. Pay clearance fee Rs 1500: {malicious_link}",
        "FedEx: Your parcel has legal issues. Pay fine Rs 8000 immediately: {malicious_link}"
    ],
    "investment_scam": [
        "Invest Rs 1000 and earn Rs 50000 in 24 hours! Guaranteed returns. Join: {malicious_link}",
        "Crypto tip: Invest in {coin} now, 500% guaranteed profit in 7 days. Register: {malicious_link}",
        "Stock market secret: Make Rs 1 lakh daily with our expert tips. Pay Rs 999 for membership: {malicious_link}",
        "Double your money in 30 days. Trusted platform with 10000+ investors. Join: {malicious_link}"
    ],
    "aadhaar_link": [
        "Your Aadhaar will be deactivated. Link with mobile number immediately: {malicious_link}",
        "UIDAI: Your Aadhaar is being misused. Verify now or face legal action: {malicious_link}",
        "Aadhaar verification required for {bank} account. Click to verify: {malicious_link}",
        "Your Aadhaar card has been suspended. Reactivate now: {malicious_link}"
    ],
    "electricity_scam": [
        "Your electricity will be disconnected tonight at 9 PM due to unpaid bill. Pay immediately: {malicious_link}",
        "BSES: Your bill of Rs 8500 is overdue. Pay now to avoid disconnection: {malicious_link}",
        "Tata Power: Final notice for Rs 12000 outstanding. Disconnection in 2 hours. Pay: {malicious_link}"
    ],
    "cbi_police": [
        "This is CBI Officer {name}. A case is registered against your Aadhaar for money laundering. Pay Rs 50000 to settle.",
        "Mumbai Police: Your number is involved in a cyber crime case. Pay Rs 2 lakh fine or face arrest.",
        "CBI notice: A warrant is issued for your arrest in money laundering case. Pay settlement amount to cancel warrant.",
        "Delhi Police Cyber Cell: Legal case against you. Transfer Rs 1 lakh to government account for bail."
    ],
    "loan_scam": [
        "Pre-approved loan of Rs 5 lakh at 0% interest. Get money in 5 minutes. Apply: {malicious_link}",
        "Instant loan without documents. Just share Aadhaar and PAN. Disbursed in 1 hour: {malicious_link}",
        "Need urgent cash? Get Rs 50000 loan in 10 minutes. No CIBIL check: {malicious_link}"
    ],
    "fake_refund": [
        "Rs 4500 will be debited from your account. To cancel, click here: {malicious_link}",
        "Your {bank} account has unauthorized transaction. Verify immediately: {malicious_link}",
        "Refund of Rs 3500 is pending. Click to receive in your account: {malicious_link}"
    ]
}


MALICIOUS_DOMAINS = [
    "kyc-update.in", "secure-bank-verify.com", "rbi-kyc-portal.net",
    "claim-prize-now.com", "lucky-draw-winner.in", "kbc-jackpot.net",
    "work-from-home-earn.com", "daily-income-job.in", "parttime-jobs.net",
    "parcel-customs-duty.com", "fedex-tracking.in", "amazon-delivery-verify.net",
    "crypto-profits-100x.com", "stock-market-tips.in", "double-money-fast.net",
    "aadhaar-verify-now.com", "uidai-link-portal.in", "aadhaar-update-online.net",
    "electricity-bill-pay.in", "bses-urgent-payment.com", "tatapower-bill.net",
    "cbi-settlement.gov.in.fake.com", "mumbai-police-case.in", "cybercell-notice.com",
    "instant-loan-no-docs.in", "pre-approved-credit.com", "fast-cash-now.net",
    "refund-pending-claim.com", "cancel-debit-now.in", "unauthorized-txn-verify.net"
]


LEGIT_DOMAINS = [
    "amazon.in", "flipkart.com", "zomato.com", "swiggy.com", "paytm.com",
    "phonepe.com", "gpay.app", "irctc.co.in", "hdfcbank.com", "icicibank.com",
    "sbi.co.in", "axisbank.com", "kotak.com", "lic.in", "airtel.in"
]


BANKS = ["HDFC", "SBI", "ICICI", "Axis", "Kotak", "PNB", "BOB", "Yes Bank"]


def fill_template(template: str) -> str:
    """Fill a template with random data."""
    replacements = {
        "{bank}": random.choice(BANKS),
        "{order_id}": f"ORD{random.randint(100000, 999999)}",
        "{name}": random.choice(["Rahul", "Priya", "Amit", "Sneha", "Vikram"]),
        "{date}": (datetime.now() + timedelta(days=random.randint(1, 30))).strftime("%d-%m-%Y"),
        "{time}": f"{random.randint(9, 18)}:{random.choice(['00', '15', '30', '45'])}",
        "{amount}": f"{random.randint(100, 50000)}",
        "{balance}": f"{random.randint(10000, 500000)}",
        "{otp}": f"{random.randint(100000, 999999)}",
        "{service}": random.choice(["Amazon Prime", "Netflix", "Spotify", "Hotstar", "Jio Fiber"]),
        "{link}": f"https://{random.choice(LEGIT_DOMAINS)}/track/{random.randint(100000, 999999)}",
        "{vehicle}": f"{random.choice(['MH', 'DL', 'KA', 'TN'])}{random.randint(10, 99)}AB{random.randint(1000, 9999)}",
        "{malicious_link}": f"http://{random.choice(MALICIOUS_DOMAINS)}/verify?id={random.randint(10000, 99999)}",
        "{phone}": f"+91-{random.randint(7000000000, 9999999999)}",
        "{lottery_name}": random.choice(["KBC", "Jio", "Amazon", "Google", "Microsoft"]),
        "{coin}": random.choice(["Bitcoin", "Ethereum", "Dogecoin", "Shiba Inu"]),
        "{officer_name}": random.choice(["Sharma", "Verma", "Patel", "Kumar"])
    }

    result = template
    for key, value in replacements.items():
        result = result.replace(key, value)
    return result


def generate_legitimate_text(timestamp: datetime, user_id: str) -> Dict[str, Any]:
    """Generate a legitimate message (SMS, WhatsApp, email)."""
    template = random.choice(LEGITIMATE_TEMPLATES)
    content = fill_template(template)
    channel = random.choice(["sms", "whatsapp", "email"])
    sender = f"{random.choice(BANKS).lower()}-alerts" if channel == "sms" else random.choice(LEGIT_DOMAINS)

    return {
        "message_id": f"MSG{random.randint(100000, 999999)}",
        "timestamp": timestamp.isoformat(),
        "user_id": user_id,
        "channel": channel,
        "sender": sender,
        "content": content,
        "is_fraud": False,
        "fraud_type": None
    }


def generate_fraudulent_text(timestamp: datetime, user_id: str) -> Dict[str, Any]:
    """Generate a fraudulent message (SMS, WhatsApp, email)."""
    fraud_type = random.choice(list(SCAM_TEMPLATES.keys()))
    template = random.choice(SCAM_TEMPLATES[fraud_type])
    content = fill_template(template)
    channel = random.choice(["sms", "whatsapp", "email"])

    sender_choices = {
        "sms": ["VK-RBIKYC", "AD-AADHAAR", "BX-LOTTERY", "VM-CBI", "TX-LOAN", "BK-ALERT"],
        "whatsapp": [f"+91-{random.randint(7000000000, 9999999999)}"],
        "email": [f"noreply@{random.choice(MALICIOUS_DOMAINS)}"]
    }
    sender = random.choice(sender_choices[channel])

    return {
        "message_id": f"MSG{random.randint(100000, 999999)}",
        "timestamp": timestamp.isoformat(),
        "user_id": user_id,
        "channel": channel,
        "sender": sender,
        "content": content,
        "is_fraud": True,
        "fraud_type": fraud_type
    }


def generate_text_dataset(num_messages: int = 500, fraud_rate: float = 0.4) -> List[Dict[str, Any]]:
    """Generate a text message dataset for testing."""
    all_messages = []
    end_time = datetime.now()
    start_time = end_time - timedelta(days=7)

    for i in range(num_messages):
        ts = start_time + timedelta(
            days=random.randint(0, 7),
            hours=random.randint(0, 23),
            minutes=random.randint(0, 59)
        )
        user_id = f"USR{random.randint(0, 4):04d}"

        if random.random() < fraud_rate:
            msg = generate_fraudulent_text(ts, user_id)
        else:
            msg = generate_legitimate_text(ts, user_id)

        all_messages.append(msg)

    all_messages.sort(key=lambda x: x["timestamp"])
    return all_messages


def save_to_json(data: Any, filepath: str) -> None:
    """Save data to a JSON file."""
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"Saved {len(data) if isinstance(data, list) else 'data'} records to {filepath}")


if __name__ == "__main__":
    output_dir = os.path.join(os.path.dirname(__file__), "..", "..", "data")
    output_dir = os.path.abspath(output_dir)

    text_data = generate_text_dataset(num_messages=500, fraud_rate=0.4)
    save_to_json(text_data, os.path.join(output_dir, "text_messages.json"))

    fraud_demo = generate_fraudulent_text(datetime.now(), "USR0001")
    save_to_json([fraud_demo], os.path.join(output_dir, "text_fraud_demo.json"))

    print(f"\nGenerated {len(text_data)} messages with ~{sum(1 for m in text_data if m['is_fraud'])} fraudulent")
