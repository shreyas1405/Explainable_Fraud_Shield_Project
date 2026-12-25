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
    "Hi {name}, your test results are ready. View at: {link}",
    "Rs {amount} debited from A/c XX{last4} on {date} by UPI. Not you? Call the number on your card. - {bank}",
    "Reached home. Will call you after dinner",
    "Can we shift the meeting to {time}? I am stuck in traffic",
    "Your table for {date} at {time} is confirmed. See you soon!",
    "{service}: your delivery is out today between 2 and 6 pm. Share the delivery code with our agent only when you get the box",
    "Mom asked if you can bring vegetables on the way",
    "Train 12951 is running 25 min late. Expected at {time}",
    "Your electricity bill for this month is Rs {amount}, due {date}. Pay on the official app or at any centre"
]

# Genuine messages that share words with scams.
LOOKALIKE_TEMPLATES = [
    "{bank}: your KYC is due for periodic update. Visit your branch with Aadhaar and PAN before {date}. We never ask for OTP or send links",
    "Alert: a login to your {bank} account from a new device. If this was not you, block your card in the app immediately",
    "Final reminder: your credit card bill of Rs {amount} is due today. Pay in the {bank} app to avoid a late fee",
    "Congratulations {name}! You are selected for the interview on {date} at {time}. Details: {link}",
    "Your refund of Rs {amount} from {service} is processed and will reach your account in 3 days",
    "Traffic police: challan issued for {vehicle}. Check and pay only on the official Parivahan site",
    "UIDAI: your Aadhaar address update request is accepted. Track it with the number on your receipt",
    "Customs duty of Rs {amount} is payable for your parcel on delivery. Tracking: {link}",
    "Papa please send Rs 5000 for the exam fee, last date is today",
    "Bhai kal ke dinner ka Rs 650 bhej dena UPI pe",
    "Your pre-approved loan offer is ready in the {bank} app. Terms apply. Reply STOP to opt out",
    "Beware of fraud: police or CBI never arrest anyone on a video call. Report to 1930. - {bank}",
    "Planned power cut in your area on {date} from 10 am to 1 pm for maintenance",
    "SALE is live! Win up to 50% cashback today only on {service}. {link}",
    "Your SIP of Rs {amount} in the index fund is invested. Returns are not guaranteed. - {bank}",
    "Hi, this is {name} from the clinic. Please confirm your visit on {date}. You can pay the fee at the desk"
]


SCAM_TEMPLATES = {
    "kyc_update": [
        "URGENT: Your {bank} account will be BLOCKED today. Update KYC immediately: {malicious_link}",
        "Dear customer, your KYC is expired. Click here to update: {malicious_link} or your account will be deactivated in 24 hours",
        "Your {bank} KYC verification is pending. Share Aadhaar and PAN immediately: {malicious_link}",
        "FINAL NOTICE: Update your KYC by clicking {malicious_link} or your account will be frozen",
        "Dear user your {bank} net banking will stop tonight. Complete e-KYC here {malicious_link}",
        "{bank}: aapka khata band ho jayega. Turant KYC karein {malicious_link}",
        "Y0ur K Y C is not c0mplete. A/c on hold. Tap {malicious_link}",
    ],
    "lottery_prize": [
        "CONGRATULATIONS! You have won Rs 25,00,000 in {lottery_name} lottery. Claim now: {malicious_link}",
        "Your mobile number has won Rs 50 lakh in international lottery. Send processing fee Rs 5000 to claim prize",
        "WINNER! Your number was selected in KBC lottery. Pay Rs 2500 to claim Rs 25 lakh. Call {phone}",
        "You won Rs 1 crore in lucky draw. To receive money, share your bank details and pay processing fee",
        "Lucky customer! A new car is reserved in your name. Pay the registration charge of Rs 6500 to collect it. Call {phone}",
        "Aapne Rs 25 lakh jeete hain! Inaam lene ke liye {phone} par WhatsApp karein",
    ],
    "job_offer": [
        "Earn Rs 5000 daily from home! No investment required. WhatsApp: {phone}",
        "URGENT HIRING: Work from home, earn Rs 50000/week. Just 2 hours daily. Register: {malicious_link}",
        "Part time job offer: Like YouTube videos and earn Rs 500/day. Telegram: {phone}",
        "Make Rs 20000 daily with just your phone. No experience needed. Click {malicious_link}",
        "Hello, I am {name} from HR. We liked your profile. Rate hotels online and get paid every evening. Message me on Telegram",
        "Simple typing work, weekly payout Rs 12000. Refundable deposit Rs 999. Contact {phone}",
    ],
    "delivery_scam": [
        "Your {service} package could not be delivered due to wrong address. Pay Rs 50 to reschedule: {malicious_link}",
        "Customs duty of Rs 3500 pending for your international parcel. Pay now to receive: {malicious_link}",
        "Your Amazon package is held at customs. Pay clearance fee Rs 1500: {malicious_link}",
        "FedEx: Your parcel has legal issues. Pay fine Rs 8000 immediately: {malicious_link}",
        "India Post: we could not find your house number. Update address within 12 hours {malicious_link}",
        "Your courier is waiting. Small redelivery charge Rs 25 only {malicious_link}",
    ],
    "investment_scam": [
        "Invest Rs 1000 and earn Rs 50000 in 24 hours! Guaranteed returns. Join: {malicious_link}",
        "Crypto tip: Invest in {coin} now, 500% guaranteed profit in 7 days. Register: {malicious_link}",
        "Stock market secret: Make Rs 1 lakh daily with our expert tips. Pay Rs 999 for membership: {malicious_link}",
        "Double your money in 30 days. Trusted platform with 10000+ investors. Join: {malicious_link}",
        "Our VIP group members made 40% last week. Limited seats. Ask {name} for the entry link {malicious_link}",
        "SEBI registered expert shares daily calls. Start with Rs 5000, withdraw any time {malicious_link}",
    ],
    "aadhaar_link": [
        "Your Aadhaar will be deactivated. Link with mobile number immediately: {malicious_link}",
        "UIDAI: Your Aadhaar is being misused. Verify now or face legal action: {malicious_link}",
        "Aadhaar verification required for {bank} account. Click to verify: {malicious_link}",
        "Your Aadhaar card has been suspended. Reactivate now: {malicious_link}",
        "Two SIM cards are active on your Aadhaar. Stop misuse here {malicious_link}",
        "Aadhaar update free till tonight only. After that Rs 1000 penalty {malicious_link}",
    ],
    "electricity_scam": [
        "Your electricity will be disconnected tonight at 9 PM due to unpaid bill. Pay immediately: {malicious_link}",
        "BSES: Your bill of Rs 8500 is overdue. Pay now to avoid disconnection: {malicious_link}",
        "Tata Power: Final notice for Rs 12000 outstanding. Disconnection in 2 hours. Pay: {malicious_link}",
        "Dear consumer your power will be cut at 9.30 pm because last month bill was not updated. Call officer {phone}",
        "Bijli connection aaj raat kaat diya jayega. Bill update ke liye {phone} par call karein",
        "Meter reading not matched. Contact electricity officer {name} on {phone} before 8 pm",
    ],
    "cbi_police": [
        "This is CBI Officer {name}. A case is registered against your Aadhaar for money laundering. Pay Rs 50000 to settle.",
        "Mumbai Police: Your number is involved in a cyber crime case. Pay Rs 2 lakh fine or face arrest.",
        "CBI notice: A warrant is issued for your arrest in money laundering case. Pay settlement amount to cancel warrant.",
        "Delhi Police Cyber Cell: Legal case against you. Transfer Rs 1 lakh to government account for bail.",
        "Your number is linked to illegal messages. Join the video call with the officer now or police will come to your home",
        "Court summons issued in your name. Reply with your full name and address to avoid arrest. Officer {name}",
    ],
    "loan_scam": [
        "Pre-approved loan of Rs 5 lakh at 0% interest. Get money in 5 minutes. Apply: {malicious_link}",
        "Instant loan without documents. Just share Aadhaar and PAN. Disbursed in 1 hour: {malicious_link}",
        "Need urgent cash? Get Rs 50000 loan in 10 minutes. No CIBIL check: {malicious_link}",
        "Your loan of Rs 200000 is sanctioned. Pay file charge Rs 1999 to release the amount. {name}, {phone}",
        "Low CIBIL? No problem. Money in account today. Download app {malicious_link}",
        "Your loan EMI is overdue. We will message all your contacts. Pay here {malicious_link}",
    ],
    "fake_refund": [
        "Rs 4500 will be debited from your account. To cancel, click here: {malicious_link}",
        "Your {bank} account has unauthorized transaction. Verify immediately: {malicious_link}",
        "Refund of Rs 3500 is pending. Click to receive in your account: {malicious_link}",
        "You have received a cashback of Rs 2999. Approve the request in your UPI app to get it {malicious_link}",
        "Income tax refund of Rs 15490 approved. Enter card details to receive {malicious_link}",
        "Sent you Rs 5000 by mistake on UPI, please return it to this number {phone}. It is for hospital",
    ],
    "family_emergency": [
        "Hi Papa, my phone fell in water. This is my new number {phone}. Can you send Rs 8000 today, I will explain later",
        "It is {name}. I met with a small accident and need Rs 15000 urgently. Please send on this number, do not call",
        "Hi aunty, {name} here, using a friend's phone. Fees last date today, please transfer Rs 12000, will return tomorrow",
        "Boss here. In a meeting, cannot talk. Buy gift cards for Rs 10000 and send me the codes",
        "Beta, purse chori ho gaya. Is number par Rs 3000 bhej do, ghar aakar deti hoon",
        "Hey, can you lend me Rs 7500 till Monday? My UPI is not working, send to my friend {name}",
    ],
    "wrong_app_install": [
        "Wedding invitation from {name}. Open the card: {malicious_link}/invite.apk",
        "RTO challan of Rs 500 for {vehicle}. See photo and pay in the app {malicious_link}/challan.apk",
        "Install the support app and share the code shown so that our engineer can fix your payment {malicious_link}",
        "PM Kisan: Rs 2000 instalment on hold. Update using this app {malicious_link}/pmkisan.apk",
        "To stop the wrong debit, install the helper app and keep the screen open {malicious_link}",
        "Your {bank} rewards of Rs 5899 expire today. Redeem in our app {malicious_link}/rewards.apk",
    ],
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


SMALL_BUSINESS_DOMAINS = ["drmehta-clinic.in", "sunrise-school.in", "citycourier.co.in", "greenleaf-hotel.com"]

LEGIT_SMS_HEADERS = ["VM-HDFCBK", "AD-SBIINB", "JD-ICICIB", "AX-AMAZON", "VK-AIRTEL", "BP-IRCTCI"]


BANKS = ["HDFC", "SBI", "ICICI", "Axis", "Kotak", "PNB", "BOB", "Yes Bank"]


def fill_template(template: str, now: datetime, pick=random.choice) -> str:
    """Fill a template with random data."""
    replacements = {
        "{bank}": random.choice(BANKS),
        "{order_id}": f"ORD{random.randint(100000, 999999)}",
        "{name}": random.choice(["Rahul", "Priya", "Amit", "Sneha", "Vikram"]),
        "{date}": (now + timedelta(days=random.randint(1, 30))).strftime("%d-%m-%Y"),
        "{time}": f"{random.randint(9, 18)}:{random.choice(['00', '15', '30', '45'])}",
        "{amount}": f"{random.randint(100, 50000)}",
        "{balance}": f"{random.randint(10000, 500000)}",
        "{otp}": f"{random.randint(100000, 999999)}",
        "{service}": random.choice(["Amazon Prime", "Netflix", "Spotify", "Hotstar", "Jio Fiber"]),
        "{last4}": f"{random.randint(0, 9999):04d}",
        "{link}": f"https://{random.choice(LEGIT_DOMAINS if random.random() < 0.8 else SMALL_BUSINESS_DOMAINS)}/track/{random.randint(100000, 999999)}",
        "{vehicle}": f"{random.choice(['MH', 'DL', 'KA', 'TN'])}{random.randint(10, 99)}AB{random.randint(1000, 9999)}",
        "{malicious_link}": f"{random.choice(['http', 'https'])}://{pick(MALICIOUS_DOMAINS)}/verify?id={random.randint(10000, 99999)}",
        "{phone}": f"+91-{random.randint(7000000000, 9999999999)}",
        "{lottery_name}": random.choice(["KBC", "Jio", "Amazon", "Google", "Microsoft"]),
        "{coin}": random.choice(["Bitcoin", "Ethereum", "Dogecoin", "Shiba Inu"]),
        "{officer_name}": random.choice(["Sharma", "Verma", "Patel", "Kumar"])
    }

    result = template
    for key, value in replacements.items():
        result = result.replace(key, value)
    return result


def _message(timestamp: datetime, user_id: str, template: str, fraud_type, pick) -> Dict[str, Any]:
    channel = random.choice(["sms", "whatsapp", "email"])
    phone = f"+91-{random.randint(7000000000, 9999999999)}"
    if fraud_type:
        sender = {
            "sms": random.choice(["VK-RBIKYC", "AD-AADHAAR", "BX-LOTTERY", "VM-CBI", "TX-LOAN", "BK-ALERT", phone]),
            "whatsapp": phone,
            "email": f"noreply@{pick(MALICIOUS_DOMAINS)}"
        }[channel]
    else:
        sender = {
            "sms": random.choice(LEGIT_SMS_HEADERS + [phone, phone]),
            "whatsapp": random.choice([phone, random.choice(LEGIT_DOMAINS)]),
            "email": f"noreply@{random.choice(LEGIT_DOMAINS + SMALL_BUSINESS_DOMAINS)}"
        }[channel]
    return {
        "message_id": f"MSG{random.randint(100000, 999999)}",
        "timestamp": timestamp.isoformat(),
        "user_id": user_id,
        "channel": channel,
        "sender": sender,
        "content": fill_template(template, timestamp, pick),
        "is_fraud": bool(fraud_type),
        "fraud_type": fraud_type,
        "template": template
    }


def generate_legitimate_text(timestamp: datetime, user_id: str, pick=random.choice) -> Dict[str, Any]:
    """Generate a legitimate message (SMS, WhatsApp, email)."""
    return _message(timestamp, user_id, pick(LEGITIMATE_TEMPLATES), None, pick)


def generate_lookalike_text(timestamp: datetime, user_id: str, pick=random.choice) -> Dict[str, Any]:
    """Generate a legitimate message that shares words with scams."""
    return _message(timestamp, user_id, pick(LOOKALIKE_TEMPLATES), None, pick)


def generate_fraudulent_text(timestamp: datetime, user_id: str, pick=random.choice) -> Dict[str, Any]:
    """Generate a fraudulent message (SMS, WhatsApp, email)."""
    fraud_type = random.choice(list(SCAM_TEMPLATES))
    return _message(timestamp, user_id, pick(SCAM_TEMPLATES[fraud_type]), fraud_type, pick)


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
