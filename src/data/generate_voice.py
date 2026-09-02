"""
Synthetic voice call / phone phishing (vishing) data generator.

Generates synthetic voice call metadata records and call transcripts
representing both legitimate and fraudulent calls.
"""

import random
import json
import os
from datetime import datetime, timedelta
from typing import List, Dict, Any


INDIAN_MOBILE_PREFIXES = ["98", "97", "96", "95", "94", "93", "92", "91", "90", "89", "88", "87", "86", "85", "84", "83", "82", "81", "80", "79", "78", "77", "76", "75", "74", "73", "72", "70", "99"]
KNOWN_SCAM_PREFIXES = ["+92", "+234", "+880", "+254", "+91-140", "+1-809", "+1-876"]
KNOWN_SCAMMER_NUMBERS = [
    "+91-9876543210", "+91-8765432109", "+92-3001234567",
    "+234-8034567890", "+880-1712345678", "+1-8095551234"
]

CALL_DURATIONS_LEGIT = (30, 600)
CALL_DURATIONS_SCAM_SHORT = (5, 60)
CALL_DURATIONS_SCAM_LONG = (300, 1800)


def generate_legitimate_call(timestamp: datetime, user_id: str) -> Dict[str, Any]:
    """Generate metadata for a legitimate incoming/outgoing call."""
    is_outgoing = random.random() < 0.4

    if is_outgoing:
        caller_number = f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(1000000, 9999999)}"
        receiver_number = f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(1000000, 9999999)}"
    else:
        caller_number = f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(1000000, 9999999)}"
        receiver_number = f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(1000000, 9999999)}"

    return {
        "call_id": f"CALL{random.randint(100000, 999999)}",
        "timestamp": timestamp.isoformat(),
        "user_id": user_id,
        "caller_number": caller_number,
        "receiver_number": receiver_number,
        "direction": "outgoing" if is_outgoing else "incoming",
        "duration_seconds": random.randint(*CALL_DURATIONS_LEGIT),
        "is_voicemail": random.random() < 0.1,
        "sim_swap_detected": False,
        "caller_location": random.choice(["Mumbai", "Delhi", "Bangalore", "Hyderabad", "Chennai"]),
        "is_international": False,
        "is_known_contact": random.random() < 0.7,
        "call_frequency_24h": random.randint(0, 3),
        "is_robocall_likely": False,
        "audio_features": {
            "voice_morphing_detected": False,
            "background_noise_level": round(random.uniform(0.1, 0.4), 2),
            "speech_rate_wpm": random.randint(120, 180),
            "pitch_variance": round(random.uniform(0.2, 0.5), 2)
        },
        "transcript": "",
        "is_fraud": False,
        "fraud_type": None
    }


def generate_fraudulent_call(timestamp: datetime, user_id: str) -> Dict[str, Any]:
    """Generate metadata for a fraudulent/scam call."""
    scam_type = random.choice([
        "kyc_update_scam",
        "aadhaar_verification_scam",
        "cbi_call_scam",
        "courier_customs_scam",
        "electricity_bill_scam",
        "income_tax_scam",
        "bank_otp_scam",
        "digital_arrest_scam"
    ])

    if scam_type in ("international_scam",):
        caller_number = random.choice(KNOWN_SCAMMER_NUMBERS)
        caller_location = "International"
        is_international = True
    else:
        if random.random() < 0.4:
            caller_number = random.choice(KNOWN_SCAMMER_NUMBERS)
        else:
            caller_number = f"{random.choice(KNOWN_SCAM_PREFIXES)}-{random.randint(1000000, 9999999)}"
        caller_location = "Unknown" if random.random() < 0.5 else "International"
        is_international = True

    if scam_type in ("bank_otp_scam", "kyc_update_scam"):
        duration = random.randint(*CALL_DURATIONS_SCAM_SHORT)
    else:
        duration = random.randint(*CALL_DURATIONS_SCAM_LONG)

    sim_swap = random.random() < 0.3
    voice_morphing = random.random() < 0.4

    transcripts = {
        "kyc_update_scam": "Hello sir, I am calling from RBI. Your KYC is not updated. Your account will be blocked today. Please share your Aadhaar number and OTP immediately to update KYC.",
        "aadhaar_verification_scam": "Namaskar, I am from UIDAI. We are verifying Aadhaar cards linked to bank accounts. Please confirm your Aadhaar number and the OTP sent to your phone to avoid deactivation.",
        "cbi_call_scam": "Good morning. I am calling from Central Bureau of Investigation. A case has been registered against your Aadhaar number for money laundering. To avoid arrest, transfer the amount mentioned to the government account immediately.",
        "courier_customs_scam": "Hello, I am calling from customs department. A parcel in your name has been intercepted containing illegal items. To clear the case, pay the fine of Rs 50000 immediately or face legal action.",
        "electricity_bill_scam": "This is an emergency notice from the electricity board. Your electricity will be disconnected tonight due to unpaid bill. Pay immediately through UPI to avoid disconnection.",
        "income_tax_scam": "I am calling from Income Tax Department. There is a tax evasion case against you. To settle, pay Rs 75000 through UPI immediately or we will issue arrest warrant.",
        "bank_otp_scam": "Hello, I am from your bank's fraud department. We detected suspicious transaction. Please share the 6-digit OTP we just sent to verify your account and stop the fraud.",
        "digital_arrest_scam": "This is Officer [Name] from Mumbai Police Cyber Cell. You are involved in a money laundering case. Stay on video call. Do not disconnect or tell anyone. Transfer Rs 2 lakh to clear your name."
    }

    return {
        "call_id": f"CALL{random.randint(100000, 999999)}",
        "timestamp": timestamp.isoformat(),
        "user_id": user_id,
        "caller_number": caller_number,
        "receiver_number": f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(1000000, 9999999)}",
        "direction": "incoming",
        "duration_seconds": duration,
        "is_voicemail": False,
        "sim_swap_detected": sim_swap,
        "caller_location": caller_location,
        "is_international": is_international,
        "is_known_contact": False,
        "call_frequency_24h": random.randint(5, 20),
        "is_robocall_likely": random.random() < 0.5,
        "audio_features": {
            "voice_morphing_detected": voice_morphing,
            "background_noise_level": round(random.uniform(0.1, 0.3), 2),
            "speech_rate_wpm": random.randint(150, 220),
            "pitch_variance": round(random.uniform(0.1, 0.3), 2) if voice_morphing else round(random.uniform(0.2, 0.5), 2)
        },
        "transcript": transcripts.get(scam_type, ""),
        "is_fraud": True,
        "fraud_type": scam_type
    }


def generate_voice_dataset(num_calls: int = 200, fraud_rate: float = 0.3) -> List[Dict[str, Any]]:
    """Generate a voice call dataset for testing."""
    all_calls = []
    end_time = datetime.now()
    start_time = end_time - timedelta(days=7)

    for i in range(num_calls):
        ts = start_time + timedelta(
            days=random.randint(0, 7),
            hours=random.randint(0, 23),
            minutes=random.randint(0, 59)
        )
        user_id = f"USR{random.randint(0, 4):04d}"

        if random.random() < fraud_rate:
            call = generate_fraudulent_call(ts, user_id)
        else:
            call = generate_legitimate_call(ts, user_id)

        all_calls.append(call)

    all_calls.sort(key=lambda x: x["timestamp"])
    return all_calls


def save_to_json(data: Any, filepath: str) -> None:
    """Save data to a JSON file."""
    os.makedirs(os.path.dirname(filepath), exist_ok=True)
    with open(filepath, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)
    print(f"Saved {len(data) if isinstance(data, list) else 'data'} records to {filepath}")


if __name__ == "__main__":
    output_dir = os.path.join(os.path.dirname(__file__), "..", "..", "data")
    output_dir = os.path.abspath(output_dir)

    voice_data = generate_voice_dataset(num_calls=200, fraud_rate=0.3)
    save_to_json(voice_data, os.path.join(output_dir, "voice_calls.json"))

    fraud_demo = generate_fraudulent_call(datetime.now(), "USR0001")
    save_to_json([fraud_demo], os.path.join(output_dir, "voice_fraud_demo.json"))

    print(f"\nGenerated {len(voice_data)} calls with ~{sum(1 for c in voice_data if c['is_fraud'])} fraudulent")
