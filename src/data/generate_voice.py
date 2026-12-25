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

FRAUD_TRANSCRIPTS = {
    "kyc_update_scam": [
        "Hello sir, I am calling from RBI. Your KYC is not updated. Your account will be blocked today. Please share your Aadhaar number and OTP immediately to update KYC.",
        "This is the bank head office. Your KYC has expired and the account will be frozen by evening. Read me the code you just received.",
        "Sir aapka KYC pending hai. Khata aaj band ho jayega. Abhi Aadhaar number aur code bataiye.",
    ],
    "aadhaar_verification_scam": [
        "Namaskar, I am from UIDAI. We are verifying Aadhaar cards linked to bank accounts. Please confirm your Aadhaar number and the OTP sent to your phone to avoid deactivation.",
        "Your Aadhaar has been used to buy a SIM for illegal messages. Press one to speak to an officer and verify your details.",
        "I am calling about your Aadhaar card. It will be suspended in two hours unless you verify with me on this call.",
    ],
    "cbi_call_scam": [
        "Good morning. I am calling from Central Bureau of Investigation. A case has been registered against your Aadhaar number for money laundering. To avoid arrest, transfer the amount mentioned to the government account immediately.",
        "You are speaking with the CBI. There is a non-bailable warrant in your name. Deposit the verification amount and it will be returned after checking.",
        "Your bank account was found in a money laundering investigation. Do not tell your family. Move your savings to the safe account I give you.",
    ],
    "courier_customs_scam": [
        "Hello, I am calling from customs department. A parcel in your name has been intercepted containing illegal items. To clear the case, pay the fine of Rs 50000 immediately or face legal action.",
        "Your parcel to Taiwan was stopped. It has five passports and drugs. I am connecting you to the police, stay on the line.",
        "Madam, a courier booked with your number is held at the airport. Pay the clearance charge now or a case will be filed.",
    ],
    "electricity_bill_scam": [
        "This is an emergency notice from the electricity board. Your electricity will be disconnected tonight due to unpaid bill. Pay immediately through UPI to avoid disconnection.",
        "Your last month bill is not updated in our system. Power will be cut at nine thirty tonight. Install the app I send and pay ten rupees.",
        "Bijli ka bill update nahi hua hai. Aaj raat connection kat jayega. Is number par turant payment kijiye.",
    ],
    "income_tax_scam": [
        "I am calling from Income Tax Department. There is a tax evasion case against you. To settle, pay Rs 75000 through UPI immediately or we will issue arrest warrant.",
        "Your tax refund is ready. To release it, approve the request that I am sending to your payment app and enter your PIN.",
        "This is the income tax office. Your PAN shows unpaid tax. Pay the penalty in the next hour to avoid court.",
    ],
    "bank_otp_scam": [
        "Hello, I am from your bank's fraud department. We detected suspicious transaction. Please share the 6-digit OTP we just sent to verify your account and stop the fraud.",
        "I am calling about your credit card reward points. They expire today. Tell me the number that came by SMS and I will convert them to cash.",
        "Someone is trying to withdraw money from your account. To block it, tell me the six digits on your screen quickly.",
    ],
    "digital_arrest_scam": [
        "This is Officer [Name] from Mumbai Police Cyber Cell. You are involved in a money laundering case. Stay on video call. Do not disconnect or tell anyone. Transfer Rs 2 lakh to clear your name.",
        "You are under digital arrest. Keep the camera on and do not leave the room. The court will hear your case on this call.",
        "Your statement is being recorded. Until the inquiry ends, transfer your balance to the supervision account. Do not cut the call.",
    ],
}

LEGIT_TRANSCRIPTS = [
    "Hi, are you coming home for dinner? Please pick up some milk on the way.",
    "Hello, I have reached the gate with your food order. Please come down.",
    "Good morning, this is Doctor Mehta's clinic. Your appointment is at five in the evening.",
    "Mummy, I reached the hostel safely. I will call you tomorrow after class.",
    "Your car service is complete. You can collect the car after four. The bill is three thousand two hundred.",
    "Hello, I saw your flat listing. Is it still available? Can I visit on Sunday?",
    "The meeting is moved to three. Please share the slides before that.",
    "Happy birthday! We are all here, let us do a video call in the evening.",
    "This is the school office. The fee for the next term is due on the tenth. You can pay at the counter or on the school website.",
    # These share words with scams.
    "This is your bank. We will never ask for your OTP or PIN. We are calling to confirm that you made a card payment of nine thousand rupees yesterday.",
    "Sir, your KYC is due this year. Please visit your home branch with your Aadhaar card any time before March. Nothing is needed on this call.",
    "I am from the courier company. Your parcel needs a signature. There is customs duty of four hundred rupees, you can pay the delivery person.",
    "This is the electricity office. There is planned maintenance tomorrow, so there will be a power cut from ten to twelve.",
    "Hello, police verification for your passport is on Thursday. Please keep your address proof and Aadhaar copy ready at home.",
    "I am calling from the insurance company. Your policy renewal is due. Shall I send the papers by email?",
    "Papa, I need to pay the hostel fee today. Can you transfer twelve thousand to my account?",
]


TRANSCRIPT_RATE = 0.7  # calls without a transcript must be judged on their metadata
CALL_DURATIONS_LEGIT = (30, 600)
CALL_DURATIONS_SCAM_SHORT = (5, 60)
CALL_DURATIONS_SCAM_LONG = (300, 1800)


def generate_legitimate_call(timestamp: datetime, user_id: str, pick=random.choice) -> Dict[str, Any]:
    """Generate metadata for a legitimate incoming/outgoing call."""
    is_outgoing = random.random() < 0.4

    if is_outgoing:
        caller_number = f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(10000000, 99999999)}"
        receiver_number = f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(10000000, 99999999)}"
    else:
        caller_number = f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(10000000, 99999999)}"
        receiver_number = f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(10000000, 99999999)}"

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
        "transcript": pick(LEGIT_TRANSCRIPTS) if random.random() < TRANSCRIPT_RATE else "",
        "is_fraud": False,
        "fraud_type": None
    }


def generate_fraudulent_call(timestamp: datetime, user_id: str, pick=random.choice) -> Dict[str, Any]:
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

    return {
        "call_id": f"CALL{random.randint(100000, 999999)}",
        "timestamp": timestamp.isoformat(),
        "user_id": user_id,
        "caller_number": caller_number,
        "receiver_number": f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(10000000, 99999999)}",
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
        "transcript": pick(FRAUD_TRANSCRIPTS[scam_type]) if random.random() < TRANSCRIPT_RATE else "",
        "is_fraud": True,
        "fraud_type": scam_type
    }


def generate_lookalike_call(timestamp: datetime, user_id: str, pick=random.choice) -> Dict[str, Any]:
    """A legitimate call that shares signals with a scam."""
    call = generate_legitimate_call(timestamp, user_id, pick)
    call["direction"] = "incoming"
    if random.random() < 0.5:  # family or office abroad
        call.update(caller_number=f"{random.choice(['+971-50', '+1-408', '+44-77', '+880-17'])}{random.randint(1000000, 9999999)}",
                    is_international=True, caller_location="International", is_known_contact=random.random() < 0.7,
                    duration_seconds=random.randint(300, 2400))
    else:  # courier, bank or clinic calling from an unknown number
        call.update(is_known_contact=False, call_frequency_24h=random.randint(2, 8), is_robocall_likely=random.random() < 0.5)
    return call


def generate_subtle_fraud_call(timestamp: datetime, user_id: str, pick=random.choice) -> Dict[str, Any]:
    """A scam call from an ordinary Indian SIM, with none of the technical giveaways."""
    call = generate_fraudulent_call(timestamp, user_id, pick)
    call.update(caller_number=f"+91-{random.choice(INDIAN_MOBILE_PREFIXES)}{random.randint(10000000, 99999999)}",
                caller_location=random.choice(["Mumbai", "Delhi", "Bangalore", "Hyderabad", "Chennai"]),
                is_international=False, sim_swap_detected=False, is_robocall_likely=False,
                call_frequency_24h=random.randint(0, 4))
    call["audio_features"].update(voice_morphing_detected=random.random() < 0.1, speech_rate_wpm=random.randint(130, 200),
                                  pitch_variance=round(random.uniform(0.2, 0.5), 2))
    return call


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
