"""Turn events into named numeric features. Shared by training and by the JSON models.

IDs, names and UPI IDs are left out on purpose: in synthetic data they give the answer away.
"""
import math
import re
from datetime import datetime
from typing import Any, Dict

from .text_detector import LEGITIMATE_DOMAINS
from .voice_detector import INDIAN_NUMBER_PATTERN, VoicePhishingDetector

URL = re.compile(r"(?:https?://|www\.)\S+", re.I)
SHORTENER = re.compile(r"//(?:bit\.ly|tinyurl|goo\.gl|t\.co|is\.gd)", re.I)
Features = Dict[str, float]


def words(text: str) -> Features:
    """Presence of single words and word pairs, with links and numbers made anonymous."""
    text = re.sub(r"\d[\d,.:\-]*", " numtoken ", URL.sub(" urltoken ", text.lower()))
    tokens = re.findall(r"[a-z]+", text)
    return {**{f"w:{a}": 1.0 for a in tokens}, **{f"w:{a} {b}": 1.0 for a, b in zip(tokens, tokens[1:])}}


def upi_features(txn: Dict[str, Any], profile: Any = None) -> Features:
    """profile is the sender's UserProfile from the rule engine, so both engines know the same history."""
    amount, hour = txn["amount"], datetime.fromisoformat(txn["timestamp"]).hour
    f = {
        "log_amount": math.log10(amount + 1),
        "over_50k": float(amount > 50000),
        "new_payee": float(txn.get("is_new_beneficiary", False)),
        "new_device": float(txn.get("is_new_device", False)),
        "international": float(txn.get("is_international", False)),
        "night": float(hour < 6 or hour >= 23),
        f"type={txn.get('transaction_type')}": 1.0,
        f"category={txn.get('merchant_category')}": 1.0,
    }
    if profile is not None and profile.transaction_count >= 5 and profile.avg_amount > 0:
        f["times_usual_amount"] = min(math.log2(amount / profile.avg_amount + 1), 6)
        f["over_p99"] = float(amount > profile.p99_amount)
        f["other_device"] = float(txn.get("device_id") != profile.primary_device)
    return f


def voice_features(call: Dict[str, Any]) -> Features:
    number, audio = re.sub(r"[\s-]", "", call["caller_number"]), call.get("audio_features", {})
    transcript = call.get("transcript", "")
    return {
        "international": float(call.get("is_international", False)),
        "scam_prefix": float(call["caller_number"].startswith(tuple(VoicePhishingDetector.SUSPICIOUS_PREFIXES))),
        "indian_mobile": float(bool(INDIAN_NUMBER_PATTERN.match(number))),
        "known_contact": float(call.get("is_known_contact", True)),
        "incoming": float(call.get("direction") == "incoming"),
        "sim_swap": float(call.get("sim_swap_detected", False)),
        "robocall": float(call.get("is_robocall_likely", False)),
        "calls_24h": min(call.get("call_frequency_24h", 0), 20) / 10,
        "log_duration": math.log10(call.get("duration_seconds", 0) + 1),
        "voice_morphing": float(audio.get("voice_morphing_detected", False)),
        "speech_rate": audio.get("speech_rate_wpm", 150) / 100,
        "pitch_variance": audio.get("pitch_variance", 0.35),
        "has_transcript": float(bool(transcript)),
        **words(transcript),
    }


def text_features(msg: Dict[str, Any]) -> Features:
    content, sender = msg["content"], msg["sender"]
    hosts = [re.sub(r"^(?:https?://)?(?:www\.)?", "", u, flags=re.I).split("/")[0].lower() for u in URL.findall(content)]
    known = [any(h == d or h.endswith("." + d) for d in LEGITIMATE_DOMAINS) for h in hosts]
    return {
        f"channel={msg.get('channel')}": 1.0,
        "from_phone": float(sender.startswith("+")),
        "from_header": float(bool(re.match(r"^[A-Z]{2}-[A-Z]+$", sender))),
        "known_link": float(any(known)),
        "unknown_link": float(any(not k for k in known)),
        "short_link": float(bool(SHORTENER.search(content))),
        "app_file": float(".apk" in content.lower()),
        "exclamations": min(content.count("!"), 5) / 5,
        "capitals": sum(c.isupper() for c in content) / max(len(content), 1),
        **words(content),
    }


def combined_features(logits: Dict[str, float]) -> Features:
    """Input of the combined model: which signals are present and what each single model made of them."""
    return {**{f"has_{p}": 1.0 for p in logits}, **{f"{p}_logit": max(-8.0, min(8.0, v)) for p, v in logits.items()}}
