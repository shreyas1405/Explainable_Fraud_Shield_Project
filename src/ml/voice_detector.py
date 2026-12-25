"""
Voice Phishing (Vishing) Detection Module.

Detects fraudulent voice calls based on:
- Caller metadata (international number, unknown contact, SIM swap signals)
- Call pattern analysis (velocity dialing, unusual duration)
- Audio features (voice morphing, background noise, speech rate)
- Transcript keyword analysis (if available)

Every detection produces a human-readable explanation.
"""

from __future__ import annotations

import re
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Tuple


SUSPICIOUS_CALL_PATTERNS = [
    r"\+92\d+",  # Pakistan
    r"\+234\d+",  # Nigeria
    r"\+880\d+",  # Bangladesh
    r"\+254\d+",  # Kenya
    r"\+1-809\d+",  # Dominican Republic (known scam prefix)
    r"\+1-876\d+",  # Jamaica (known scam prefix)
    r"140\d+",  # Known Indian scam prefix
    r"1900\d+",  # Premium rate scam
]

TRANSCRIPT_SCAM_KEYWORDS = {
    "kyc_update": ["kyc", "update kyc", "account blocked", "deactivated", "verify immediately"],
    "aadhaar": ["aadhaar", "uidai", "aadhar", "verify aadhaar"],
    "cbi": ["cbi", "central bureau", "investigation", "arrest warrant", "money laundering"],
    "police": ["police", "cyber cell", "case registered", "legal action", "arrest"],
    "customs": ["customs", "parcel intercepted", "illegal items", "fine"],
    "electricity": ["electricity", "disconnect", "power cut", "bill overdue"],
    "income_tax": ["income tax", "tax evasion", "settlement"],
    "bank_otp": ["share otp", "share the otp", "tell me the otp", "6-digit code", "verify otp"],
    "digital_arrest": ["digital arrest", "stay on call", "do not disconnect", "video call", "skype"],
    "urgency": ["urgent", "immediately", "right now", "today only", "last warning", "final notice"],
    "threat": ["arrest", "legal action", "warrant", "police case", "court"],
    "request_pii": ["share aadhaar", "send otp", "tell me your", "verify your account", "share pan", "share card"]
}

INDIAN_NUMBER_PATTERN = re.compile(r"^\+91\d{10}$")


class VoiceFeatureContribution:
    """Represents a single feature's contribution to voice risk."""

    def __init__(self, feature_name: str, contribution: float, value: Any, explanation: str):
        self.feature_name = feature_name
        self.contribution = max(0.0, min(1.0, contribution))
        self.value = value
        self.explanation = explanation

    def to_dict(self) -> Dict[str, Any]:
        return {
            "feature": self.feature_name,
            "contribution": round(self.contribution, 4),
            "value": self.value,
            "explanation": self.explanation
        }


class VoicePhishingDetector:
    """Detects voice phishing calls with explainable risk scoring."""

    SUSPICIOUS_PREFIXES = ["+92", "+234", "+880", "+254", "+1-809", "+1-876"]

    def __init__(self):
        self.recent_calls: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self.known_contacts: Dict[str, set] = defaultdict(set)
        self.velocity_window_minutes = 60
        self.high_velocity_threshold = 5

    def load_user_history(self, calls: List[Dict[str, Any]]) -> None:
        """Build per-user known contact list from history."""
        for call in calls:
            if call.get("is_fraud"):
                continue
            user_id = call["user_id"]
            if call.get("is_known_contact"):
                self.known_contacts[user_id].add(call["caller_number"])

    def _check_caller_number(self, call: Dict[str, Any]) -> Tuple[float, str]:
        caller = call.get("caller_number", "")
        for pattern in SUSPICIOUS_CALL_PATTERNS:
            if re.match(pattern.replace("\\d+", ""), caller):
                return 0.95, f"Caller number '{caller}' matches known scam country prefix"

        if any(caller.startswith(prefix) for prefix in self.SUSPICIOUS_PREFIXES):
            return 0.85, f"Caller number '{caller}' is from high-risk country for scams"

        if not INDIAN_NUMBER_PATTERN.match(re.sub(r"[\s-]", "", caller)):
            return 0.6, f"Caller number '{caller}' has unusual format"

        return 0.0, f"Caller number '{caller}' is standard Indian mobile"

    def _check_known_contact(self, call: Dict[str, Any]) -> Tuple[float, str]:
        user_id = call.get("user_id", "")
        caller = call.get("caller_number", "")
        if not call.get("is_known_contact", True) and user_id in self.known_contacts:
            if caller not in self.known_contacts[user_id]:
                return 0.5, f"Caller '{caller}' is NOT in your known contacts"
        elif not call.get("is_known_contact", True):
            return 0.4, "Caller is marked as unknown contact"
        return 0.0, f"Caller '{caller}' is in your contacts"

    def _check_sim_swap(self, call: Dict[str, Any]) -> Tuple[float, str]:
        if call.get("sim_swap_detected", False):
            return 0.95, "SIM swap detected on your number before this call (high-risk indicator)"
        return 0.0, "No SIM swap signals detected"

    def _check_international(self, call: Dict[str, Any]) -> Tuple[float, str]:
        if call.get("is_international", False):
            location = call.get("caller_location", "Unknown")
            return 0.7, f"International call from '{location}' (unusual for legitimate contacts)"
        return 0.0, f"Domestic call from '{call.get('caller_location', 'India')}'"

    def _check_voice_morphing(self, call: Dict[str, Any]) -> Tuple[float, str]:
        audio = call.get("audio_features", {})
        if audio.get("voice_morphing_detected", False):
            return 0.85, "Voice morphing detected in audio (caller may be using voice changer)"
        return 0.0, "Voice appears natural (no morphing detected)"

    def _check_speech_rate(self, call: Dict[str, Any]) -> Tuple[float, str]:
        audio = call.get("audio_features", {})
        rate = audio.get("speech_rate_wpm", 0)
        if rate > 200:
            return 0.5, f"Unusually fast speech rate ({rate} WPM) - common in scam calls to pressure victims"
        elif rate < 100:
            return 0.3, f"Unusually slow speech rate ({rate} WPM) - may indicate script reading"
        return 0.0, f"Normal speech rate ({rate} WPM)"

    def _check_pitch_variance(self, call: Dict[str, Any]) -> Tuple[float, str]:
        audio = call.get("audio_features", {})
        variance = audio.get("pitch_variance", 0.5)
        if variance < 0.15:
            return 0.4, f"Very flat pitch variance ({variance}) - unusual for natural conversation"
        return 0.0, f"Normal pitch variance ({variance})"

    def _check_robocall(self, call: Dict[str, Any]) -> Tuple[float, str]:
        if call.get("is_robocall_likely", False):
            return 0.7, "Robocall patterns detected (automated system likely)"
        return 0.0, "No robocall patterns detected"

    def _check_call_frequency(self, call: Dict[str, Any]) -> Tuple[float, str]:
        user_id = call.get("user_id", "")
        ts = datetime.fromisoformat(call["timestamp"])
        window_start = ts - timedelta(minutes=self.velocity_window_minutes)
        recent = self.recent_calls.get(user_id, [])
        recent_in_window = [
            c for c in recent
            if datetime.fromisoformat(c["timestamp"]) >= window_start
        ]
        self.recent_calls[user_id] = recent_in_window
        count = len(recent_in_window) + 1

        if count >= self.high_velocity_threshold:
            return 0.8, f"{count} calls in last {self.velocity_window_minutes} minutes (high velocity)"
        elif count >= 3:
            return 0.4, f"{count} calls in last {self.velocity_window_minutes} minutes (elevated)"
        return 0.0, f"{count} calls in last {self.velocity_window_minutes} minutes (normal)"

    def _check_duration(self, call: Dict[str, Any]) -> Tuple[float, str]:
        duration = call.get("duration_seconds", 0)
        if duration < 10:
            return 0.4, f"Very short call ({duration}s) - common in OTP/verification scams"
        elif duration > 1200:
            return 0.5, f"Very long call ({duration}s = {duration//60} min) - common in 'digital arrest' scams"
        return 0.0, f"Call duration {duration}s ({duration//60}m {duration%60}s) is normal"

    def _check_transcript(self, call: Dict[str, Any]) -> Tuple[float, str]:
        transcript = call.get("transcript", "").lower()
        if not transcript:
            return 0.0, "No transcript available"

        detected_categories = []
        detected_keywords = []

        for category, keywords in TRANSCRIPT_SCAM_KEYWORDS.items():
            for kw in keywords:
                if kw in transcript:
                    detected_categories.append(category)
                    detected_keywords.append(kw)
                    break

        if "bank_otp" in detected_categories or "request_pii" in detected_categories:
            return 0.95, f"Transcript contains OTP/PII request: '{', '.join(detected_keywords)}' (CRITICAL scam indicator)"
        elif "cbi" in detected_categories or "police" in detected_categories or "digital_arrest" in detected_categories:
            return 0.90, f"Transcript mentions law enforcement threats: '{', '.join(detected_keywords)}' (impersonation scam)"
        elif "customs" in detected_categories or "electricity" in detected_categories or "income_tax" in detected_categories:
            return 0.80, f"Transcript contains government impersonation: '{', '.join(detected_keywords)}'"
        elif "kyc_update" in detected_categories or "aadhaar" in detected_categories:
            return 0.75, f"Transcript contains KYC/Aadhaar scam keywords: '{', '.join(detected_keywords)}'"
        elif "urgency" in detected_categories or "threat" in detected_categories:
            return 0.5, f"Transcript contains urgency/threat language: '{', '.join(detected_keywords)}'"

        return 0.1, "Transcript does not contain known scam keywords"

    def predict(self, call: Dict[str, Any]) -> Dict[str, Any]:
        """Predict vishing risk for a single call with full explanation."""
        caller_score, caller_exp = self._check_caller_number(call)
        contact_score, contact_exp = self._check_known_contact(call)
        sim_swap_score, sim_swap_exp = self._check_sim_swap(call)
        intl_score, intl_exp = self._check_international(call)
        morph_score, morph_exp = self._check_voice_morphing(call)
        rate_score, rate_exp = self._check_speech_rate(call)
        pitch_score, pitch_exp = self._check_pitch_variance(call)
        robo_score, robo_exp = self._check_robocall(call)
        freq_score, freq_exp = self._check_call_frequency(call)
        duration_score, duration_exp = self._check_duration(call)
        transcript_score, transcript_exp = self._check_transcript(call)

        features = [
            VoiceFeatureContribution("caller_number", caller_score, call.get("caller_number"), caller_exp),
            VoiceFeatureContribution("known_contact", contact_score, call.get("is_known_contact"), contact_exp),
            VoiceFeatureContribution("sim_swap", sim_swap_score, call.get("sim_swap_detected"), sim_swap_exp),
            VoiceFeatureContribution("international", intl_score, call.get("is_international"), intl_exp),
            VoiceFeatureContribution("voice_morphing", morph_score, call.get("audio_features", {}).get("voice_morphing_detected"), morph_exp),
            VoiceFeatureContribution("speech_rate", rate_score, call.get("audio_features", {}).get("speech_rate_wpm"), rate_exp),
            VoiceFeatureContribution("pitch_variance", pitch_score, call.get("audio_features", {}).get("pitch_variance"), pitch_exp),
            VoiceFeatureContribution("robocall", robo_score, call.get("is_robocall_likely"), robo_exp),
            VoiceFeatureContribution("call_frequency", freq_score, freq_exp.split(" ")[0], freq_exp),
            VoiceFeatureContribution("call_duration", duration_score, call.get("duration_seconds"), duration_exp),
            VoiceFeatureContribution("transcript_keywords", transcript_score, call.get("transcript", "")[:50], transcript_exp),
        ]

        weights = {
            "caller_number": 0.30,
            "known_contact": 0.10,
            "sim_swap": 0.25,
            "international": 0.15,
            "voice_morphing": 0.20,
            "speech_rate": 0.05,
            "pitch_variance": 0.05,
            "robocall": 0.15,
            "call_frequency": 0.10,
            "call_duration": 0.05,
            "transcript_keywords": 0.40,
        }

        total_weight = sum(weights.values())
        weighted_sum = sum(f.contribution * weights[f.feature_name] for f in features)
        risk_score = min(1.0, weighted_sum / total_weight)
        risk_score = risk_score ** 0.7

        sorted_features = sorted(features, key=lambda f: f.contribution, reverse=True)
        top_explanations = [f.explanation for f in sorted_features[:5] if f.contribution > 0]
        top_features = [f.to_dict() for f in sorted_features[:5]]

        is_fraud = risk_score >= 0.5
        risk_level = (
            "CRITICAL" if risk_score >= 0.8 else
            "HIGH" if risk_score >= 0.6 else
            "MEDIUM" if risk_score >= 0.4 else
            "LOW" if risk_score >= 0.2 else
            "MINIMAL"
        )

        self.recent_calls[call.get("user_id", "")].append(call)

        return {
            "call_id": call.get("call_id"),
            "risk_score": round(risk_score, 4),
            "risk_level": risk_level,
            "is_fraud": is_fraud,
            "top_features": top_features,
            "explanations": top_explanations,
            "action": (
                "BLOCK_CALLER" if risk_score >= 0.8 else
                "WARN_USER" if risk_score >= 0.6 else
                "FLAG_FOR_REVIEW" if risk_score >= 0.4 else
                "ALLOW"
            )
        }

    def predict_batch(self, calls: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [self.predict(call) for call in calls]


if __name__ == "__main__":
    import json
    import os

    data_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "data")
    with open(os.path.join(data_dir, 'voice_calls.json')) as f:
        calls = json.load(f)

    detector = VoicePhishingDetector()
    legit_history = [c for c in calls if not c['is_fraud']][:50]
    detector.load_user_history(legit_history)

    fraud_calls = [c for c in calls if c['is_fraud']][:3]
    legit_calls = [c for c in calls if not c['is_fraud']][:2]

    print("=== FRAUD CALLS ===")
    for c in fraud_calls:
        r = detector.predict(c)
        print(f"[{c['fraud_type']}] risk={r['risk_score']:.2f}, level={r['risk_level']}, action={r['action']}")
        for e in r['explanations'][:3]:
            print(f"   - {e}")
        print()

    print("\n=== LEGIT CALLS ===")
    for c in legit_calls:
        r = detector.predict(c)
        print(f"risk={r['risk_score']:.2f}, level={r['risk_level']}, action={r['action']}")
        print()
