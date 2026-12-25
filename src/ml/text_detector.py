"""
NLP-based Social Engineering Detection Module.

Detects scam messages (SMS, WhatsApp, email) based on:
- Keyword/pattern matching across multiple scam categories
- Trigger detection (urgency, authority, threat, reward, request for PII/OTP)
- Sender analysis (suspicious sender IDs, malicious domains)
- Text characteristics (ALL CAPS, excessive punctuation, length)

Every detection produces a human-readable explanation of WHY the message
was flagged. This is the "Explainable" part of the system.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Tuple


SCAM_CATEGORIES = {
    "kyc_aadhaar_update": {
        "keywords": [
            "kyc", "update kyc", "kyc update", "kyc verification", "kyc pending",
            "aadhaar", "aadhar", "uidai", "pan card", "pan verify",
            "account blocked", "account deactivated", "account frozen", "account suspended",
            "reactivate", "deactivation", "verification required", "verify immediately",
            "complete kyc", "kyc incomplete", "kyc expired"
        ],
        "weight": 0.40
    },
    "lottery_prize": {
        "keywords": [
            "congratulations", "winner", "won", "lottery", "jackpot", "prize",
            "lucky draw", "lucky winner", "selected", "claim", "claim prize",
            "claim reward", "50 lakh", "1 crore", "25 lakh", "1 lakh",
            "processing fee", "claim amount", "transfer fee", "lottery department"
        ],
        "weight": 0.40
    },
    "job_offer": {
        "keywords": [
            "earn daily", "earn from home", "work from home", "wfh", "part time job",
            "part-time", "no investment", "no experience", "earn 5000", "earn 50000",
            "earn 20000", "earn lakhs", "earn per day", "earn per hour",
            "telegram job", "whatsapp job", "youtube like job", "daily income",
            "earn money online", "easy money", "quick money", "guaranteed income"
        ],
        "weight": 0.30
    },
    "delivery_customs": {
        "keywords": [
            "parcel", "package", "courier", "customs", "customs duty",
            "intercepted", "illegal items", "drugs found", "held at customs",
            "fedex", "dhl", "blue dart", "amazon delivery", "flipkart delivery",
            "reschedule delivery", "delivery failed", "address incorrect",
            "pay to receive", "clearance fee", "customs fine"
        ],
        "weight": 0.35
    },
    "investment_scam": {
        "keywords": [
            "invest", "guaranteed returns", "guaranteed profit", "double your money",
            "500% profit", "1000% return", "100x returns", "crypto", "bitcoin",
            "ethereum", "trading tips", "stock tips", "intraday tips", "sure shot",
            "jackpot call", "ipo allotment", "multibagger", "penny stock",
            "secret tip", "insider information"
        ],
        "weight": 0.35
    },
    "cbi_police": {
        "keywords": [
            "cbi", "central bureau of investigation", "cyber cell", "cyber crime",
            "case registered", "fir lodged", "arrest warrant", "warrant issued",
            "money laundering", "illegal activity", "criminal case", "court notice",
            "legal action", "police complaint", "summons", "investigating officer",
            "officer sharma", "officer verma", "officer patel", "officer kumar",
            "income tax department", "tax department", "enforcement directorate", "ed office"
        ],
        "weight": 0.50
    },
    "electricity_utility": {
        "keywords": [
            "electricity", "power cut", "disconnection", "power disconnection",
            "disconnect tonight", "electricity board", "bses", "tata power",
            "bill overdue", "bill pending", "outstanding bill", "pay bill",
            "meter reading", "bill unpaid", "last warning", "final notice electricity"
        ],
        "weight": 0.30
    },
    "loan_scam": {
        "keywords": [
            "pre-approved loan", "instant loan", "loan approved", "loan without documents",
            "no cibil", "no credit check", "no documents", "loan in 5 minutes",
            "loan in 10 minutes", "loan disbursed", "personal loan offer",
            "quick loan", "fast cash", "urgent cash", "emergency loan"
        ],
        "weight": 0.30
    },
    "fake_refund": {
        "keywords": [
            "refund pending", "refund approved", "claim refund", "refund credited",
            "refund failed", "cancel transaction", "unauthorized transaction",
            "fraudulent transaction", "debit failed", "verify to receive",
            "click to receive", "refund will be reversed", "money will be debited"
        ],
        "weight": 0.35
    },
    "otp_request": {
        "keywords": [
            "share otp", "send otp", "tell otp", "otp bhejo", "verify otp",
            "6-digit code", "verification code", "security code", "passcode",
            "share password", "share pin", "share cvv", "share card number",
            "share aadhaar number", "share pan number", "share account number"
        ],
        "weight": 0.60
    }
}

TRIGGER_KEYWORDS = {
    "urgency": [
        "urgent", "immediately", "right now", "today", "today only", "now",
        "asap", "hurry", "last chance", "last warning", "final notice",
        "expires today", "expires soon", "within 24 hours", "within 1 hour",
        "2 hours", "tonight", "before midnight"
    ],
    "threat": [
        "block", "deactivate", "deactivated", "suspend", "suspended",
        "freeze", "frozen", "arrest", "warrant", "court", "legal action",
        "police", "fir", "case", "penalty", "fine", "jail", "prison"
    ],
    "reward": [
        "won", "winner", "congratulations", "prize", "reward", "gift",
        "free", "bonus", "cashback", "refund", "lucky", "selected",
        "claim", "lakh", "crore", "million"
    ],
    "authority": [
        "rbi", "reserve bank", "sbi", "hdfc", "icici", "axis", "kotak",
        "government", "ministry", "department", "officer", "inspector",
        "cbi", "police", "income tax", "customs", "uidai", "aadhaar",
        "cbi officer", "police officer", "cyber cell", "official"
    ],
    "request_action": [
        "click here", "click below", "click now", "tap here", "visit",
        "go to", "open", "download", "install", "register", "sign up",
        "apply", "submit", "verify", "confirm", "update", "share",
        "send", "transfer", "pay", "deposit"
    ]
}

SUSPICIOUS_SENDER_PATTERNS = [
    r"^[A-Z]{2}-[A-Z]+$",  # Like VK-RBIKYC, AD-AADHAAR
    r"^[A-Z]{2}-[A-Z]+\d+$",  # Like BX-LOTTERY1
    r"^[A-Z]{2}-LOAN$",
    r"^[A-Z]{2}-CBI$",
    r"^[A-Z]{2}-ALERT$",
    r"^noreply@(?!amazon|flipkart|google|microsoft|paytm|phonepe|gpay|axis|hdfc|sbi|icici|kotak)",  # Suspicious noreply domain
    r"@(?!com|in|org|net|gov|edu|co\.in|ac\.in|gov\.in)",  # Unusual TLD
]

LEGITIMATE_DOMAINS = [
    "amazon.in", "amazon.com", "flipkart.com", "myntra.com", "ajio.com",
    "paytm.com", "phonepe.com", "gpay.app", "google.com",
    "hdfcbank.com", "icicibank.com", "onlinesbi.com", "axisbank.com",
    "kotak.com", "pnbindia.in", "bobibanking.com", "unionbankofindia.co.in",
    "irctc.co.in", "lic.in", "sbibank.in", "yesbank.in",
    "zomato.com", "swiggy.com", "uber.com", "ola.com", "rapido.bike",
    "makemytrip.com", "goibibo.com", "cleartrip.com", "yatra.com",
    "bookmyshow.com", "paytm.in"
]


class TextFeatureContribution:
    """Represents a single feature's contribution to text risk."""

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


class SocialEngineeringDetector:
    """Detects social engineering messages with explainable risk scoring."""

    def __init__(self):
        self.compiled_patterns = [re.compile(p, re.IGNORECASE) for p in SUSPICIOUS_SENDER_PATTERNS]

    def _check_scam_categories(self, msg: Dict[str, Any]) -> Tuple[float, str, Dict[str, List[str]]]:
        """Check message against known scam category keywords."""
        content = msg.get("content", "").lower()
        content_lower = content
        matched = {}

        for category, info in SCAM_CATEGORIES.items():
            matched_keywords = []
            for kw in info["keywords"]:
                if kw in content_lower:
                    matched_keywords.append(kw)
            if matched_keywords:
                matched[category] = matched_keywords

        if not matched:
            return 0.0, "No scam category keywords detected", {}

        category_names = list(matched.keys())
        total_weight = sum(SCAM_CATEGORIES[cat]["weight"] for cat in category_names)
        avg_weight = total_weight / len(category_names) if category_names else 0

        critical_categories = ["otp_request", "cbi_police"]
        if any(cat in critical_categories for cat in category_names):
            score = 0.95
        elif len(category_names) >= 2:
            score = 0.85
        else:
            score = 0.4 + (avg_weight * 0.6)

        top_cat = category_names[0]
        top_keywords = matched[top_cat][:3]
        explanation = f"Detected {top_cat.replace('_', ' ')} scam pattern: '{', '.join(top_keywords)}'"

        return min(1.0, score), explanation, matched

    def _check_triggers(self, msg: Dict[str, Any]) -> Tuple[float, str, List[str]]:
        """Detect psychological manipulation triggers."""
        content = msg.get("content", "").lower()
        detected_triggers = []

        for trigger_type, keywords in TRIGGER_KEYWORDS.items():
            for kw in keywords:
                if kw in content:
                    detected_triggers.append(trigger_type)
                    break

        if not detected_triggers:
            return 0.0, "No psychological manipulation triggers detected", []

        unique_triggers = list(set(detected_triggers))
        if "urgency" in unique_triggers and "threat" in unique_triggers:
            score = 0.6
        elif "urgency" in unique_triggers or "threat" in unique_triggers:
            score = 0.4
        elif "request_action" in unique_triggers:
            score = 0.3
        else:
            score = 0.2

        explanation = f"Detected manipulation triggers: {', '.join(unique_triggers)}"
        return score, explanation, unique_triggers

    def _check_sender(self, msg: Dict[str, Any]) -> Tuple[float, str]:
        """Check if sender looks suspicious."""
        sender = msg.get("sender", "")
        channel = msg.get("channel", "")

        for pattern in self.compiled_patterns:
            if pattern.search(sender):
                return 0.6, f"Sender '{sender}' matches suspicious pattern"

        if "@" in sender:
            domain = sender.split("@")[-1].lower()
            if domain not in LEGITIMATE_DOMAINS and not any(domain.endswith("." + d.split(".")[-1]) for d in LEGITIMATE_DOMAINS):
                return 0.5, f"Sender uses non-standard domain '{domain}'"

        if channel == "sms" and re.match(r"^[A-Z]{2}-[A-Z]+$", sender):
            return 0.5, f"SMS sender '{sender}' is a generic alphanumeric ID (not a real company)"

        return 0.0, f"Sender '{sender}' looks legitimate"

    def _check_link(self, msg: Dict[str, Any]) -> Tuple[float, str]:
        """Check for suspicious links in the message."""
        content = msg.get("content", "")
        url_pattern = re.compile(r"https?://[^\s]+|www\.[^\s]+|\b[a-z0-9-]+\.(?:com|in|net|org|co\.in)\b\S*", re.IGNORECASE)
        urls = url_pattern.findall(content)

        if not urls:
            return 0.0, "No URLs in message"

        suspicious_keywords = ["kyc", "verify", "update", "claim", "won", "prize", "secure", "login", "confirm"]
        for url in urls:
            url_lower = url.lower()
            if any(kw in url_lower for kw in suspicious_keywords):
                return 0.7, f"Suspicious URL detected: '{url}' (contains scam keywords)"

        shortener_pattern = re.compile(r"\b(bit\.ly|tinyurl|goo\.gl|t\.co|ow\.ly|is\.gd|buff\.ly)\b", re.IGNORECASE)
        if shortener_pattern.search(content):
            return 0.6, "Message contains URL shortener (common in scams)"

        return 0.2, f"Message contains {len(urls)} URL(s) - review manually"

    def _check_text_characteristics(self, msg: Dict[str, Any]) -> Tuple[float, str]:
        """Check unusual text characteristics."""
        content = msg.get("content", "")
        if not content:
            return 0.0, "Empty message"

        upper_ratio = sum(1 for c in content if c.isupper()) / max(len(content), 1)
        exclam_count = content.count("!")
        question_count = content.count("?")

        score = 0.0
        reasons = []

        if upper_ratio > 0.5 and len(content) > 20:
            score += 0.3
            reasons.append(f"Excessive CAPS ({int(upper_ratio*100)}%)")
        if exclam_count >= 3:
            score += 0.2
            reasons.append(f"Excessive exclamation marks ({exclam_count})")

        if reasons:
            return min(0.5, score), "Text characteristics: " + ", ".join(reasons)
        return 0.0, "Normal text formatting"

    def _check_request_for_money(self, msg: Dict[str, Any]) -> Tuple[float, str]:
        """Check for money transfer requests."""
        content = msg.get("content", "").lower()
        money_patterns = [
            r"transfer\s+rs\.?\s*\d+",
            r"transfer\s+\d+",
            r"pay\s+rs\.?\s*\d+",
            r"deposit\s+rs\.?\s*\d+",
            r"send\s+rs\.?\s*\d+",
            r"rs\.?\s*\d{4,}",
            r"upi\s+(?:to|pe)\s+[a-z0-9@.-]+",
        ]

        matched = []
        for pattern in money_patterns:
            if re.search(pattern, content):
                matched.append(pattern)

        if matched:
            return 0.5, "Message requests money transfer (verify legitimacy)"
        return 0.0, "No money transfer request detected"

    def predict(self, msg: Dict[str, Any]) -> Dict[str, Any]:
        """Predict social engineering risk for a single message."""
        category_score, category_exp, matched_categories = self._check_scam_categories(msg)
        trigger_score, trigger_exp, triggers = self._check_triggers(msg)
        sender_score, sender_exp = self._check_sender(msg)
        link_score, link_exp = self._check_link(msg)
        char_score, char_exp = self._check_text_characteristics(msg)
        money_score, money_exp = self._check_request_for_money(msg)

        features = [
            TextFeatureContribution("scam_categories", category_score, list(matched_categories.keys()), category_exp),
            TextFeatureContribution("psychological_triggers", trigger_score, triggers, trigger_exp),
            TextFeatureContribution("sender_pattern", sender_score, msg.get("sender"), sender_exp),
            TextFeatureContribution("suspicious_link", link_score, "URL analysis", link_exp),
            TextFeatureContribution("text_characteristics", char_score, "formatting", char_exp),
            TextFeatureContribution("money_request", money_score, "transfer check", money_exp),
        ]

        weights = {
            "scam_categories": 0.40,
            "psychological_triggers": 0.20,
            "sender_pattern": 0.15,
            "suspicious_link": 0.15,
            "text_characteristics": 0.05,
            "money_request": 0.05,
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

        return {
            "message_id": msg.get("message_id"),
            "risk_score": round(risk_score, 4),
            "risk_level": risk_level,
            "is_fraud": is_fraud,
            "top_features": top_features,
            "explanations": top_explanations,
            "matched_categories": list(matched_categories.keys()),
            "action": (
                "BLOCK_AND_REPORT" if risk_score >= 0.8 else
                "WARN_USER" if risk_score >= 0.6 else
                "QUARANTINE" if risk_score >= 0.4 else
                "ALLOW"
            )
        }

    def predict_batch(self, messages: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        return [self.predict(msg) for msg in messages]


if __name__ == "__main__":
    import json
    import os

    data_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "data")
    with open(os.path.join(data_dir, 'text_messages.json')) as f:
        messages = json.load(f)

    detector = SocialEngineeringDetector()

    fraud_msgs = [m for m in messages if m['is_fraud']][:5]
    legit_msgs = [m for m in messages if not m['is_fraud']][:3]

    print("=== FRAUD MESSAGES ===")
    for m in fraud_msgs:
        r = detector.predict(m)
        print(f"[{m['fraud_type']}] risk={r['risk_score']:.2f}, level={r['risk_level']}, action={r['action']}")
        for e in r['explanations'][:3]:
            print(f"   - {e}")
        print()

    print("\n=== LEGIT MESSAGES ===")
    for m in legit_msgs:
        r = detector.predict(m)
        print(f"risk={r['risk_score']:.2f}, level={r['risk_level']}, action={r['action']}")
        print()
