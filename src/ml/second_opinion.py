"""The trained models' view of an event, shown beside the rule engine's decision.

It never changes the rule engine's score, action or fraud flag. If the models cannot be loaded or fail on an
event, there is simply no second opinion.
"""
import logging
from typing import Any, Dict, List, Optional

from .features import combined_features, text_features, upi_features, voice_features
from .ml_model import MODEL_DIR, load_model

log = logging.getLogger("fraud_shield")

NOTE = "Experimental model trained on synthetic data. It does not affect the action."
LABELS = {
    "log_amount": "payment amount", "over_50k": "amount over Rs 50,000", "times_usual_amount": "amount compared with usual",
    "over_p99": "larger than almost all past payments", "new_payee": "new payee", "other_device": "not the usual phone",
    "night": "late at night", "scam_prefix": "number prefix used by scammers", "calls_24h": "calls in the last day",
    "log_duration": "length of the call", "incoming": "incoming call", "app_file": "link to an app file",
    "from_header": "sent from a business-style SMS sender", "from_phone": "sent from a phone number",
    "unknown_link": "link to an unknown site", "short_link": "shortened link", "capitals": "many capital letters",
    "upi_logit": "the payment", "voice_logit": "the call", "text_logit": "the message",
}


def _label(feature: str) -> str:
    if feature.startswith("w:"):
        return "wording: " + feature[2:].replace("numtoken", "(number)").replace("urltoken", "(link)")
    return LABELS.get(feature, feature.replace("=", ": ").replace("_", " "))


class SecondOpinion:
    def __init__(self, folder=MODEL_DIR):
        try:
            self.models = {name: load_model(name, folder) for name in ("upi", "voice", "text", "compound")}
        except (OSError, ValueError, KeyError) as e:
            log.error("Second opinion is off: %s", e)
            self.models = {}

    def _judge(self, name: str, features: Dict[str, float], rules_flag: bool) -> Dict[str, Any]:
        model = self.models[name]
        score = model.score(features)
        flags = score >= model.threshold
        reasons: List[str] = [_label(k) for k, _ in model.reasons(features, 8) if not k.startswith("has_")][:3]
        return {"score": round(score, 4), "cutoff": round(model.threshold, 4), "leans_scam": flags,
                "agrees_with_rules": flags == rules_flag, "reasons": reasons if flags else [], "note": NOTE}

    def give(self, rules_flag: bool, upi: Optional[dict] = None, voice: Optional[dict] = None,
             text: Optional[dict] = None, profile: Any = None) -> Optional[Dict[str, Any]]:
        """Judge one event, or a payment together with a call and/or message. None if there is nothing to say."""
        if not self.models:
            return None
        try:
            parts = {}
            if upi:
                parts["upi"] = upi_features(upi, profile)
            if voice:
                parts["voice"] = voice_features(voice)
            if text:
                parts["text"] = text_features(text)
            if len(parts) == 1:
                return self._judge(*parts.popitem(), rules_flag)
            if "upi" not in parts:  # the combined model has only seen cases with a payment
                return None
            logits = {name: self.models[name].logit(f) for name, f in parts.items()}
            return self._judge("compound", combined_features(logits), rules_flag)
        except Exception as e:  # advisory only: it must never cost the caller the real answer
            log.error("Second opinion failed: %s", type(e).__name__)
            return None
