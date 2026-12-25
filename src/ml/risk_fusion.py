"""
Risk Fusion Engine.

Combines the outputs of UPI, voice, and text detectors into a single
unified fraud risk score with cross-modal correlation analysis.

This is the key novelty: detecting compound attacks where a single
transaction is part of a larger coordinated fraud (e.g., a vishing call
instructing a UPI transfer + a follow-up text with a malicious link).
"""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple


class CorrelationPattern:
    """Represents a cross-modal correlation pattern that boosts risk."""

    def __init__(self, name: str, description: str, boost: float, modalities: List[str]):
        self.name = name
        self.description = description
        self.boost = boost
        self.modalities = modalities

    def to_dict(self) -> Dict[str, Any]:
        return {
            "pattern": self.name,
            "description": self.description,
            "boost": round(self.boost, 4),
            "modalities": self.modalities
        }


CORRELATION_PATTERNS = [
    CorrelationPattern(
        "vishing_to_upi",
        "Suspicious voice call + new beneficiary UPI transfer within 1 hour",
        0.30,
        ["voice", "upi"]
    ),
    CorrelationPattern(
        "phishing_text_then_transfer",
        "Scam text with malicious link + UPI transfer to new beneficiary within 2 hours",
        0.25,
        ["text", "upi"]
    ),
    CorrelationPattern(
        "triple_modal_attack",
        "All three signals (UPI + voice + text) show fraud patterns in same timeframe",
        0.40,
        ["upi", "voice", "text"]
    ),
    CorrelationPattern(
        "authority_voice_then_text",
        "Authority impersonation call (CBI/police) followed by threatening text",
        0.35,
        ["voice", "text"]
    ),
    CorrelationPattern(
        "lottery_text_then_upi",
        "Lottery prize text + UPI transfer to unknown beneficiary",
        0.20,
        ["text", "upi"]
    ),
    CorrelationPattern(
        "sim_swap_to_upi",
        "SIM swap detected + new device UPI transaction",
        0.40,
        ["voice", "upi"]
    ),
    CorrelationPattern(
        "international_call_high_value",
        "International scam call + high-value UPI transfer",
        0.30,
        ["voice", "upi"]
    )
]


class RiskFusionEngine:
    """Combines multi-modal risk scores into a unified assessment."""

    DEFAULT_WEIGHTS = {
        "upi": 0.40,
        "voice": 0.30,
        "text": 0.30,
        "apk": 0.30
    }

    def __init__(self, weights: Optional[Dict[str, float]] = None):
        self.weights = weights or self.DEFAULT_WEIGHTS
        self.recent_events: Dict[str, List[Dict[str, Any]]] = {}

    def _recent_events(self, user_id: str, hours: int = 4) -> List[Dict[str, Any]]:
        """Signals seen for a user in the last N hours; older ones are forgotten."""
        cutoff = datetime.now() - timedelta(hours=hours)
        self.recent_events[user_id] = [e for e in self.recent_events.get(user_id, []) if e["seen_at"] >= cutoff]
        return self.recent_events[user_id]

    @staticmethod
    def _signal(modality: str, result: Dict[str, Any]) -> Dict[str, Any]:
        """What the correlation rules need to know about one detector result."""
        tags = {f["feature"] for f in result.get("top_features", []) if f["contribution"] > 0}
        tags |= set(result.get("matched_categories", []))
        if any("law enforcement" in e for e in result.get("explanations", [])):
            tags.add("authority")
        return {"modality": modality, "risk_score": result["risk_score"], "seen_at": datetime.now(),
                "tags": {f"{modality}:{t}" for t in tags}}

    @staticmethod
    def _detect_correlations(signals: List[Dict[str, Any]]) -> List[CorrelationPattern]:
        """Match patterns among risky signals, whether they came together or in separate requests."""
        risky = [s for s in signals if s["risk_score"] > 0.4]
        seen = {s["modality"] for s in risky}
        tags = set().union(*(s["tags"] for s in risky))
        new_payee = "upi:new_beneficiary" in tags
        fires = {
            "vishing_to_upi": "voice" in seen and new_payee,
            "phishing_text_then_transfer": "text:suspicious_link" in tags and new_payee,
            "triple_modal_attack": {"upi", "voice", "text"} <= seen,
            "authority_voice_then_text": "voice:authority" in tags and "text" in seen,
            "lottery_text_then_upi": "text:lottery_prize" in tags and new_payee,
            "sim_swap_to_upi": {"voice:sim_swap", "upi:new_device"} <= tags,
            "international_call_high_value": "voice:international" in tags
                                             and bool(tags & {"upi:amount_threshold", "upi:amount_outlier"}),
        }
        return [p for p in CORRELATION_PATTERNS if fires[p.name]]

    def fuse(
        self,
        upi_result: Optional[Dict[str, Any]] = None,
        voice_result: Optional[Dict[str, Any]] = None,
        text_result: Optional[Dict[str, Any]] = None,
        apk_result: Optional[Dict[str, Any]] = None,
        event_context: Optional[Dict[str, Any]] = None
    ) -> Dict[str, Any]:
        """Fuse multiple modality results into a unified risk assessment."""
        results = {
            "upi": upi_result,
            "voice": voice_result,
            "text": text_result,
            "apk": apk_result
        }
        active_results = {k: v for k, v in results.items() if v is not None}

        if not active_results:
            return {
                "fused_risk_score": 0.0,
                "fused_risk_level": "MINIMAL",
                "is_fraud": False,
                "action": "ALLOW",
                "modal_scores": {},
                "correlations": [],
                "unified_explanation": "No signals to analyze"
            }

        total_weight = sum(self.weights[k] for k in active_results)
        weighted_sum = sum(
            active_results[k]["risk_score"] * self.weights[k]
            for k in active_results
        )
        base_score = weighted_sum / total_weight

        max_score = max(r["risk_score"] for r in active_results.values())
        if len(active_results) > 1 and max_score > 0.5:
            base_score = base_score * 0.7 + max_score * 0.3

        user_id = event_context.get("user_id") or event_context.get("sender_id") if event_context else None
        signals = [self._signal(mod, res) for mod, res in active_results.items()]
        earlier = self._recent_events(user_id) if user_id else []
        correlations = self._detect_correlations(earlier + signals)
        correlation_boost = min(0.3, sum(c.boost for c in correlations) * 0.5)
        if user_id:
            self.recent_events[user_id] = earlier + signals

        final_score = min(1.0, base_score + correlation_boost)

        risk_level = (
            "CRITICAL" if final_score >= 0.8 else
            "HIGH" if final_score >= 0.6 else
            "MEDIUM" if final_score >= 0.4 else
            "LOW" if final_score >= 0.2 else
            "MINIMAL"
        )

        is_fraud = final_score >= 0.5
        action = (
            "BLOCK" if final_score >= 0.8 else
            "HOLD_FOR_VERIFICATION" if final_score >= 0.6 else
            "ALERT_USER" if final_score >= 0.4 else
            "ALLOW"
        )

        unified_explanation = self._build_unified_explanation(
            active_results, correlations, final_score
        )

        all_explanations = []
        for mod, res in active_results.items():
            for exp in res.get("explanations", [])[:2]:
                all_explanations.append(f"[{mod.upper()}] {exp}")

        for corr in correlations:
            all_explanations.append(f"[CORRELATION] {corr.description}")

        return {
            "fused_risk_score": round(final_score, 4),
            "fused_risk_level": risk_level,
            "is_fraud": is_fraud,
            "action": action,
            "modal_scores": {
                k: {
                    "risk_score": v["risk_score"],
                    "risk_level": v["risk_level"],
                    "is_fraud": v["is_fraud"]
                }
                for k, v in active_results.items()
            },
            "correlations": [c.to_dict() for c in correlations],
            "correlation_boost": round(correlation_boost, 4),
            "unified_explanation": unified_explanation,
            "all_explanations": all_explanations
        }

    def _build_unified_explanation(
        self,
        active_results: Dict[str, Dict[str, Any]],
        correlations: List[CorrelationPattern],
        final_score: float
    ) -> str:
        """Build a unified, human-readable explanation."""
        parts = []

        if len(active_results) == 1:
            mod = list(active_results.keys())[0]
            res = active_results[mod]
            parts.append(
                f"{mod.upper()} risk score: {res['risk_score']:.2f} ({res['risk_level']}). "
            )
        else:
            parts.append("Cross-modal risk assessment: ")
            for mod, res in active_results.items():
                parts.append(f"{mod.upper()}={res['risk_score']:.2f} ({res['risk_level']})")
            parts.append(". ")

        if correlations:
            parts.append(
                f"Detected {len(correlations)} cross-modal correlation(s): "
            )
            for c in correlations[:2]:
                parts.append(f"{c.description}; ")
            parts.append(". ")

        if final_score >= 0.8:
            parts.append("CRITICAL: Immediate action recommended.")
        elif final_score >= 0.6:
            parts.append("HIGH RISK: Hold for verification.")
        elif final_score >= 0.4:
            parts.append("MEDIUM RISK: Alert user.")
        else:
            parts.append("LOW RISK: Allow transaction.")

        return "".join(parts)


if __name__ == "__main__":
    import json
    import os
    import sys
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from ml.upi_detector import UPIFraudDetector
    from ml.voice_detector import VoicePhishingDetector
    from ml.text_detector import SocialEngineeringDetector

    data_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "..", "data")

    with open(os.path.join(data_dir, 'user_history_USR0001.json')) as f:
        upi_history = json.load(f)
    with open(os.path.join(data_dir, 'test_transactions.json')) as f:
        upi_data = json.load(f)
    with open(os.path.join(data_dir, 'voice_calls.json')) as f:
        voice_data = json.load(f)
    with open(os.path.join(data_dir, 'text_messages.json')) as f:
        text_data = json.load(f)

    upi_det = UPIFraudDetector()
    upi_det.load_user_history(upi_history)
    voice_det = VoicePhishingDetector()
    text_det = SocialEngineeringDetector()

    fusion = RiskFusionEngine()

    fraud_upi = next(t for t in upi_data if t['is_fraud'] and t['sender_id'] == 'USR0001')
    fraud_voice = next(c for c in voice_data if c['is_fraud'] and c['user_id'] == 'USR0001')
    fraud_text = next(m for m in text_data if m['is_fraud'] and m['user_id'] == 'USR0001')

    upi_res = upi_det.predict(fraud_upi)
    voice_res = voice_det.predict(fraud_voice)
    text_res = text_det.predict(fraud_text)

    result = fusion.fuse(
        upi_result=upi_res,
        voice_result=voice_res,
        text_result=text_res,
        event_context={"user_id": "USR0001", "transaction_id": fraud_upi["transaction_id"]}
    )

    print("=== FUSED RISK ASSESSMENT ===")
    print(f"Unified Risk Score: {result['fused_risk_score']}")
    print(f"Risk Level: {result['fused_risk_level']}")
    print(f"Action: {result['action']}")
    print(f"\nModal Scores: {result['modal_scores']}")
    print(f"\nUnified Explanation: {result['unified_explanation']}")
    print(f"\nAll Explanations:")
    for exp in result['all_explanations'][:5]:
        print(f"  - {exp}")
