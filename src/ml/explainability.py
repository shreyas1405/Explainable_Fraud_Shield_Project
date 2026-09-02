"""
Unified Explainability Layer.

Takes individual risk assessment results and produces:
- Plain-language explanations
- Structured JSON explanations with feature contributions
- Visualizable explanation data for the dashboard
- Action recommendations
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional


class ExplanationFormatter:
    """Formats risk assessments into human-readable explanations."""

    @staticmethod
    def format_alert_message(result: Dict[str, Any], transaction_context: Optional[Dict[str, Any]] = None) -> str:
        """Format a fraud alert as a user-facing message."""
        risk_level = result.get("fused_risk_level") or result.get("risk_level", "UNKNOWN")
        risk_score = result.get("fused_risk_score") or result.get("risk_score", 0)
        action = result.get("action", "REVIEW")

        if action == "ALLOW" or risk_level in ["MINIMAL", "LOW"]:
            return f"Transaction allowed. Risk: {risk_level} ({risk_score:.0%})"

        header_map = {
            "CRITICAL": "[CRITICAL] FRAUD ALERT",
            "HIGH": "[HIGH RISK] FRAUD WARNING",
            "MEDIUM": "[MEDIUM RISK] Please verify",
            "LOW": "[LOW RISK] Looks normal"
        }
        header = header_map.get(risk_level, "[REVIEW NEEDED]")

        lines = [
            f"{header}",
            f"Risk Score: {risk_score:.0%} ({risk_level})",
            f"Recommended Action: {action.replace('_', ' ').title()}",
            ""
        ]

        if "all_explanations" in result:
            lines.append("Why we flagged this:")
            for exp in result["all_explanations"][:5]:
                lines.append(f"  - {exp}")
        elif "explanations" in result:
            lines.append("Why we flagged this:")
            for exp in result["explanations"][:5]:
                lines.append(f"  - {exp}")

        if result.get("correlations"):
            lines.append("")
            lines.append("Cross-modal correlations detected:")
            for corr in result["correlations"][:3]:
                lines.append(f"  - {corr['description']}")

        return "\n".join(lines)

    @staticmethod
    def to_dashboard_data(result: Dict[str, Any]) -> Dict[str, Any]:
        """Format result for dashboard display."""
        return {
            "risk_score": result.get("fused_risk_score") or result.get("risk_score", 0),
            "risk_level": result.get("fused_risk_level") or result.get("risk_level", "UNKNOWN"),
            "action": result.get("action", "REVIEW"),
            "is_fraud": result.get("is_fraud", False),
            "explanations": result.get("all_explanations") or result.get("explanations", []),
            "top_features": result.get("top_features", []),
            "modal_scores": result.get("modal_scores", {}),
            "correlations": result.get("correlations", []),
            "alert_message": ExplanationFormatter.format_alert_message(result)
        }


if __name__ == "__main__":
    sample = {
        "fused_risk_score": 0.78,
        "fused_risk_level": "HIGH",
        "action": "HOLD_FOR_VERIFICATION",
        "is_fraud": True,
        "all_explanations": [
            "[UPI] Amount Rs 75,000 is 5x your average (Rs 15,000)",
            "[UPI] Beneficiary is new",
            "[VOICE] Caller is from known scam country",
            "[TEXT] Contains OTP request keywords"
        ],
        "correlations": [
            {"description": "Vishing call + new beneficiary UPI transfer within 1 hour", "boost": 0.30}
        ]
    }
    print(ExplanationFormatter.format_alert_message(sample))
