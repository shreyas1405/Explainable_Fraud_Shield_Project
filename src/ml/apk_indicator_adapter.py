"""
APK Scam Indicator Adapter.

Turns the report of the offline APK sandbox (03-android-apk-scam-indicators.json)
into the same explainable risk results as the UPI, voice and text detectors.
It reads that JSON only: it never opens an APK and never contacts an address.

Usage: py -m src.ml.apk_indicator_adapter <report.json>
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any, Dict, List

from .upi_detector import FeatureContribution

P = "android.permission."
LIVE_URL = re.compile(r"(?:https?|wss?|ftp)://", re.I)

WEIGHTS = {
    "sms_exfil_combo": 0.50,
    "accessibility_overlay_combo": 0.50,
    "hardcoded_webhook": 0.40,
    "upi_intent_redirect": 0.30,
    "dynamic_dex_loader": 0.30,
    "notification_access": 0.30,
    "call_interception": 0.20,
    "debug_or_test_cert": 0.20,
    "webview_bridge": 0.10,
}


def load_report(path: str) -> Dict[str, Any]:
    """Load a sandbox report, refusing one that still holds live links."""
    with open(path, "r", encoding="utf-8") as f:
        text = f.read()
    if LIVE_URL.search(text):
        raise ValueError("Report contains live URLs; only defanged indicators are accepted")
    report = json.loads(text)
    if not isinstance(report, dict) or not isinstance(report.get("apks"), list):
        raise ValueError("Not an APK indicator report: 'apks' list is missing")
    return report


def _features(apk: Dict[str, Any]) -> List[FeatureContribution]:
    perms = set(apk.get("permissions", [])) | set(apk.get("dangerous_permissions", []))
    found = apk.get("indicators", {})

    def has(*names: str) -> bool:
        return any(P + n in perms for n in names)

    features = []

    def add(name: str, score: float, value: Any, explanation: str) -> None:
        features.append(FeatureContribution(name, score, value, explanation))

    if has("READ_SMS", "RECEIVE_SMS") or "sms_receiver" in found or "sms_read_api" in found:
        if has("INTERNET", "SEND_SMS"):
            add("sms_exfil_combo", 0.9, True, "Can read your SMS and send data out, which is how OTPs are stolen")
        else:
            add("sms_exfil_combo", 0.5, True, "Can read your SMS, including OTPs")

    accessibility, overlay = "accessibility_service" in found, has("SYSTEM_ALERT_WINDOW")
    if accessibility and overlay:
        add("accessibility_overlay_combo", 0.9, True,
            "Can control your screen and draw over other apps, so it can fake a bank or UPI PIN page")
    elif accessibility:
        add("accessibility_overlay_combo", 0.5, True, "Can read and control your screen through accessibility access")
    elif overlay:
        add("accessibility_overlay_combo", 0.2, True, "Can draw over other apps")

    if "suspicious_endpoint" in found:
        kinds = sorted({e.split(":", 1)[0] for e in found["suspicious_endpoint"]})
        add("hardcoded_webhook", 0.9, kinds,
            f"Contains a {', '.join(kinds).replace('_', ' ')} address, often used to collect stolen data")

    if "upi_hardcoded_payee" in found:
        add("upi_intent_redirect", 0.9, True, "Has a UPI payment link with a fixed payee built in")
    elif "upi_scheme_handler" in found:
        add("upi_intent_redirect", 0.6, True, "Registers itself to open UPI payment links meant for your UPI app")
    elif "upi_payment_link" in found:
        add("upi_intent_redirect", 0.2, True, "Can start UPI payments (normal for shopping apps)")

    installs, loads = has("REQUEST_INSTALL_PACKAGES"), "dynamic_dex_loading" in found
    if installs and loads:
        add("dynamic_dex_loader", 0.9, True, "Can install other apps and load hidden code after installation")
    elif installs or loads:
        add("dynamic_dex_loader", 0.4, True, "Can install other apps" if installs else "Loads extra code while running")

    if "notification_listener" in found:
        add("notification_access", 0.7, True, "Can read your notifications, including bank alerts and OTPs")
    if "call_receiver" in found and has("READ_CALL_LOG", "READ_PHONE_STATE", "PROCESS_OUTGOING_CALLS"):
        add("call_interception", 0.6, True, "Watches your incoming or outgoing calls")
    signature = apk.get("signature") or {}
    if signature.get("debug_certificate") or signature.get("verified") is False:
        add("debug_or_test_cert", 0.8, True,
            "Signed with a developer test key" if signature.get("debug_certificate") else "Has no valid signature")
    if "webview_js_bridge" in found:
        add("webview_bridge", 0.5, True, "Lets web pages inside the app call its code")
    return features


def score_apk(apk: Dict[str, Any]) -> Dict[str, Any]:
    """Score one entry of the report's 'apks' list."""
    status = apk.get("status")
    features = sorted(_features(apk), key=lambda f: f.contribution * WEIGHTS[f.feature_name], reverse=True)

    # The other detectors average their features, which would hide one decisive
    # combination here. Each signal instead removes part of the remaining doubt.
    doubt = 1.0
    for f in features:
        doubt *= 1 - f.contribution * WEIGHTS[f.feature_name]
    score = 1 - doubt

    level = (
        "CRITICAL" if score >= 0.8 else
        "HIGH" if score >= 0.6 else
        "MEDIUM" if score >= 0.4 else
        "LOW" if score >= 0.2 else
        "MINIMAL"
    )
    action = (
        "BLOCK_INSTALL" if score >= 0.8 else
        "WARN_USER" if score >= 0.6 else
        "REVIEW" if score >= 0.4 else
        "ALLOW"
    )
    explanations = [f.explanation for f in features[:5]]
    if status != "scanned":
        # An app that could not be read fully must never look safe.
        explanations.append("The app could not be fully read, so more may be hidden")
        if score < 0.4:
            level, action = "UNKNOWN", "REVIEW"

    return {
        "file": apk.get("file"),
        "sha256": apk.get("sha256"),
        "package": apk.get("package"),
        "risk_score": round(score, 4),
        "risk_level": level,
        "is_fraud": score >= 0.5,
        "top_features": [f.to_dict() for f in features[:5]],
        "explanations": explanations,
        "action": action,
    }


def score_report(report: Dict[str, Any]) -> Dict[str, Any]:
    """Score every APK in a report."""
    return {"scan_status": report.get("status"), "results": [score_apk(a) for a in report["apks"]]}


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    print(json.dumps(score_report(load_report(sys.argv[1])), indent=2))
