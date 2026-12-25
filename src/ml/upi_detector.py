"""
UPI Fraud Detection Module.

Pure-Python implementation (no scipy/sklearn dependency) that detects fraudulent
UPI transactions using a combination of:
- Statistical anomaly detection (z-score, percentile-based)
- Rule-based risk scoring (velocity, new beneficiary, new device, etc.)
- User baseline profiling (amount, time, location patterns)

Every detection produces a human-readable explanation of WHY the transaction
was flagged. This is the "Explainable" part of the system.
"""

from __future__ import annotations

import json
import math
import os
import statistics
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any, Dict, List, Optional, Tuple


class UserProfile:
    """Stores a user's historical transaction profile for baseline comparison."""

    def __init__(self, user_id: str):
        self.user_id = user_id
        self.transaction_count = 0
        self.amounts: List[float] = []
        self.hourly_distribution: Dict[int, int] = defaultdict(int)
        self.locations: Dict[str, int] = defaultdict(int)
        self.beneficiaries: Dict[str, int] = defaultdict(int)
        self.devices: Dict[str, int] = defaultdict(int)
        self.avg_amount = 0.0
        self.std_amount = 0.0
        self.median_amount = 0.0
        self.p90_amount = 0.0
        self.p99_amount = 0.0
        self.primary_location = ""
        self.primary_device = ""

    def update(self, txn: Dict[str, Any]) -> None:
        """Update profile with a new transaction."""
        if txn.get("is_fraud"):
            return

        self.transaction_count += 1
        self.amounts.append(txn["amount"])

        ts = datetime.fromisoformat(txn["timestamp"])
        self.hourly_distribution[ts.hour] += 1
        self.locations[txn["location"]] += 1
        self.beneficiaries[txn["receiver_id"]] += 1
        self.devices[txn["device_id"]] += 1

        if self.amounts:
            self.avg_amount = statistics.mean(self.amounts)
            self.std_amount = statistics.stdev(self.amounts) if len(self.amounts) > 1 else 0.0
            self.median_amount = statistics.median(self.amounts)
            sorted_amounts = sorted(self.amounts)
            self.p90_amount = sorted_amounts[int(len(sorted_amounts) * 0.9)] if len(sorted_amounts) > 0 else 0
            self.p99_amount = sorted_amounts[int(len(sorted_amounts) * 0.99)] if len(sorted_amounts) > 0 else 0

        if self.locations:
            self.primary_location = max(self.locations, key=self.locations.get)
        if self.devices:
            self.primary_device = max(self.devices, key=self.devices.get)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "user_id": self.user_id,
            "transaction_count": self.transaction_count,
            "avg_amount": round(self.avg_amount, 2),
            "std_amount": round(self.std_amount, 2),
            "median_amount": round(self.median_amount, 2),
            "p90_amount": round(self.p90_amount, 2),
            "p99_amount": round(self.p99_amount, 2),
            "primary_location": self.primary_location,
            "primary_device": self.primary_device
        }


class FeatureContribution:
    """Represents a single feature's contribution to the fraud risk score."""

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


class UPIFraudDetector:
    """Detects fraudulent UPI transactions with explainable risk scoring."""

    HIGH_RISK_AMOUNT_THRESHOLD = 50000
    NEW_DEVICE_RISK_WEIGHT = 0.35
    NEW_BENEFICIARY_RISK_WEIGHT = 0.30
    LATE_NIGHT_RISK_WEIGHT = 0.20
    INTERNATIONAL_RISK_WEIGHT = 0.45
    AMOUNT_OUTLIER_RISK_WEIGHT = 0.35
    LOCATION_MISMATCH_RISK_WEIGHT = 0.15
    COLLECT_REQUEST_RISK_WEIGHT = 0.15

    def __init__(self):
        self.user_profiles: Dict[str, UserProfile] = {}
        self.recent_transactions: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
        self.velocity_window_minutes = 60
        self.velocity_threshold = 5

    def load_user_history(self, history: List[Dict[str, Any]]) -> None:
        """Build user profiles from historical transaction data."""
        for txn in history:
            user_id = txn["sender_id"]
            if user_id not in self.user_profiles:
                self.user_profiles[user_id] = UserProfile(user_id)
            self.user_profiles[user_id].update(txn)

    def _get_user_profile(self, user_id: str) -> UserProfile:
        if user_id not in self.user_profiles:
            self.user_profiles[user_id] = UserProfile(user_id)
        return self.user_profiles[user_id]

    def _check_velocity(self, txn: Dict[str, Any]) -> Tuple[float, str]:
        """Check if user has too many transactions in a short time window."""
        user_id = txn["sender_id"]
        ts = datetime.fromisoformat(txn["timestamp"])
        window_start = ts - timedelta(minutes=self.velocity_window_minutes)
        recent = self.recent_transactions.get(user_id, [])
        recent_in_window = [
            t for t in recent
            if datetime.fromisoformat(t["timestamp"]) >= window_start
        ]
        self.recent_transactions[user_id] = recent_in_window
        count = len(recent_in_window) + 1

        if count >= self.velocity_threshold:
            return 1.0, f"{count} transactions in last {self.velocity_window_minutes} minutes (threshold: {self.velocity_threshold})"
        elif count >= self.velocity_threshold - 2:
            return 0.5, f"{count} transactions in last {self.velocity_window_minutes} minutes (approaching threshold)"
        return 0.0, f"{count} transactions in last {self.velocity_window_minutes} minutes (normal)"

    def _check_amount_outlier(self, txn: Dict[str, Any], profile: UserProfile) -> Tuple[float, str]:
        """Check if amount is unusual compared to user's history."""
        amount = txn["amount"]

        if profile.transaction_count < 5:
            if amount > self.HIGH_RISK_AMOUNT_THRESHOLD:
                return 0.7, f"Amount Rs {amount:,.0f} exceeds high-risk threshold Rs {self.HIGH_RISK_AMOUNT_THRESHOLD:,.0f} (insufficient user history)"
            return 0.1, f"Amount Rs {amount:,.0f} (limited history for comparison)"

        if profile.p99_amount > 0 and amount > profile.p99_amount * 2:
            return 0.9, f"Amount Rs {amount:,.0f} is {amount/profile.p99_amount:.1f}x your 99th percentile (Rs {profile.p99_amount:,.0f})"
        elif profile.p90_amount > 0 and amount > profile.p90_amount * 1.5:
            return 0.6, f"Amount Rs {amount:,.0f} is {amount/profile.p90_amount:.1f}x your 90th percentile (Rs {profile.p90_amount:,.0f})"
        elif profile.avg_amount > 0 and amount > profile.avg_amount * 3:
            return 0.4, f"Amount Rs {amount:,.0f} is {amount/profile.avg_amount:.1f}x your average (Rs {profile.avg_amount:,.0f})"
        else:
            return 0.0, f"Amount Rs {amount:,.0f} within normal range (avg: Rs {profile.avg_amount:,.0f})"

    def _check_new_beneficiary(self, txn: Dict[str, Any], profile: UserProfile) -> Tuple[float, str]:
        if txn.get("is_new_beneficiary", False):
            return 0.8, f"Beneficiary '{txn.get('receiver_name', 'Unknown')}' is new (not in transaction history)"
        return 0.0, "Beneficiary is known"

    def _check_new_device(self, txn: Dict[str, Any], profile: UserProfile) -> Tuple[float, str]:
        device = txn.get("device_id", "")
        if txn.get("is_new_device", False) or (profile.primary_device and device != profile.primary_device and profile.transaction_count > 5):
            return 0.7, f"New device detected: '{device}' (primary: '{profile.primary_device}')"
        return 0.0, f"Device '{device}' is recognized"

    def _check_late_night(self, txn: Dict[str, Any]) -> Tuple[float, str]:
        ts = datetime.fromisoformat(txn["timestamp"])
        if ts.hour < 6 or ts.hour >= 23:
            return 0.6, f"Transaction at {ts.strftime('%H:%M')} is in late-night window (11 PM - 6 AM)"
        return 0.0, f"Transaction at {ts.strftime('%H:%M')} is within normal hours"

    def _check_international(self, txn: Dict[str, Any]) -> Tuple[float, str]:
        if txn.get("is_international", False):
            return 0.9, f"International transfer to '{txn.get('location', 'Unknown')}' (high-risk for UPI)"
        return 0.0, f"Domestic transaction in '{txn.get('location', 'Unknown')}'"

    def _check_location_mismatch(self, txn: Dict[str, Any], profile: UserProfile) -> Tuple[float, str]:
        if not profile.primary_location or profile.transaction_count < 5:
            return 0.0, "Insufficient location history"

        current_loc = txn.get("location", "")
        if current_loc and current_loc != profile.primary_location and current_loc != "International":
            return 0.4, f"Location '{current_loc}' differs from your primary location '{profile.primary_location}'"
        return 0.0, f"Location '{current_loc}' matches your primary location"

    def _check_collect_request(self, txn: Dict[str, Any]) -> Tuple[float, str]:
        if txn.get("transaction_type") == "collect_request":
            return 0.5, "Transaction is a 'collect request' (higher fraud risk pattern)"
        return 0.0, "Standard transaction type"

    def _check_amount_threshold(self, txn: Dict[str, Any]) -> Tuple[float, str]:
        if txn["amount"] > 100000:
            return 0.6, f"Very high amount Rs {txn['amount']:,.0f} (>Rs 1 lakh)"
        elif txn["amount"] > 50000:
            return 0.3, f"High amount Rs {txn['amount']:,.0f} (>Rs 50,000)"
        return 0.0, f"Amount Rs {txn['amount']:,.0f} within typical range"

    def predict(self, txn: Dict[str, Any]) -> Dict[str, Any]:
        """Predict fraud risk for a single transaction with full explanation."""
        user_id = txn["sender_id"]
        profile = self._get_user_profile(user_id)

        velocity_score, velocity_exp = self._check_velocity(txn)
        amount_outlier_score, amount_outlier_exp = self._check_amount_outlier(txn, profile)
        new_beneficiary_score, new_beneficiary_exp = self._check_new_beneficiary(txn, profile)
        new_device_score, new_device_exp = self._check_new_device(txn, profile)
        late_night_score, late_night_exp = self._check_late_night(txn)
        international_score, international_exp = self._check_international(txn)
        location_score, location_exp = self._check_location_mismatch(txn, profile)
        collect_score, collect_exp = self._check_collect_request(txn)
        amount_threshold_score, amount_threshold_exp = self._check_amount_threshold(txn)

        features = [
            FeatureContribution("amount_outlier", amount_outlier_score, txn["amount"], amount_outlier_exp),
            FeatureContribution("new_device", new_device_score, txn.get("device_id"), new_device_exp),
            FeatureContribution("new_beneficiary", new_beneficiary_score, txn.get("receiver_name"), new_beneficiary_exp),
            FeatureContribution("international", international_score, txn.get("location"), international_exp),
            FeatureContribution("location_mismatch", location_score, txn.get("location"), location_exp),
            FeatureContribution("late_night", late_night_score, txn.get("timestamp"), late_night_exp),
            FeatureContribution("velocity", velocity_score, velocity_exp.split(" ")[0], velocity_exp),
            FeatureContribution("collect_request", collect_score, txn.get("transaction_type"), collect_exp),
            FeatureContribution("amount_threshold", amount_threshold_score, txn["amount"], amount_threshold_exp),
        ]

        weights = {
            "amount_outlier": self.AMOUNT_OUTLIER_RISK_WEIGHT,
            "new_device": self.NEW_DEVICE_RISK_WEIGHT,
            "new_beneficiary": self.NEW_BENEFICIARY_RISK_WEIGHT,
            "international": self.INTERNATIONAL_RISK_WEIGHT,
            "location_mismatch": self.LOCATION_MISMATCH_RISK_WEIGHT,
            "late_night": self.LATE_NIGHT_RISK_WEIGHT,
            "velocity": 0.30,
            "collect_request": self.COLLECT_REQUEST_RISK_WEIGHT,
            "amount_threshold": 0.15,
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

        self.recent_transactions[user_id].append(txn)

        return {
            "transaction_id": txn.get("transaction_id"),
            "risk_score": round(risk_score, 4),
            "risk_level": risk_level,
            "is_fraud": is_fraud,
            "top_features": top_features,
            "explanations": top_explanations,
            "action": (
                "BLOCK" if risk_score >= 0.8 else
                "HOLD_FOR_VERIFICATION" if risk_score >= 0.6 else
                "ALERT_USER" if risk_score >= 0.4 else
                "ALLOW"
            ),
            "user_profile": profile.to_dict() if profile.transaction_count > 0 else None
        }

    def predict_batch(self, transactions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        """Predict fraud risk for a batch of transactions."""
        return [self.predict(txn) for txn in transactions]


if __name__ == "__main__":
    data_dir = os.path.join(os.path.dirname(__file__), "..", "..", "data")
    data_dir = os.path.abspath(data_dir)

    with open(os.path.join(data_dir, "user_history_USR0001.json"), "r") as f:
        history = json.load(f)

    with open(os.path.join(data_dir, "test_transactions.json"), "r") as f:
        test_data = json.load(f)

    detector = UPIFraudDetector()
    detector.load_user_history(history)

    print(f"User profile after history: {detector.user_profiles['USR0001'].to_dict()}\n")

    sample_fraud = next(t for t in test_data if t["is_fraud"] and t["sender_id"] == "USR0001")
    result = detector.predict(sample_fraud)
    print("=== Sample Fraud Detection ===")
    print(f"Risk Score: {result['risk_score']}")
    print(f"Risk Level: {result['risk_level']}")
    print(f"Action: {result['action']}")
    print(f"\nTop Explanations:")
    for exp in result['explanations']:
        print(f"  - {exp}")
