"""Pydantic models for the API."""
from pydantic import BaseModel, Field
from typing import Any, Dict, List, Optional


class UPITransactionRequest(BaseModel):
    transaction_id: Optional[str] = None
    timestamp: str
    sender_id: str
    sender_name: Optional[str] = None
    receiver_id: str
    receiver_name: Optional[str] = None
    receiver_vpa: Optional[str] = None
    amount: float
    currency: str = "INR"
    merchant_category: str = "transfer_p2p"
    location: str = "Mumbai"
    is_new_beneficiary: bool = False
    is_new_device: bool = False
    device_id: Optional[str] = None
    ip_address: Optional[str] = None
    is_international: bool = False
    is_late_night: bool = False
    transaction_type: str = "p2p"


class VoiceCallRequest(BaseModel):
    call_id: Optional[str] = None
    timestamp: str
    user_id: str
    caller_number: str
    receiver_number: Optional[str] = None
    direction: str = "incoming"
    duration_seconds: int = 60
    is_voicemail: bool = False
    sim_swap_detected: bool = False
    caller_location: str = "Mumbai"
    is_international: bool = False
    is_known_contact: bool = True
    call_frequency_24h: int = 0
    is_robocall_likely: bool = False
    audio_features: Dict[str, Any] = Field(default_factory=dict)
    transcript: str = ""


class TextMessageRequest(BaseModel):
    message_id: Optional[str] = None
    timestamp: str
    user_id: str
    channel: str = "sms"
    sender: str
    content: str


class FeatureContribution(BaseModel):
    feature: str
    contribution: float
    value: Any
    explanation: str


class RiskResult(BaseModel):
    risk_score: float
    risk_level: str
    is_fraud: bool
    action: str
    top_features: List[FeatureContribution]
    explanations: List[str]
    processing_time_ms: Optional[float] = None


class FusedRiskResult(BaseModel):
    fused_risk_score: float
    fused_risk_level: str
    is_fraud: bool
    action: str
    modal_scores: Dict[str, Any]
    correlations: List[Dict[str, Any]]
    correlation_boost: float
    unified_explanation: str
    all_explanations: List[str]
    processing_time_ms: Optional[float] = None


class UnifiedFraudRequest(BaseModel):
    upi_transaction: Optional[UPITransactionRequest] = None
    voice_call: Optional[VoiceCallRequest] = None
    text_message: Optional[TextMessageRequest] = None


class HealthResponse(BaseModel):
    status: str
    version: str
    modules: Dict[str, str]
