"""Pydantic models for the API."""
import json
from datetime import datetime, timedelta, timezone
from typing import Annotated, Any, Dict, List, Optional

from pydantic import AfterValidator, BaseModel, Field, model_validator
from typing_extensions import TypedDict

from ml.apk_indicator_adapter import LIVE_URL

IST = timezone(timedelta(hours=5, minutes=30))


def _to_indian_time(value: str) -> str:
    """Browsers send UTC; the detectors compare plain Indian times."""
    ts = datetime.fromisoformat(value)
    if not 2000 <= ts.year <= 2100:
        raise ValueError("timestamp is out of range")
    return (ts.astimezone(IST).replace(tzinfo=None) if ts.tzinfo else ts).isoformat()


Timestamp = Annotated[str, Field(max_length=40), AfterValidator(_to_indian_time)]
Short = Annotated[str, Field(max_length=200)]
Number = Annotated[float, Field(allow_inf_nan=False)]


class UPITransactionRequest(BaseModel):
    transaction_id: Optional[Short] = None
    timestamp: Timestamp
    sender_id: Short
    sender_name: Optional[Short] = None
    receiver_id: Short
    receiver_name: Optional[Short] = None
    receiver_vpa: Optional[Short] = None
    amount: Annotated[Number, Field(ge=0, le=1e9)]
    currency: Short = "INR"
    merchant_category: Short = "transfer_p2p"
    location: Short = "Mumbai"
    is_new_beneficiary: bool = False
    is_new_device: bool = False
    device_id: Optional[Short] = None
    ip_address: Optional[Short] = None
    is_international: bool = False
    is_late_night: bool = False
    transaction_type: Short = "p2p"


class AudioFeatures(TypedDict, total=False):
    voice_morphing_detected: bool
    background_noise_level: Number
    speech_rate_wpm: Number
    pitch_variance: Number


class VoiceCallRequest(BaseModel):
    call_id: Optional[Short] = None
    timestamp: Timestamp
    user_id: Short
    caller_number: Short
    receiver_number: Optional[Short] = None
    direction: Short = "incoming"
    duration_seconds: Annotated[int, Field(ge=0, le=86400)] = 60
    is_voicemail: bool = False
    sim_swap_detected: bool = False
    caller_location: Short = "Mumbai"
    is_international: bool = False
    is_known_contact: bool = True
    call_frequency_24h: int = 0
    is_robocall_likely: bool = False
    audio_features: AudioFeatures = Field(default_factory=dict)
    transcript: Annotated[str, Field(max_length=20_000)] = ""


class TextMessageRequest(BaseModel):
    message_id: Optional[Short] = None
    timestamp: Timestamp
    user_id: Short
    channel: Short = "sms"
    sender: Short
    content: Annotated[str, Field(max_length=10_000)]


class ApkSignature(BaseModel):
    verified: Optional[bool] = None
    debug_certificate: bool = False


class ApkIndicatorRequest(BaseModel):
    """One entry of the APK lab report's 'apks' list. Other fields of the entry are ignored."""
    file: Optional[Short] = None
    sha256: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    package: Optional[Short] = None
    status: Optional[Short] = None
    permissions: Annotated[List[Short], Field(max_length=2000)] = []
    dangerous_permissions: Annotated[List[Short], Field(max_length=200)] = []
    indicators: Dict[Short, Annotated[List[Annotated[str, Field(max_length=500)]], Field(max_length=50)]] = {}
    signature: Optional[ApkSignature] = None

    @model_validator(mode="before")
    @classmethod
    def only_defanged(cls, data: Any) -> Any:
        if LIVE_URL.search(json.dumps(data, default=str)):
            raise ValueError("live URLs are not accepted; send defanged indicators")
        return data


class FeatureContribution(BaseModel):
    feature: str
    contribution: float
    value: Any
    explanation: str


class SecondOpinionResult(BaseModel):
    """The trained model's view. Information only: the rules decide the action."""
    score: float
    cutoff: float
    leans_scam: bool
    agrees_with_rules: bool
    reasons: List[str]
    note: str


class RiskResult(BaseModel):
    risk_score: float
    risk_level: str
    is_fraud: bool
    action: str
    top_features: List[FeatureContribution]
    explanations: List[str]
    second_opinion: Optional[SecondOpinionResult] = None
    processing_time_ms: Optional[float] = None


class ApkRiskResult(RiskResult):
    file: Optional[str] = None
    sha256: str
    package: Optional[str] = None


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
    second_opinion: Optional[SecondOpinionResult] = None
    processing_time_ms: Optional[float] = None


class UnifiedFraudRequest(BaseModel):
    upi_transaction: Optional[UPITransactionRequest] = None
    voice_call: Optional[VoiceCallRequest] = None
    text_message: Optional[TextMessageRequest] = None
    apk: Optional[ApkIndicatorRequest] = None

    @model_validator(mode="after")
    def at_least_one(self):
        if not (self.upi_transaction or self.voice_call or self.text_message or self.apk):
            raise ValueError("send at least one of upi_transaction, voice_call, text_message, apk")
        return self


class HealthResponse(BaseModel):
    status: str
    version: str
    modules: Dict[str, str]
