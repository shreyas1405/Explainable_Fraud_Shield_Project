"""FastAPI application for the Explainable Fraud Shield."""
import json
import logging
import os
import sys
import time
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import FastAPI, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse, Response
from prometheus_client import CONTENT_TYPE_LATEST, generate_latest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from api.models import (
    UPITransactionRequest, VoiceCallRequest, TextMessageRequest,
    ApkIndicatorRequest, ApkRiskResult,
    RiskResult, FusedRiskResult, UnifiedFraudRequest, HealthResponse
)
from api.observability import APK_INDICATORS, PREDICTIONS
from api.security import envelope, guard
from api.store import AlertStore
from ml.apk_indicator_adapter import score_apk
from ml.second_opinion import SecondOpinion
from ml.upi_detector import UPIFraudDetector
from ml.voice_detector import VoicePhishingDetector
from ml.text_detector import SocialEngineeringDetector
from ml.risk_fusion import RiskFusionEngine

log = logging.getLogger("fraud_shield")
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))

class AppState:
    def __init__(self):
        self.upi_detector = None
        self.voice_detector = None
        self.text_detector = None
        self.fusion_engine = None
        self.second_opinion = None
        self.alerts = None

state = AppState()


def _initialize_detectors():
    """Initialize detectors and load history."""
    if state.upi_detector is not None:
        return
    data_dir = os.path.join(ROOT, "data")

    state.upi_detector = UPIFraudDetector()
    state.voice_detector = VoicePhishingDetector()
    state.text_detector = SocialEngineeringDetector()
    state.fusion_engine = RiskFusionEngine()
    state.second_opinion = SecondOpinion()
    state.alerts = AlertStore(os.environ.get("FRAUD_SHIELD_DB", os.path.join(data_dir, "alerts.db")))

    history_files = {
        "upi": os.path.join(data_dir, "user_history_USR0001.json"),
        "voice": os.path.join(data_dir, "voice_calls.json"),
    }

    for kind, path in history_files.items():
        if os.path.exists(path):
            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                if kind == "upi":
                    state.upi_detector.load_user_history([t for t in data if not t.get("is_fraud")])
                elif kind == "voice":
                    state.voice_detector.load_user_history([c for c in data if not c.get("is_fraud")][:50])
            except Exception as e:
                log.warning("Could not load %s: %s", path, e)

    log.info("Detectors ready")


_initialize_detectors()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize detectors and load history on startup."""
    _initialize_detectors()
    yield
    log.info("Shutting down")


app = FastAPI(
    title="Explainable Real-Time Fraud Shield",
    description="Multi-modal fraud detection for UPI, voice phishing, and social engineering with explainable AI",
    version="2.0.0",
    lifespan=lifespan
)

DEFAULT_ORIGINS = "http://localhost:8010,http://127.0.0.1:8010,http://localhost:8501,http://127.0.0.1:8501"

# The last one added runs first: envelope, then CORS, then guard. No cookies are used, so credentials stay off.
app.middleware("http")(guard)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in os.getenv("ALLOWED_ORIGINS", DEFAULT_ORIGINS).split(",") if o.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "X-API-Key"],
)
app.middleware("http")(envelope)


@app.get("/", include_in_schema=False)
async def dashboard():
    """The web dashboard, served from the same origin as the API."""
    return FileResponse(os.path.join(ROOT, "frontend", "index.html"))


@app.get("/health", response_model=HealthResponse)
async def health():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "version": app.version,
        "modules": {
            "upi_detector": "active",
            "voice_detector": "active",
            "text_detector": "active",
            "apk_indicators": "active",
            "fusion_engine": "active"
        }
    }


def _record(modality, timestamp, user_id, result):
    PREDICTIONS.labels(modality, result["action"]).inc()
    state.alerts.add(modality, timestamp, user_id, result)


def _timed(predict, event):
    start = time.perf_counter()
    result = predict(event)
    result["processing_time_ms"] = (time.perf_counter() - start) * 1000
    return result


@app.post("/predict/upi", response_model=RiskResult)
async def predict_upi(txn: UPITransactionRequest):
    """Predict fraud risk for a single UPI transaction."""
    event = txn.model_dump()
    result = _timed(state.upi_detector.predict, event)
    result["second_opinion"] = state.second_opinion.give(
        result["is_fraud"], upi=event, profile=state.upi_detector.user_profiles.get(txn.sender_id))
    _record("upi", txn.timestamp, txn.sender_id, result)
    return result


@app.post("/predict/voice", response_model=RiskResult)
async def predict_voice(call: VoiceCallRequest):
    """Predict fraud risk for a voice call."""
    event = call.model_dump()
    result = _timed(state.voice_detector.predict, event)
    result["second_opinion"] = state.second_opinion.give(result["is_fraud"], voice=event)
    _record("voice", call.timestamp, call.user_id, result)
    return result


@app.post("/predict/text", response_model=RiskResult)
async def predict_text(msg: TextMessageRequest):
    """Predict fraud risk for a text message."""
    event = msg.model_dump()
    result = _timed(state.text_detector.predict, event)
    result["second_opinion"] = state.second_opinion.give(result["is_fraud"], text=event)
    _record("text", msg.timestamp, msg.user_id, result)
    return result


@app.post("/predict/apk", response_model=ApkRiskResult)
async def predict_apk(apk: ApkIndicatorRequest):
    """Score one app from the APK lab report. Takes defanged indicators, never an APK."""
    result = _timed(score_apk, apk.model_dump())
    for feature in result["top_features"]:
        APK_INDICATORS.labels(feature["feature"]).inc()
    _record("apk", None, None, result)
    return result


@app.post("/predict/unified", response_model=FusedRiskResult)
async def predict_unified(request: UnifiedFraudRequest):
    """Unified cross-modal fraud prediction."""
    start = time.perf_counter()
    upi_dict = voice_dict = text_dict = None
    upi_result = voice_result = text_result = apk_result = None
    event_context = {}
    timestamp = None

    if request.upi_transaction:
        upi_dict = request.upi_transaction.model_dump()
        upi_result = state.upi_detector.predict(upi_dict)
        event_context = {"user_id": upi_dict["sender_id"], "transaction_id": upi_dict["transaction_id"]}
        timestamp = upi_dict["timestamp"]
    if request.voice_call:
        voice_dict = request.voice_call.model_dump()
        voice_result = state.voice_detector.predict(voice_dict)
        event_context = event_context or {"user_id": voice_dict["user_id"], "call_id": voice_dict["call_id"]}
        timestamp = timestamp or voice_dict["timestamp"]
    if request.text_message:
        text_dict = request.text_message.model_dump()
        text_result = state.text_detector.predict(text_dict)
        event_context = event_context or {"user_id": text_dict["user_id"], "message_id": text_dict["message_id"]}
        timestamp = timestamp or text_dict["timestamp"]
    if request.apk:
        apk_result = score_apk(request.apk.model_dump())

    fused = state.fusion_engine.fuse(
        upi_result=upi_result,
        voice_result=voice_result,
        text_result=text_result,
        apk_result=apk_result,
        event_context=event_context
    )
    fused["second_opinion"] = state.second_opinion.give(
        fused["is_fraud"], upi=upi_dict, voice=voice_dict, text=text_dict,
        profile=state.upi_detector.user_profiles.get(upi_dict["sender_id"]) if upi_dict else None)
    fused["processing_time_ms"] = (time.perf_counter() - start) * 1000
    _record("unified", timestamp, event_context.get("user_id"), fused)
    return fused


@app.get("/metrics", include_in_schema=False)
async def metrics():
    """Prometheus metrics. Needs the API key like every other route."""
    return Response(generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.get("/alerts/recent")
async def recent_alerts(limit: Annotated[int, Query(ge=1, le=1000)] = 50):
    """Get recent alerts. Personal data in them is masked."""
    return {"alerts": state.alerts.recent(limit), "total": state.alerts.counts()["total_alerts"]}


@app.get("/alerts/export")
async def export_alerts():
    """All stored alerts as a JSON download."""
    return JSONResponse({"alerts": state.alerts.recent()},
                        headers={"Content-Disposition": 'attachment; filename="alerts.json"'})


@app.get("/stats")
async def stats():
    """Get system statistics."""
    return {**state.alerts.counts(), "user_profiles": len(state.upi_detector.user_profiles)}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="127.0.0.1", port=8010, proxy_headers=False, log_config=None)
