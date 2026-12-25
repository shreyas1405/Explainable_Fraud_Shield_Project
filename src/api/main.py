"""FastAPI application for the Explainable Fraud Shield."""
import json
import os
import sys
import time
from contextlib import asynccontextmanager
from typing import Any, Dict

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from api.models import (
    UPITransactionRequest, VoiceCallRequest, TextMessageRequest,
    RiskResult, FusedRiskResult, UnifiedFraudRequest, HealthResponse
)
from ml.upi_detector import UPIFraudDetector
from ml.voice_detector import VoicePhishingDetector
from ml.text_detector import SocialEngineeringDetector
from ml.risk_fusion import RiskFusionEngine
from ml.explainability import ExplanationFormatter


class AppState:
    def __init__(self):
        self.upi_detector = None
        self.voice_detector = None
        self.text_detector = None
        self.fusion_engine = None
        self.alert_history = []

state = AppState()


def _initialize_detectors():
    """Initialize detectors and load history."""
    if state.upi_detector is not None:
        return
    data_dir = os.path.join(os.path.dirname(__file__), "..", "..", "data")
    data_dir = os.path.abspath(data_dir)

    state.upi_detector = UPIFraudDetector()
    state.voice_detector = VoicePhishingDetector()
    state.text_detector = SocialEngineeringDetector()
    state.fusion_engine = RiskFusionEngine()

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
                print(f"Warning: Failed to load {path}: {e}")

    print("Explainable Fraud Shield API: detectors initialized")


_initialize_detectors()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Initialize detectors and load history on startup."""
    _initialize_detectors()
    yield
    print("Shutting down")


app = FastAPI(
    title="Explainable Real-Time Fraud Shield",
    description="Multi-modal fraud detection for UPI, voice phishing, and social engineering with explainable AI",
    version="1.0.0",
    lifespan=lifespan
)

DEFAULT_ORIGINS = "http://localhost:8080,http://127.0.0.1:8080,http://localhost:8501,http://127.0.0.1:8501"

# No cookies or auth headers are used, so credentials stay off.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[o.strip() for o in os.getenv("ALLOWED_ORIGINS", DEFAULT_ORIGINS).split(",") if o.strip()],
    allow_credentials=False,
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type"],
)


@app.middleware("http")
async def security_headers(request, call_next):
    """Added after CORS so that preflight replies carry the headers too."""
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    return response


@app.get("/health", response_model=HealthResponse)
async def health():
    """Health check endpoint."""
    return {
        "status": "healthy",
        "version": "1.0.0",
        "modules": {
            "upi_detector": "active",
            "voice_detector": "active",
            "text_detector": "active",
            "fusion_engine": "active"
        }
    }


@app.post("/predict/upi", response_model=RiskResult)
async def predict_upi(txn: UPITransactionRequest):
    """Predict fraud risk for a single UPI transaction."""
    start = time.time()
    try:
        result = state.upi_detector.predict(txn.model_dump())
        result["processing_time_ms"] = (time.time() - start) * 1000
        state.alert_history.append({
            "type": "upi",
            "timestamp": txn.timestamp,
            "user_id": txn.sender_id,
            "result": result
        })
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/predict/voice", response_model=RiskResult)
async def predict_voice(call: VoiceCallRequest):
    """Predict fraud risk for a voice call."""
    start = time.time()
    try:
        result = state.voice_detector.predict(call.model_dump())
        result["processing_time_ms"] = (time.time() - start) * 1000
        state.alert_history.append({
            "type": "voice",
            "timestamp": call.timestamp,
            "user_id": call.user_id,
            "result": result
        })
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/predict/text", response_model=RiskResult)
async def predict_text(msg: TextMessageRequest):
    """Predict fraud risk for a text message."""
    start = time.time()
    try:
        result = state.text_detector.predict(msg.model_dump())
        result["processing_time_ms"] = (time.time() - start) * 1000
        state.alert_history.append({
            "type": "text",
            "timestamp": msg.timestamp,
            "user_id": msg.user_id,
            "result": result
        })
        return result
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/predict/unified", response_model=FusedRiskResult)
async def predict_unified(request: UnifiedFraudRequest):
    """Unified cross-modal fraud prediction."""
    start = time.time()
    try:
        upi_result = None
        voice_result = None
        text_result = None
        event_context = {}

        if request.upi_transaction:
            upi_dict = request.upi_transaction.model_dump()
            upi_result = state.upi_detector.predict(upi_dict)
            event_context = {"user_id": upi_dict["sender_id"], "transaction_id": upi_dict["transaction_id"]}
        if request.voice_call:
            voice_dict = request.voice_call.model_dump()
            voice_result = state.voice_detector.predict(voice_dict)
            if not event_context:
                event_context = {"user_id": voice_dict["user_id"], "call_id": voice_dict["call_id"]}
        if request.text_message:
            text_dict = request.text_message.model_dump()
            text_result = state.text_detector.predict(text_dict)
            if not event_context:
                event_context = {"user_id": text_dict["user_id"], "message_id": text_dict["message_id"]}

        fused = state.fusion_engine.fuse(
            upi_result=upi_result,
            voice_result=voice_result,
            text_result=text_result,
            event_context=event_context
        )
        fused["processing_time_ms"] = (time.time() - start) * 1000
        return fused
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.get("/alerts/recent")
async def recent_alerts(limit: int = 50):
    """Get recent alerts."""
    return {"alerts": state.alert_history[-limit:], "total": len(state.alert_history)}


@app.get("/stats")
async def stats():
    """Get system statistics."""
    return {
        "total_alerts": len(state.alert_history),
        "upi_alerts": sum(1 for a in state.alert_history if a["type"] == "upi"),
        "voice_alerts": sum(1 for a in state.alert_history if a["type"] == "voice"),
        "text_alerts": sum(1 for a in state.alert_history if a["type"] == "text"),
        "fraud_detected": sum(1 for a in state.alert_history if a["result"].get("is_fraud")),
        "user_profiles": len(state.upi_detector.user_profiles)
    }


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
