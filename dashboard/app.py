"""
Streamlit Dashboard for the Explainable Real-Time Fraud Shield.

Provides a real-time, interactive view of fraud detection across
UPI transactions, voice calls, and text messages.

Run with: streamlit run dashboard/app.py
"""

import json
import os
import random
import sys
import time
from datetime import datetime, timedelta

import pandas as pd
import requests
import streamlit as st

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from data.generate_upi import generate_legitimate_transaction, generate_fraudulent_transaction
from data.generate_voice import generate_legitimate_call, generate_fraudulent_call
from data.generate_text import generate_legitimate_text, generate_fraudulent_text


API_BASE = os.environ.get("FRAUD_SHIELD_URL", "http://127.0.0.1:8010")
API_HEADERS = {"X-API-Key": os.environ.get("FRAUD_SHIELD_API_KEY", "")}


st.set_page_config(
    page_title="Explainable Fraud Shield",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded"
)


def get_risk_color(risk_level: str) -> str:
    return {
        "CRITICAL": "#8B0000",
        "HIGH": "#DC143C",
        "MEDIUM": "#FF8C00",
        "LOW": "#32CD32",
        "MINIMAL": "#228B22"
    }.get(risk_level, "#808080")


def render_risk_badge(risk_level: str, risk_score: float) -> str:
    color = get_risk_color(risk_level)
    return f"""
    <div style="
        background-color: {color};
        color: white;
        padding: 8px 16px;
        border-radius: 8px;
        display: inline-block;
        font-weight: bold;
        font-size: 14px;
    ">
        {risk_level}  •  {risk_score:.1%}
    </div>
    """


def render_explanation_card(explanation: str, modality: str) -> str:
    modality_colors = {
        "UPI": "#1E90FF",
        "VOICE": "#9370DB",
        "TEXT": "#FF69B4",
        "CORRELATION": "#FFD700"
    }
    color = modality_colors.get(modality, "#808080")
    return f"""
    <div style="
        border-left: 4px solid {color};
        background-color: #F8F9FA;
        padding: 10px 14px;
        margin: 6px 0;
        border-radius: 4px;
        font-size: 14px;
    ">
        <span style="color: {color}; font-weight: bold;">[{modality}]</span> {explanation}
    </div>
    """


def main():
    st.title("🛡️ Explainable Real-Time Fraud Shield")
    st.markdown("### UPI • Voice Phishing • Social Engineering Detection")
    st.markdown("---")

    # Sidebar
    with st.sidebar:
        st.header("⚙️ Controls")
        mode = st.radio(
            "Select Mode",
            ["Live Demo", "Manual Test", "Batch Analysis", "System Stats"]
        )
        st.markdown("---")
        st.markdown("### 📊 Project Info")
        st.markdown("""
        **Version:** 1.0.0
        **Deadline:** 20 Sept 2026
        **Detection Modules:**
        - UPI Anomaly Detection
        - Voice Phishing (Vishing)
        - NLP Social Engineering
        - Cross-Modal Risk Fusion
        """)

    if mode == "Live Demo":
        render_live_demo()
    elif mode == "Manual Test":
        render_manual_test()
    elif mode == "Batch Analysis":
        render_batch_analysis()
    elif mode == "System Stats":
        render_system_stats()


def render_live_demo():
    st.header("🎯 Live Demo")
    st.markdown("Watch fraud detection in real-time with randomly generated transactions.")

    col1, col2, col3 = st.columns(3)
    with col1:
        if st.button("Generate UPI Transaction", use_container_width=True):
            st.session_state["current_event"] = generate_random_event("upi")
    with col2:
        if st.button("Generate Voice Call", use_container_width=True):
            st.session_state["current_event"] = generate_random_event("voice")
    with col3:
        if st.button("Generate Text Message", use_container_width=True):
            st.session_state["current_event"] = generate_random_event("text")

    if "current_event" in st.session_state and st.session_state["current_event"]:
        event = st.session_state["current_event"]
        event_type = event["type"]
        payload = event["payload"]
        actual_label = event.get("is_fraud", False)

        st.markdown("---")
        st.subheader(f"📥 Incoming {event_type.upper()} Event")

        with st.expander("View raw event data", expanded=False):
            st.json(payload)

        with st.spinner("Analyzing with AI..."):
            result = call_api(event_type, payload)

        if result:
            render_result(result, event_type, actual_label)


def generate_random_event(event_type: str) -> dict:
    user_id = f"USR{random.randint(0, 4):04d}"
    is_fraud = random.random() < 0.4

    if event_type == "upi":
        if is_fraud:
            payload = generate_fraudulent_transaction(datetime.now(), user_id)
        else:
            payload = generate_legitimate_transaction(datetime.now(), user_id)
    elif event_type == "voice":
        if is_fraud:
            payload = generate_fraudulent_call(datetime.now(), user_id)
        else:
            payload = generate_legitimate_call(datetime.now(), user_id)
    elif event_type == "text":
        if is_fraud:
            payload = generate_fraudulent_text(datetime.now(), user_id)
        else:
            payload = generate_legitimate_text(datetime.now(), user_id)

    return {"type": event_type, "payload": payload, "is_fraud": is_fraud}


def call_api(event_type: str, payload: dict) -> dict:
    try:
        endpoint = {"upi": "upi", "voice": "voice", "text": "text"}[event_type]
        r = requests.post(f"{API_BASE}/predict/{endpoint}", json=payload, headers=API_HEADERS, timeout=5)
        if r.status_code == 200:
            return r.json()
        st.error(f"API error: {r.status_code} - {r.text}")
        return None
    except requests.exceptions.ConnectionError:
        st.warning("⚠️ API not running. Start it with: `py -m uvicorn src.api.main:app --port 8010`")
        return None
    except Exception as e:
        st.error(f"Error: {e}")
        return None


def render_result(result: dict, event_type: str, actual_label: bool):
    risk_level = result.get("risk_level") or result.get("fused_risk_level", "UNKNOWN")
    risk_score = result.get("risk_score") or result.get("fused_risk_score", 0)
    is_fraud = result.get("is_fraud", False)
    action = result.get("action", "UNKNOWN")
    explanations = result.get("explanations") or result.get("all_explanations", [])

    st.markdown("### 🔍 Detection Result")

    col1, col2, col3, col4 = st.columns(4)

    with col1:
        st.markdown(render_risk_badge(risk_level, risk_score), unsafe_allow_html=True)

    with col2:
        st.metric("Is Fraud?", "🚨 YES" if is_fraud else "✅ NO",
                  delta="Match" if is_fraud == actual_label else "Miss",
                  delta_color="off" if is_fraud == actual_label else "inverse")

    with col3:
        st.metric("Action", action.replace("_", " "))

    with col4:
        proc_time = result.get("processing_time_ms", 0)
        st.metric("Processing Time", f"{proc_time:.2f}ms")

    st.markdown("### 💡 Why was this flagged?")
    if explanations:
        for exp in explanations[:8]:
            modality = "CORRELATION" if "[CORRELATION]" in exp else event_type.upper()
            exp_clean = exp.replace(f"[{modality}] ", "").replace("[CORRELATION] ", "")
            st.markdown(render_explanation_card(exp_clean, modality), unsafe_allow_html=True)
    else:
        st.info("No fraud indicators detected.")

    opinion = result.get("second_opinion")
    if opinion:
        st.markdown(f"### 🤖 Second opinion: {'leans scam' if opinion['leans_scam'] else 'leans genuine'}")
        st.write(f"{'Agrees' if opinion['agrees_with_rules'] else 'Disagrees'} with the rules on whether this is fraud. "
                 f"Model score {opinion['score'] * 100:.0f}, cutoff {opinion['cutoff'] * 100:.0f}.")
        if opinion["reasons"]:
            st.text("Main reasons: " + ", ".join(opinion["reasons"]))
        st.caption(opinion["note"])

    if "modal_scores" in result and result["modal_scores"]:
        st.markdown("### 📊 Cross-Modal Scores")
        modal_df = pd.DataFrame([
            {
                "Modality": k.upper(),
                "Risk Score": v["risk_score"],
                "Risk Level": v["risk_level"],
                "Is Fraud": "🚨" if v["is_fraud"] else "✅"
            }
            for k, v in result["modal_scores"].items()
        ])
        st.dataframe(modal_df, use_container_width=True, hide_index=True)

    if "correlations" in result and result["correlations"]:
        st.markdown("### 🔗 Cross-Modal Correlations Detected")
        for corr in result["correlations"]:
            st.warning(f"**{corr['pattern']}**: {corr['description']} (boost: +{corr['boost']:.1%})")


def render_manual_test():
    st.header("🧪 Manual Test")
    st.markdown("Enter a message or scenario to test the detector.")

    test_type = st.selectbox("Test Type", ["UPI Transaction", "Voice Call", "Text Message", "Unified Cross-Modal"])

    if test_type == "Text Message":
        content = st.text_area("Message Content", "URGENT: Your SBI account will be BLOCKED. Update KYC now: http://kyc-update.in")
        sender = st.text_input("Sender", "VK-RBIKYC")
        channel = st.selectbox("Channel", ["sms", "whatsapp", "email"])
        if st.button("Analyze Message"):
            payload = {
                "timestamp": datetime.now().isoformat(),
                "user_id": "USR0001",
                "channel": channel,
                "sender": sender,
                "content": content
            }
            with st.spinner("Analyzing..."):
                result = call_api("text", payload)
            if result:
                render_result(result, "text", False)

    elif test_type == "UPI Transaction":
        col1, col2 = st.columns(2)
        with col1:
            amount = st.number_input("Amount (Rs)", value=50000, step=1000)
            receiver = st.text_input("Receiver Name", "Unknown Person")
            is_new = st.checkbox("New Beneficiary", value=True)
        with col2:
            is_international = st.checkbox("International Transfer", value=True)
            is_late_night = st.checkbox("Late Night (11PM-6AM)", value=True)
            is_new_device = st.checkbox("New Device", value=True)
        if st.button("Analyze Transaction"):
            payload = {
                "timestamp": datetime.now().isoformat(),
                "sender_id": "USR0001",
                "receiver_id": "UNK99999",
                "receiver_name": receiver,
                "receiver_vpa": f"scammer{random.randint(100,999)}@oksbi",
                "amount": amount,
                "currency": "INR",
                "merchant_category": "transfer_p2p",
                "location": "Dubai" if is_international else "Mumbai",
                "is_new_beneficiary": is_new,
                "is_new_device": is_new_device,
                "device_id": "DEV_NEW_9999" if is_new_device else "DEV_0001_001",
                "is_international": is_international,
                "is_late_night": is_late_night,
                "transaction_type": "p2p"
            }
            with st.spinner("Analyzing..."):
                result = call_api("upi", payload)
            if result:
                render_result(result, "upi", False)

    elif test_type == "Voice Call":
        caller = st.text_input("Caller Number", "+92-3001234567")
        transcript = st.text_area("Call Transcript (optional)", "I am from CBI. Pay Rs 50000 immediately or face arrest.")
        is_international = st.checkbox("International Call", value=True)
        voice_morphing = st.checkbox("Voice Morphing Detected", value=True)
        if st.button("Analyze Call"):
            payload = {
                "timestamp": datetime.now().isoformat(),
                "user_id": "USR0001",
                "caller_number": caller,
                "direction": "incoming",
                "duration_seconds": 600,
                "sim_swap_detected": False,
                "caller_location": "International" if is_international else "Mumbai",
                "is_international": is_international,
                "is_known_contact": False,
                "call_frequency_24h": 5,
                "is_robocall_likely": False,
                "audio_features": {
                    "voice_morphing_detected": voice_morphing,
                    "background_noise_level": 0.2,
                    "speech_rate_wpm": 200,
                    "pitch_variance": 0.15
                },
                "transcript": transcript
            }
            with st.spinner("Analyzing..."):
                result = call_api("voice", payload)
            if result:
                render_result(result, "voice", False)

    elif test_type == "Unified Cross-Modal":
        st.info("This combines all three modalities for a unified risk assessment.")
        st.markdown("Generates one fraud event from each modality automatically.")
        if st.button("Run Unified Analysis"):
            upi_payload = generate_fraudulent_transaction(datetime.now(), "USR0001")
            voice_payload = generate_fraudulent_call(datetime.now(), "USR0001")
            text_payload = generate_fraudulent_text(datetime.now(), "USR0001")

            upi_result = call_api("upi", upi_payload)
            voice_result = call_api("voice", voice_payload)
            text_result = call_api("text", text_payload)

            if upi_result and voice_result and text_result:
                try:
                    r = requests.post(
                        f"{API_BASE}/predict/unified",
                        json={
                            "upi_transaction": upi_payload,
                            "voice_call": voice_payload,
                            "text_message": text_payload
                        },
                        headers=API_HEADERS,
                        timeout=5
                    )
                    if r.status_code == 200:
                        result = r.json()
                        render_result(result, "unified", True)
                except Exception as e:
                    st.error(f"Unified API error: {e}")


def render_batch_analysis():
    st.header("📦 Batch Analysis")
    st.markdown("Analyze a batch of synthetic transactions to evaluate detection accuracy.")

    n_samples = st.slider("Number of samples", 10, 200, 50)
    fraud_rate = st.slider("Fraud rate", 0.0, 1.0, 0.3, 0.05)

    if st.button("Run Batch Analysis"):
        with st.spinner(f"Analyzing {n_samples} transactions..."):
            results = []
            for _ in range(n_samples):
                event = generate_random_event("upi")
                payload = event["payload"]
                actual_fraud = event["is_fraud"]
                result = call_api("upi", payload)
                if result:
                    results.append({
                        "actual_fraud": actual_fraud,
                        "predicted_fraud": result["is_fraud"],
                        "risk_score": result["risk_score"],
                        "risk_level": result["risk_level"],
                        "amount": payload["amount"],
                        "category": payload.get("merchant_category", "unknown")
                    })

            if results:
                df = pd.DataFrame(results)
                tp = ((df["actual_fraud"] == True) & (df["predicted_fraud"] == True)).sum()
                fp = ((df["actual_fraud"] == False) & (df["predicted_fraud"] == True)).sum()
                tn = ((df["actual_fraud"] == False) & (df["predicted_fraud"] == False)).sum()
                fn = ((df["actual_fraud"] == True) & (df["predicted_fraud"] == False)).sum()

                precision = tp / (tp + fp) if (tp + fp) > 0 else 0
                recall = tp / (tp + fn) if (tp + fn) > 0 else 0
                f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0
                accuracy = (tp + tn) / len(df)

                col1, col2, col3, col4 = st.columns(4)
                col1.metric("Accuracy", f"{accuracy:.1%}")
                col2.metric("Precision", f"{precision:.1%}")
                col3.metric("Recall", f"{recall:.1%}")
                col4.metric("F1 Score", f"{f1:.1%}")

                st.markdown("### Confusion Matrix")
                cm_df = pd.DataFrame({
                    "Predicted Fraud": [tp, fp],
                    "Predicted Legit": [fn, tn]
                }, index=["Actual Fraud", "Actual Legit"])
                st.dataframe(cm_df, use_container_width=True)

                st.markdown("### Risk Score Distribution")
                chart_data = df[["risk_score", "actual_fraud"]].copy()
                chart_data["Type"] = chart_data["actual_fraud"].map({True: "Fraud", False: "Legit"})
                st.bar_chart(
                    chart_data.groupby(["Type", chart_data["risk_score"].round(1).astype(str)]).size().unstack(fill_value=0)
                )


def render_system_stats():
    st.header("📈 System Statistics")
    try:
        r = requests.get(f"{API_BASE}/stats", headers=API_HEADERS, timeout=3)
        if r.status_code == 200:
            stats = r.json()
            col1, col2, col3, col4, col5, col6 = st.columns(6)
            col1.metric("Total Alerts", stats.get("total_alerts", 0))
            col2.metric("UPI Alerts", stats.get("upi_alerts", 0))
            col3.metric("Voice Alerts", stats.get("voice_alerts", 0))
            col4.metric("Text Alerts", stats.get("text_alerts", 0))
            col5.metric("Fraud Detected", stats.get("fraud_detected", 0))
            col6.metric("User Profiles", stats.get("user_profiles", 0))
        else:
            st.warning("API not available")
    except requests.exceptions.ConnectionError:
        st.warning("⚠️ API not running. Start it with: `py -m uvicorn src.api.main:app --port 8010`")

    st.markdown("---")
    st.markdown("### 🏗️ Architecture")
    st.markdown("""
    ```
    [UPI]      [Voice]    [Text]
      ↓           ↓          ↓
    [Detector] [Detector] [Detector]
      ↓           ↓          ↓
    [Risk Fusion Engine] ← Cross-Modal Correlation
      ↓
    [Unified Risk Score + Explanations]
      ↓
    [Streamlit Dashboard]
    ```
    """)


if __name__ == "__main__":
    main()
