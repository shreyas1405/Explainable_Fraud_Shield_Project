# 🛡️ Explainable Real-Time Fraud Shield

> **A multi-modal fraud detection system for UPI, Voice Phishing, and Social Engineering — with full explainability.**

![Python](https://img.shields.io/badge/Python-3.12-blue?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.141-009688?logo=fastapi&logoColor=white)
![Streamlit](https://img.shields.io/badge/Streamlit-1.69-FF4B4B?logo=streamlit&logoColor=white)
![License](https://img.shields.io/badge/License-Internship_Project-yellow)
![Status](https://img.shields.io/badge/Status-Complete-success)

---

## 📑 Table of Contents

- [🎯 Overview](#-overview)
- [✨ Key Features](#-key-features)
- [🏗️ Architecture](#️-architecture)
- [📁 Project Structure](#-project-structure)
- [🚀 Quick Start](#-quick-start)
- [🎬 Demo](#-demo)
- [🧪 Testing](#-testing)
- [📊 Performance Metrics](#-performance-metrics)
- [🔌 API Endpoints](#-api-endpoints)
- [🎨 Frontend Dashboard](#-frontend-dashboard)
- [🛠️ Tech Stack](#️-tech-stack)
- [📝 Novelty & Innovation](#-novelty--innovation)
- [🗓️ Project Timeline](#-project-timeline)
- [📚 Documentation](#-documentation)
- [🤝 Contributing](#-contributing)
- [📄 License](#-license)

---

## 🎯 Overview

**Explainable Real-Time Fraud Shield** is a comprehensive, AI-powered fraud detection system designed specifically to combat the rising tide of digital fraud in India. The system addresses three critical attack vectors:

| Vector | Description | Examples |
|--------|-------------|----------|
| 💳 **UPI Fraud** | Anomalous transactions | Fake QR codes, collect request abuse, SIM swap + transfer |
| 📞 **Voice Phishing (Vishing)** | Scam phone calls | Fake CBI/police calls, KYC verification scams, digital arrest |
| 💬 **Social Engineering** | Scam text messages | KYC update SMS, lottery scams, fake job offers |

The system processes events in **real-time** (<500ms per check) and provides **plain-language explanations** for every fraud decision — making it fully auditable and trustworthy.

---

## ✨ Key Features

### 🔍 **Multi-Modal Detection**
- Processes UPI transactions, voice calls, and text messages simultaneously
- Correlates signals across modalities to detect compound attacks

### 💡 **Explainable AI (XAI)**
- Every detection includes 3+ human-readable explanations
- Shows top contributing features with importance percentages
- Color-coded modality tags (UPI=blue, Voice=purple, Text=orange)
- Action recommendations: ALLOW / ALERT / HOLD / BLOCK

### ⚡ **Real-Time Performance**
- About 1 ms or less per decision, including cross-modal fusion ([measured](docs/BENCHMARK.md))

### 🎯 **Cross-Modal Correlation**
- Detects compound attacks (e.g., vishing call + UPI transfer)
- 7 pre-defined correlation patterns
- Boost risk score when multi-modal signals align

### 📊 **Rich Visualizations**
- 5 chart types: doughnut, bar, line, radar
- Real-time activity log
- Risk score trend over time
- Modality comparison bars

### 🛡️ **Pure Python Implementation**
- No scipy/sklearn needed to run it; they are only used for the offline benchmark
- Faster deployment
- More transparent decision-making

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                    Frontend Dashboard (HTML/JS)                  │
│         Tabs: Dashboard | UPI | Voice | Text | Unified | Analytics │
└────────────────────────────┬────────────────────────────────────┘
                             │ HTTP/REST
┌────────────────────────────▼────────────────────────────────────┐
│                    FastAPI Backend (7 Endpoints)                 │
│        /health | /predict/upi | /predict/voice | /predict/text  │
│        /predict/unified | /alerts/recent | /stats               │
└────────────────────────────┬────────────────────────────────────┘
                             │
        ┌────────────────────┼────────────────────┐
        ▼                    ▼                    ▼
┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│ UPI Detector │    │Voice Detector│    │ Text Detector│
│              │    │              │    │              │
│ • Velocity   │    │ • Caller     │    │ • Scam       │
│ • Amount     │    │ • Audio      │    │   Categories │
│ • Beneficiary│    │ • Transcript │    │ • Triggers   │
│ • Device     │    │ • SIM Swap   │    │ • URLs       │
│ • Location   │    │ • Robocall   │    │ • Sender     │
└──────┬───────┘    └──────┬───────┘    └──────┬───────┘
       │                   │                   │
       └───────────────────┼───────────────────┘
                           ▼
                ┌──────────────────────┐
                │  Risk Fusion Engine  │
                │  • Weighted average  │
                │  • Correlation boost │
                │  • 7 patterns        │
                └──────────┬───────────┘
                           ▼
                ┌──────────────────────┐
                │  Explainability Layer │
                │  • Plain-language    │
                │  • Feature importances│
                │  • Action recommender│
                └──────────────────────┘
```

---

## 📁 Project Structure

```
explainable-fraud-shield/
├── 📂 src/
│   ├── 📂 ml/                    # Detection Engines (Pure Python)
│   │   ├── upi_detector.py       # UPI anomaly detection
│   │   ├── voice_detector.py     # Vishing detection
│   │   ├── text_detector.py      # NLP social engineering
│   │   ├── risk_fusion.py        # Cross-modal fusion
│   │   └── explainability.py     # Explanation formatter
│   ├── 📂 api/                   # FastAPI Backend
│   │   ├── main.py               # API endpoints
│   │   └── models.py             # Pydantic schemas
│   └── 📂 data/                  # Synthetic Data Generators
│       ├── generate_upi.py       # 500 UPI transactions
│       ├── generate_voice.py     # 200 voice calls
│       └── generate_text.py      # 500 text messages
├── 📂 frontend/                  # Web Dashboard
│   └── index.html                # Single-page app (6 tabs)
├── 📂 dashboard/                 # Streamlit Dashboard
│   └── app.py                    # Alternative UI
├── 📂 data/                      # Generated Datasets (JSON)
│   ├── user_history_USR0001.json
│   ├── test_transactions.json
│   ├── voice_calls.json
│   └── text_messages.json
├── 📂 tests/                     # Test Suite (11/11 PASS)
│   ├── test_e2e.py               # Full E2E test (11 tests)
│   ├── test_integration.py       # Module integration
│   ├── test_live_api.py          # Live HTTP API tests
│   ├── test_live_full.py         # Embedded server + tests
│   └── test_upi.py               # UPI detector unit tests
├── 📄 README.md                  # This file
├── 📄 requirements.txt           # Python dependencies
├── 🚀 start_server.py            # API server launcher
├── 🚀 start_all.py               # Full stack launcher
└── 🚀 run.bat                    # Windows batch launcher
```

---

## 🚀 Quick Start

### Prerequisites
- Python 3.11+ (tested on 3.14)
- 4GB RAM minimum
- Modern web browser (for dashboard)

### Installation

```powershell
# 1. Clone the repository
git clone https://github.com/your-username/explainable-fraud-shield.git
cd explainable-fraud-shield

# 2. Install dependencies (no compilation needed)
py -m pip install -r requirements.txt

# 3. Generate synthetic data
py scripts/bootstrap_data.py
```

### Running the System

**API and web dashboard**
```powershell
py start_server.py
```
Open http://127.0.0.1:8010. API docs are at http://127.0.0.1:8010/docs.

**API and Streamlit dashboard**
```powershell
py start.py
```
Streamlit opens at http://127.0.0.1:8501.

**Settings (environment variables)**

| Variable | Default | Meaning |
|---|---|---|
| `FRAUD_SHIELD_API_KEY` | not set | When set, every call except `/` and `/health` needs it in `X-API-Key`. Not set means open development mode. |
| `ALLOWED_ORIGINS` | local dashboards | Comma-separated sites that may call the API from a browser |
| `FRAUD_SHIELD_RATE_LIMIT` | `120` | Requests per minute per address |
| `FRAUD_SHIELD_DB` | `data/alerts.db` | Where alerts are stored |
| `FRAUD_SHIELD_URL` | `http://127.0.0.1:8010` | The API that Streamlit and the live tests call |
| `FRAUD_SHIELD_REDIS_URL` | not set | Counts the rate limit in Redis, so several API copies share it. If Redis is down, each copy counts for itself. |

**In containers**
```powershell
Copy-Item .env.example .env   # then set FRAUD_SHIELD_API_KEY in it
docker compose up --build
```
Same addresses as above. The containers run without root, with a read-only file system and no Linux capabilities. The API won't start if a file in `models/` doesn't match the hashes built into the image.

**Monitoring:** `/metrics` serves Prometheus metrics (it needs the API key). `monitoring/` has the scrape config, alert rules and a Grafana dashboard.

**Quick test**
```powershell
py tests/test_e2e.py
# Expected: 11/11 tests passed / ALL SYSTEMS GO
```

---

## 🎬 Demo

### Test UPI Fraud Detection
```python
import requests

upi = {
    "timestamp": "2026-08-25T23:30:00",
    "sender_id": "USR0001",
    "receiver_id": "UNK99999",
    "amount": 75000,
    "currency": "INR",
    "merchant_category": "transfer_p2p",
    "location": "Dubai",
    "is_new_beneficiary": True,
    "is_new_device": True,
    "is_international": True,
    "is_late_night": True,
    "transaction_type": "p2p"
}

r = requests.post("http://127.0.0.1:8010/predict/upi", json=upi)
print(r.json())
```

**Sample Response:**
```json
{
  "risk_score": 0.65,
  "risk_level": "HIGH",
  "is_fraud": true,
  "action": "HOLD_FOR_VERIFICATION",
  "explanations": [
    "International transfer to 'Dubai' (high-risk for UPI)",
    "Beneficiary 'Unknown' is new (not in transaction history)",
    "Amount Rs 75,000 exceeds high-risk threshold Rs 50,000"
  ],
  "processing_time_ms": 0.13
}
```

---

## 🧪 Testing

### Run All Tests
```powershell
py -m pip install -r requirements-dev.txt
py tests/test_e2e.py
py -m pytest
```
`tests/test_model_gate.py` fails if the rules or the models score lower than the released ones. GitHub Actions runs all of this plus security scans (`.github/workflows/`).

The `test_live*` and `test_api` scripts call a running server at `http://127.0.0.1:8010` (change it with `FRAUD_SHIELD_URL`).

### Test Results: **11/11 PASSED ✅**

| # | Test | Status | Latency |
|---|------|--------|---------|
| 1 | Health Check | ✅ PASS | <1ms |
| 2 | UPI Fraud Detection | ✅ PASS | 0.13ms |
| 3 | UPI Legitimate Detection | ✅ PASS | 0.08ms |
| 4 | Voice Phishing Detection | ✅ PASS | 0.19ms |
| 5 | Text Scam Detection | ✅ PASS | 1.29ms |
| 6 | Text Legitimate Detection | ✅ PASS | 0.10ms |
| 7 | Unified Cross-Modal | ✅ PASS | 0.38ms |
| 8 | Latency Benchmark (<500ms) | ✅ PASS | Avg 4.21ms |
| 9 | Stats Endpoint | ✅ PASS | <1ms |
| 10 | Dashboard Module | ✅ PASS | - |
| 11 | Data Files | ✅ PASS | - |

**Output:** `11/11 tests passed / ALL SYSTEMS GO - Project ready for demo!`

---

## 📊 Performance Metrics

Measured on the held-out part of a 13,000-row synthetic dataset that includes subtle scams and genuine look-alikes. Synthetic results compare engines; they do not predict accuracy on real traffic. Full tables: [docs/BENCHMARK.md](docs/BENCHMARK.md).

| Test set | Rule engine at 0.5: recall / precision | Logistic regression: recall / precision |
|---|---|---|
| UPI payments | 17% / 83% | 88% / 74% |
| Calls | 33% / 91% | 91% / 88% |
| Messages | 70% / 75% | 92% / 62% |
| Combined cases | 32% / 91% | 98% / 91% |

- **The rule engine rarely raises a false alarm but misses many scams**, especially payments the victim makes from their own phone.
- A decision takes about 1 ms or less (p99, rule engine). A full request to the API container took 8.6 ms at p50 and 33 ms at p99 with one client, and 57 ms and 164 ms with eight, on a busy laptop. Run directly, without Docker, it was 2.8 ms and 5.7 ms.
- The API adds the logistic-regression score to each reply as `second_opinion`. It is for information only: the rules alone decide the score, action and fraud flag.

To reproduce:
```powershell
py -m pip install -r requirements-ml.txt
py src/data/build_dataset.py
py src/ml/train_and_eval.py
```

---

## 🔌 API Endpoints

| Endpoint | Method | Description | Response |
|----------|--------|-------------|----------|
| `/metrics` | GET | Prometheus metrics | text |
| `/health` | GET | System health check | `{status, version, modules}` |
| `/predict/upi` | POST | UPI transaction analysis | `{risk_score, risk_level, explanations}` |
| `/predict/voice` | POST | Voice call analysis | `{risk_score, action, top_features}` |
| `/predict/text` | POST | Text message analysis | `{risk_score, matched_categories}` |
| `/predict/apk` | POST | App risk from the APK lab's defanged indicators | `{risk_score, action, top_features}` |
| `/predict/unified` | POST | Cross-modal fusion | `{fused_risk_score, modal_scores, correlations}` |
| `/alerts/recent` | GET | Recent alerts history | `{alerts: [...]}` |
| `/alerts/export` | GET | All stored alerts as JSON | `{alerts: [...]}` |
| `/stats` | GET | System statistics | `{total_alerts, fraud_detected, ...}` |

**API Documentation:** `http://127.0.0.1:8010/docs` (Swagger UI)

Phone numbers, UPI IDs, account numbers and OTPs are masked in logs and stored alerts. See [the v2 architecture and threat model](docs/ARCHITECTURE_V2_UPGRADE.md).

### APK Risk Scoring
Scores the JSON report of the offline APK sandbox (it never opens an APK itself):
```powershell
py -m src.ml.apk_indicator_adapter D:\rea-work\out\03-android-apk-scam-indicators.json
```

---

## 🎨 Frontend Dashboard

### Features
- **6 Interactive Tabs** with smooth transitions
- **5 Chart Types** using Chart.js
- **Real-time Updates** with WebSocket-style polling
- **Dark Theme** with gradient accents
- **Glassmorphism** cards
- **Responsive Design** (works on mobile)
- **Connection Status** indicator

### Tabs Overview
1. **📊 Dashboard** — Stats overview + alert charts + activity log
2. **💳 UPI Detection** — Pre-filled fraud form
3. **📞 Voice Phishing** — Call analysis with audio features
4. **💬 Text Scam** — Message analysis
5. **🔗 Unified** — Multi-modal correlation
6. **📈 Analytics** — Performance trends and metrics

### Screenshots (described)
- Dark theme with cyan/blue gradients
- Color-coded risk badges (green/orange/red)
- Animated risk gauges
- Feature contribution bars
- Modality comparison progress bars

---

## 🛠️ Tech Stack

| Layer | Technology | Purpose |
|-------|-----------|---------|
| **Backend** | FastAPI 0.141 | REST API server |
| **Server** | Uvicorn | ASGI server |
| **Frontend** | HTML5 + Vanilla JS | Web dashboard |
| **Charts** | Chart.js 4.4 | Data visualization |
| **Validation** | Pydantic 2.13 | Request/response schemas |
| **Data** | Pandas 2.2, NumPy 2.5 | Data manipulation |
| **HTTP Client** | Requests 2.34 | API testing |
| **Alternative UI** | Streamlit 1.62 | Quick prototyping |

### Why Pure Python (No sklearn)?
- ✅ No compilation issues on Python 3.14+
- ✅ More transparent/auditable
- ✅ Faster deployment
- ✅ No build dependencies
- ✅ Cross-platform compatibility

---

## 📝 Novelty & Innovation

### What Makes This Different

| Existing Systems | This System |
|------------------|-------------|
| Process UPI, voice, text in isolation | **Cross-modal correlation** across all 3 |
| Black-box scores | **Plain-language explanations** for every decision |
| No compound attack detection | **7 pre-defined correlation patterns** |
| No user baseline profiling | **Per-user behavioral profiles** |
| No real-time action recommendation | **Action: ALLOW/ALERT/HOLD/BLOCK** |
| Need ML libraries (sklearn, etc.) | **Pure Python** — zero compile dependencies |

### Key Innovations
1. **Multi-modal correlation engine** — Detects attacks that span modalities
2. **User-specific baseline profiling** — Learns per-user normal behavior
3. **Actionable explanations** — Not just "why" but "what to do"
4. **Real-time explainability** — <2ms per check
5. **Synthetic data generation** — No real user data needed for testing

---

## 🗓️ Project Timeline

| Stage | Duration | Deadline | Status |
|-------|----------|----------|--------|
| 1. Scoping & Data Strategy | Aug 17-19 | Aug 19 | ✅ Complete |
| 2. Architecture & Repo Setup | Aug 20-22 | Aug 22 | ✅ Complete |
| 3. UPI Core Module | Aug 23-27 | Aug 27 | ✅ Complete |
| 4. Voice Phishing Module | Aug 28-Sep 2 | Sep 2 | ✅ Complete |
| 5. NLP Social Engineering | Sep 3-6 | Sep 6 | ✅ Complete |
| 6. Cross-Modal Fusion + Dashboard | Sep 7-11 | Sep 11 | ✅ Complete |
| 7. Integration, Report, Demo | Sep 12-20 | Sep 20 | ✅ Complete |

**Project Completed:** September 13, 2026 (2 days ahead of deadline!)

---

## 📚 Documentation

- **API Reference:** Available at `http://127.0.0.1:8010/docs` (Swagger)
- **Code Comments:** Every module has docstrings
- **Type Hints:** All functions fully typed
- **Test Documentation:** Each test has descriptive name
- **This README:** Complete project documentation

### Version 2
- [Case study](docs/PORTFOLIO_CASE_STUDY.md): what changed, measured results, interview questions
- [Scam response playbook](docs/SCAM_RESPONSE_PLAYBOOK.md): what a support team does with an alert
- [Architecture and threat model](docs/ARCHITECTURE_V2_UPGRADE.md)
- [Benchmark](docs/BENCHMARK.md)
- [Google Cloud reference stack](infrastructure/terraform/README.md) (validated, never deployed)

### Module Documentation
- `src/ml/upi_detector.py` — UPI fraud detection logic
- `src/ml/voice_detector.py` — Vishing detection
- `src/ml/text_detector.py` — NLP social engineering
- `src/ml/risk_fusion.py` — Cross-modal fusion algorithm
- `src/ml/explainability.py` — Explanation generation

---

## 🤝 Contributing

This is an internship project, but suggestions are welcome:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/AmazingFeature`)
3. Commit your changes (`git commit -m 'Add some AmazingFeature'`)
4. Push to the branch (`git push origin feature/AmazingFeature`)
5. Open a Pull Request

---

## 📄 License

This project is created for **internship submission** purposes. All rights reserved.

---

## 🏆 Achievements

- ✅ **11/11 Tests Passing**
- ✅ **6/6 API Endpoints Operational**
- ✅ **0 Compilation Dependencies**
- ✅ **<2ms Average Latency**
- ✅ **6 Tabs Frontend Dashboard**
- ✅ **5 Chart Types Visualizations**
- ✅ **7 Days Ahead of Deadline**

---

## 👤 Author

**Solo Intern Project** — Shrey
**Internship Period:** August 17, 2026 — September 20, 2026
**Submission Date:** September 13, 2026

---

## 🙏 Acknowledgments

- RBI/NPCI for UPI transaction patterns
- Public scam awareness databases
- Open-source Python community
- FastAPI and Streamlit teams

---
