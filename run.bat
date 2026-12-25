@echo off
REM Startup script for Explainable Fraud Shield
REM Starts API server and Streamlit dashboard

echo ============================================
echo  Explainable Real-Time Fraud Shield
echo ============================================
echo.

cd /d "%~dp0"

echo [1/3] Checking Python dependencies...
py -c "import fastapi, streamlit, requests, pandas" 2>nul
if errorlevel 1 (
    echo Installing dependencies...
    py -m pip install -r requirements.txt
)

echo.
echo [2/3] Generating synthetic data (if needed)...
if not exist "data\test_transactions.json" (
    py src\data\generate_upi.py
    py src\data\generate_voice.py
    py src\data\generate_text.py
)

echo.
echo [3/3] Starting services...
echo.
echo Starting API server on http://127.0.0.1:8010
start "Fraud Shield API" py -m uvicorn src.api.main:app --host 127.0.0.1 --port 8010 --no-proxy-headers

timeout /t 3 /nobreak >nul

echo Starting Streamlit dashboard on http://127.0.0.1:8501
start "Fraud Shield Dashboard" py -m streamlit run dashboard\app.py --server.address 127.0.0.1 --server.port 8501

echo.
echo ============================================
echo  Services started!
echo  API:        http://127.0.0.1:8010
echo  Dashboard:  http://127.0.0.1:8501
echo  API Docs:   http://127.0.0.1:8010/docs
echo ============================================
echo.
echo Press any key to run tests...
pause >nul

py tests\test_e2e.py
