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
echo Starting API server on http://localhost:8000
start "Fraud Shield API" py -m uvicorn src.api.main:app --host 0.0.0.0 --port 8000

timeout /t 3 /nobreak >nul

echo Starting Streamlit dashboard on http://localhost:8501
start "Fraud Shield Dashboard" streamlit run dashboard\app.py

echo.
echo ============================================
echo  Services started!
echo  API:        http://localhost:8000
echo  Dashboard:  http://localhost:8501
echo  API Docs:   http://localhost:8000/docs
echo ============================================
echo.
echo Press any key to run tests...
pause >nul

py tests\test_e2e.py
