"""Start both API server and Streamlit dashboard."""
import subprocess
import sys
import time
import os


def main():
    root = os.path.dirname(os.path.abspath(__file__))
    os.chdir(root)

    print("=" * 60)
    print(" Explainable Real-Time Fraud Shield - Launcher")
    print("=" * 60)

    print("\n[1/3] Generating synthetic data...")
    for script in ["generate_upi.py", "generate_voice.py", "generate_text.py"]:
        script_path = os.path.join("src", "data", script)
        if os.path.exists(script_path):
            subprocess.run([sys.executable, script_path], check=False)

    print("\n[2/3] Starting API server on http://localhost:8000")
    api_process = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "src.api.main:app",
         "--host", "0.0.0.0", "--port", "8000"],
        creationflags=subprocess.CREATE_NEW_CONSOLE if sys.platform == "win32" else 0
    )

    time.sleep(3)

    print("[3/3] Starting Streamlit dashboard on http://localhost:8501")
    dash_process = subprocess.Popen(
        [sys.executable, "-m", "streamlit", "run", "dashboard/app.py",
         "--server.port", "8501"],
        creationflags=subprocess.CREATE_NEW_CONSOLE if sys.platform == "win32" else 0
    )

    print("\n" + "=" * 60)
    print(" Services started!")
    print(" API:       http://localhost:8000")
    print(" Dashboard: http://localhost:8501")
    print(" API Docs:  http://localhost:8000/docs")
    print("=" * 60)
    print("\nClose the opened terminal windows to stop services.")
    print("Press Ctrl+C here to exit launcher (services keep running).")

    try:
        api_process.wait()
    except KeyboardInterrupt:
        print("\nShutting down...")
        api_process.terminate()
        dash_process.terminate()


if __name__ == "__main__":
    main()
