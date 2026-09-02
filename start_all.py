"""
Start both the API server and the frontend HTTP server.
The frontend is served on port 8080, API on port 8000.
"""
import sys
import os
import threading
import time
import http.server
import socketserver
import webbrowser

# Add src to path
PROJECT_DIR = r"C:\Users\shrey\.antigravity-ide\projects\actual\shield"
SRC_DIR = os.path.join(PROJECT_DIR, "src")
FRONTEND_DIR = os.path.join(PROJECT_DIR, "frontend")
sys.path.insert(0, SRC_DIR)
os.chdir(PROJECT_DIR)


def run_api():
    """Run FastAPI server in a thread."""
    import uvicorn
    from api.main import app
    uvicorn.run(app, host="127.0.0.1", port=8000, log_level="warning")


def run_frontend():
    """Serve frontend files on port 8080."""
    os.chdir(FRONTEND_DIR)
    handler = http.server.SimpleHTTPRequestHandler
    httpd = socketserver.TCPServer(("", 8080), handler)
    print(f"Frontend server running at http://127.0.0.1:8080")
    httpd.serve_forever()


if __name__ == "__main__":
    # Start API in background
    api_thread = threading.Thread(target=run_api, daemon=True)
    api_thread.start()
    print("API server starting on http://127.0.0.1:8000")
    time.sleep(3)

    # Start frontend server
    print("Frontend server starting on http://127.0.0.1:8080")
    print("\n" + "=" * 50)
    print("  Open your browser to: http://127.0.0.1:8080")
    print("=" * 50 + "\n")

    try:
        run_frontend()
    except KeyboardInterrupt:
        print("\nShutting down...")