"""Start the API server with proper path setup."""
import sys
import os

# Add the src directory to path
PROJECT_DIR = r"C:\Users\shrey\.antigravity-ide\projects\actual\shield"
SRC_DIR = os.path.join(PROJECT_DIR, "src")
sys.path.insert(0, SRC_DIR)

os.chdir(PROJECT_DIR)
print(f"Working directory: {os.getcwd()}")
print(f"Python path includes: {SRC_DIR}")

# Verify the modules can be imported
try:
    from api.main import app
    print("API module loaded successfully")
except Exception as e:
    print(f"Error loading API: {e}")
    sys.exit(1)

# Start uvicorn
import uvicorn
print("Starting uvicorn on http://127.0.0.1:8000")
uvicorn.run(app, host="127.0.0.1", port=8000, log_level="info")