"""Start the API and web dashboard on http://127.0.0.1:8010 (FRAUD_SHIELD_HOST changes the address)."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "src"))

import uvicorn

from api.main import app

if __name__ == "__main__":
    uvicorn.run(app, host=os.environ.get("FRAUD_SHIELD_HOST", "127.0.0.1"), port=8010, proxy_headers=False, log_config=None)
