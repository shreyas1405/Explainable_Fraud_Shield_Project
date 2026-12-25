import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))

# These are scripts, not pytest tests: they run on import, and some need a live server.
collect_ignore = ["test_api.py", "test_e2e.py", "test_integration.py", "test_live.py",
                  "test_live_api.py", "test_live_full.py", "test_upi.py"]
