"""Create the synthetic data files the detectors need. Existing valid files are kept.

py scripts/bootstrap_data.py           generate whatever is missing or unreadable
py scripts/bootstrap_data.py --check   only report; exit code 1 if anything is missing
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FILES = {
    "generate_upi.py": ["user_history_USR0001.json", "test_transactions.json"],
    "generate_voice.py": ["voice_calls.json"],
    "generate_text.py": ["text_messages.json"],
}


def valid(name: str) -> bool:
    try:
        data = json.loads((ROOT / "data" / name).read_text(encoding="utf-8"))
        return isinstance(data, list) and len(data) > 0
    except (OSError, ValueError):
        return False


def main() -> int:
    for generator, names in FILES.items():
        if "--check" not in sys.argv and not all(map(valid, names)):
            subprocess.run([sys.executable, str(ROOT / "src" / "data" / generator)], check=True)
    missing = [n for names in FILES.values() for n in names if not valid(n)]
    print("Missing or unreadable: " + ", ".join(missing) if missing else "All data files present")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
