"""JSON logs with personal data masked, and Prometheus metrics."""
import json
import logging
import re
from typing import Any

from prometheus_client import Counter, Histogram

PREDICTIONS = Counter("fraud_predictions_total", "Decisions made", ["modality", "decision"])
LATENCY = Histogram("fraud_latency_seconds", "Time to answer a prediction request", ["modality"],
                    buckets=(0.0005, 0.001, 0.0025, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 1))
APK_INDICATORS = Counter("apk_indicators_scored_total", "Risk signals found in scored apps", ["indicator"])
RATE_LIMIT_HITS = Counter("rate_limit_hits_total", "Requests refused by the rate limit")

_VPA = re.compile(r"\b(\w{1,2})[\w.\-]{0,64}@([A-Za-z][\w.\-]{0,64})")
_LONG_NUMBER = re.compile(r"\+?\d(?:[\s\-]?\d){8,}")  # phone, account, card, Aadhaar
_CODE_WORD = re.compile(r"\b(?:otp|one[- ]time password|passcode|pin|cvv|(?:security|verification) code|\d-digit code)\b", re.I)
_CODE = re.compile(r"(?<!\d)\d(?:[ \-]?\d){2,7}(?!\d)")
_CURRENCY_BEFORE = re.compile(r"(?:rs\.?|inr|\u20b9)\s*$", re.I)


def _redact_text(text: str) -> str:
    text = _VPA.sub(r"\1***@\2", text)
    text = _LONG_NUMBER.sub(lambda m: "***" + m.group()[-2:], text)
    if _CODE_WORD.search(text):
        def mask(m):
            return m.group() if _CURRENCY_BEFORE.search(text[max(0, m.start() - 5):m.start()]) else "***"
        return _CODE.sub(mask, text)
    return text


def redact(value: Any) -> Any:
    """Mask UPI IDs, emails, long numbers and OTPs in a string or a nested result."""
    if isinstance(value, str):
        return _redact_text(value)
    if isinstance(value, dict):
        return {k: v if k in ("sha256", "request_id") else redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


class JsonFormatter(logging.Formatter):
    """One JSON object per line. Masking happens here, so no log call can forget it."""

    def format(self, record: logging.LogRecord) -> str:
        entry = {"level": record.levelname, "logger": record.name, "message": record.getMessage(),
                 **getattr(record, "fields", {})}
        if record.exc_info:
            entry["trace"] = self.formatException(record.exc_info)
        return json.dumps({"time": self.formatTime(record, "%Y-%m-%dT%H:%M:%S%z"), **redact(entry)}, ensure_ascii=False)


def configure_logging() -> None:
    handler = logging.StreamHandler()
    handler.setFormatter(JsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(logging.INFO)
    for name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        logging.getLogger(name).handlers = []
        logging.getLogger(name).propagate = True
    logging.getLogger("uvicorn.access").disabled = True  # the API logs each request itself, with its ID
