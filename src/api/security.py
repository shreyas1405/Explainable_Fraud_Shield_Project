"""API guard: rate limit, API key, body cap, request IDs, security headers and PII redaction."""
import hmac
import logging
import os
import re
import time
import traceback
import uuid
from collections import deque
from typing import Any, Deque, Dict

from fastapi import Request
from fastapi.responses import JSONResponse

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s %(message)s")
log = logging.getLogger("fraud_shield")

PUBLIC_PATHS = {"/", "/health"}
MAX_BODY_BYTES = 1_000_000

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
        return {k: v if k == "sha256" else redact(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


class RateLimiter:
    """Sliding window per client address.

    shortcut: counts live in this process only; move to a shared store before running several workers.
    """

    def __init__(self, limit: int, window_seconds: float = 60):
        self.limit, self.window = limit, window_seconds
        self.hits: Dict[str, Deque[float]] = {}

    def allow(self, client: str) -> bool:
        now = time.monotonic()
        if len(self.hits) > 10_000:
            self.hits = {c: q for c, q in self.hits.items() if q and q[-1] > now - self.window}
        seen = self.hits.setdefault(client, deque())
        while seen and seen[0] <= now - self.window:
            seen.popleft()
        if len(seen) >= self.limit:
            return False
        seen.append(now)
        return True


limiter = RateLimiter(int(os.environ.get("FRAUD_SHIELD_RATE_LIMIT", "120")))

if os.environ.get("FRAUD_SHIELD_API_KEY") is None:
    log.warning("DEV MODE: FRAUD_SHIELD_API_KEY is not set, so anyone who can reach this port can use the API")


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


async def guard(request: Request, call_next):
    """Runs inside CORS, so browsers can read these refusals."""
    if not limiter.allow(_client(request)):
        return JSONResponse({"detail": "Too many requests"}, 429, {"Retry-After": str(int(limiter.window))})

    key = os.environ.get("FRAUD_SHIELD_API_KEY")
    if key is not None and request.url.path not in PUBLIC_PATHS:
        given = request.headers.get("x-api-key", "")
        # An empty configured key is a mistake, not dev mode: refuse everything.
        if not key or not hmac.compare_digest(given.encode(), key.encode()):
            return JSONResponse({"detail": "Missing or wrong X-API-Key"}, 401)

    if request.method == "POST":
        length = request.headers.get("content-length", "")
        if not length.isdecimal():
            return JSONResponse({"detail": "Content-Length required"}, 411)
        if int(length) > MAX_BODY_BYTES:
            return JSONResponse({"detail": "Request too large"}, 413)
    return await call_next(request)


async def envelope(request: Request, call_next):
    """Outermost layer: every reply, including errors and preflights, gets an ID and the headers."""
    request_id, start = uuid.uuid4().hex, time.perf_counter()
    try:
        response = await call_next(request)
    except Exception as e:
        log.error("%s unhandled error\n%s", request_id, redact("".join(traceback.format_exception(e))))
        response = JSONResponse({"detail": "Internal error", "request_id": request_id}, 500)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    log.info("%s %s %s %r %d %.1fms", request_id, _client(request), request.method,
             redact(request.url.path), response.status_code, (time.perf_counter() - start) * 1000)
    return response
