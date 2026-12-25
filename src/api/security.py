"""API guard: rate limit, API key, body cap, request IDs and security headers."""
import hmac
import logging
import os
import time
import uuid
from collections import deque
from typing import Deque, Dict

import redis.asyncio as redis
from fastapi import Request
from fastapi.responses import JSONResponse

from .observability import LATENCY, RATE_LIMIT_HITS, configure_logging

configure_logging()
log = logging.getLogger("fraud_shield")

PUBLIC_PATHS = {"/", "/health"}
PREDICT_PATHS = {f"/predict/{m}": m for m in ("upi", "voice", "text", "apk", "unified")}
MAX_BODY_BYTES = 1_000_000


class RateLimiter:
    """Sliding window per client address, counted in this process."""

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
_redis_url = os.environ.get("FRAUD_SHIELD_REDIS_URL")
shared = redis.from_url(_redis_url, socket_timeout=0.2, socket_connect_timeout=0.2) if _redis_url else None


async def allowed(client: str) -> bool:
    """Count in Redis when it is configured, so several API copies share one limit."""
    if shared is None:
        return limiter.allow(client)
    key, now = f"fraud_shield:rate:{client}", time.time()
    try:
        # shortcut: two steps, so a burst can slip a few requests past the limit; use a Lua script if that matters
        async with shared.pipeline() as p:
            _, seen = await p.zremrangebyscore(key, 0, now - limiter.window).zcard(key).execute()
        if seen >= limiter.limit:
            return False
        async with shared.pipeline() as p:
            await p.zadd(key, {uuid.uuid4().hex: now}).expire(key, int(limiter.window) + 1).execute()
        return True
    except (redis.RedisError, OSError) as e:
        log.warning("Redis unavailable (%s); limiting in this process only", type(e).__name__)
        return limiter.allow(client)

if os.environ.get("FRAUD_SHIELD_API_KEY") is None:
    log.warning("DEV MODE: FRAUD_SHIELD_API_KEY is not set, so anyone who can reach this port can use the API")


def _client(request: Request) -> str:
    return request.client.host if request.client else "unknown"


async def guard(request: Request, call_next):
    """Runs inside CORS, so browsers can read these refusals."""
    if not await allowed(_client(request)):
        RATE_LIMIT_HITS.inc()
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
    except Exception:
        log.exception("unhandled error", extra={"fields": {"request_id": request_id}})
        response = JSONResponse({"detail": "Internal error", "request_id": request_id}, 500)
    response.headers["X-Request-ID"] = request_id
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "no-referrer"
    seconds = time.perf_counter() - start
    if request.url.path in PREDICT_PATHS:
        LATENCY.labels(PREDICT_PATHS[request.url.path]).observe(seconds)
    log.info("request", extra={"fields": {
        "request_id": request_id, "client": _client(request), "method": request.method, "path": request.url.path,
        "status": response.status_code, "ms": round(seconds * 1000, 1)}})
    return response
