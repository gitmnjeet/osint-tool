import threading
import time
from collections import defaultdict, deque
from typing import Callable, Deque, Dict

from fastapi import Request

from app.config import get_settings
from app.core.exceptions import AppException


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter for auth endpoints."""

    def __init__(self) -> None:
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = threading.Lock()

    def check(self, key: str, max_attempts: int, window_seconds: int) -> None:
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            entries = self._buckets[key]
            while entries and entries[0] <= cutoff:
                entries.popleft()

            if len(entries) >= max_attempts:
                raise AppException(
                    status_code=429,
                    code="RATE_LIMIT_EXCEEDED",
                    message="Too many authentication attempts. Please wait and try again.",
                )

            entries.append(now)

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()


auth_rate_limiter = SlidingWindowRateLimiter()


def rate_limit_auth(bucket: str) -> Callable[[Request], None]:
    """Return a FastAPI dependency that enforces auth rate limits per client IP."""

    def _dependency(request: Request) -> None:
        settings = get_settings()
        client_host = request.client.host if request.client else "unknown"
        key = f"{bucket}:{client_host}"
        auth_rate_limiter.check(
            key=key,
            max_attempts=settings.auth_rate_limit_max_attempts,
            window_seconds=settings.auth_rate_limit_window_seconds,
        )

    return _dependency


def rate_limit_identifiers(bucket: str) -> Callable[[Request], None]:
    """Return a FastAPI dependency that enforces rate limits on identifier analysis."""

    def _dependency(request: Request) -> None:
        settings = get_settings()
        client_host = request.client.host if request.client else "unknown"
        key = f"id:{bucket}:{client_host}"
        auth_rate_limiter.check(
            key=key,
            max_attempts=settings.identifier_rate_limit_max_attempts,
            window_seconds=settings.identifier_rate_limit_window_seconds,
        )

    return _dependency


def rate_limit_osint(bucket: str) -> Callable[[Request], None]:
    """Return a FastAPI dependency that enforces rate limits on passive OSINT lookups."""

    def _dependency(request: Request) -> None:
        settings = get_settings()
        client_host = request.client.host if request.client else "unknown"
        key = f"osint:{bucket}:{client_host}"
        auth_rate_limiter.check(
            key=key,
            max_attempts=settings.osint_rate_limit_max_attempts,
            window_seconds=settings.osint_rate_limit_window_seconds,
        )

    return _dependency
