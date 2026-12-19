from datetime import datetime, timedelta, timezone
from typing import Callable, Optional
import weakref

from fastapi import Depends, Request
from sqlalchemy import delete, func, select
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.exceptions import AppException
from app.db.session import SessionLocal, get_db
from app.models.security import RateLimitEntry


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


class PersistentSlidingWindowRateLimiter:
    """
    Database-backed sliding-window rate limiter safe across restarts and worker processes.
    Stores timestamp buckets in `rate_limit_entries` using the active SQLite/PostgreSQL database.
    """

    def __init__(self, namespace: str = "") -> None:
        self._namespace = namespace
        self._seen_sessions: "weakref.WeakSet[Session]" = weakref.WeakSet()

    def _scoped_key(self, key: str) -> str:
        return f"{self._namespace}{key}"[:192]

    def _check_with_session(
        self,
        db: Session,
        scoped_key: str,
        max_attempts: int,
        window_seconds: int,
    ) -> None:
        now = _utc_now()
        cutoff = now - timedelta(seconds=window_seconds)

        # Clean expired records for this key before counting active window hits
        db.execute(
            delete(RateLimitEntry).where(
                RateLimitEntry.bucket_key == scoped_key,
                RateLimitEntry.created_at <= cutoff,
            )
        )

        active_count = (
            db.scalar(
                select(func.count(RateLimitEntry.id)).where(
                    RateLimitEntry.bucket_key == scoped_key,
                    RateLimitEntry.created_at > cutoff,
                )
            )
            or 0
        )

        if active_count >= max_attempts:
            oldest = db.scalar(
                select(RateLimitEntry.created_at)
                .where(
                    RateLimitEntry.bucket_key == scoped_key,
                    RateLimitEntry.created_at > cutoff,
                )
                .order_by(RateLimitEntry.created_at.asc())
                .limit(1)
            )
            if oldest is not None:
                elapsed = (now - _as_utc(oldest)).total_seconds()
                retry_after = max(1, int(window_seconds - elapsed) + 1)
            else:
                retry_after = max(1, int(window_seconds))

            db.commit()
            raise AppException(
                status_code=429,
                code="RATE_LIMIT_EXCEEDED",
                message="Too many requests. Please wait before trying again.",
                details={
                    "retry_after_seconds": retry_after,
                    "window_seconds": window_seconds,
                    "max_attempts": max_attempts,
                },
                headers={"Retry-After": str(retry_after)},
            )

        db.add(RateLimitEntry(bucket_key=scoped_key, created_at=now))
        db.commit()

    def check(
        self,
        key: str,
        max_attempts: int,
        window_seconds: int,
        db: Optional[Session] = None,
    ) -> None:
        scoped_key = self._scoped_key(key)
        if db is not None:
            try:
                self._seen_sessions.add(db)
            except TypeError:
                pass
            self._check_with_session(db, scoped_key, max_attempts, window_seconds)
            return

        own_db = SessionLocal()
        try:
            self._check_with_session(own_db, scoped_key, max_attempts, window_seconds)
        finally:
            own_db.close()

    def reset(self, db: Optional[Session] = None) -> None:
        """Clear persisted buckets (primarily used by isolated test suites)."""
        sessions = [db] if db is not None else list(self._seen_sessions)
        for sess in sessions:
            try:
                if self._namespace:
                    sess.execute(
                        delete(RateLimitEntry).where(
                            RateLimitEntry.bucket_key.like(f"{self._namespace}%")
                        )
                    )
                else:
                    sess.execute(delete(RateLimitEntry))
                sess.commit()
            except SQLAlchemyError:
                sess.rollback()

        try:
            own_db = SessionLocal()
            try:
                if self._namespace:
                    own_db.execute(
                        delete(RateLimitEntry).where(
                            RateLimitEntry.bucket_key.like(f"{self._namespace}%")
                        )
                    )
                else:
                    own_db.execute(delete(RateLimitEntry))
                own_db.commit()
            finally:
                own_db.close()
        except SQLAlchemyError:
            pass


# Backward-compatible export name used across dependencies & test fixtures
auth_rate_limiter = PersistentSlidingWindowRateLimiter()


def rate_limit_auth(bucket: str) -> Callable[..., None]:
    """Enforce persistent auth rate limits per client IP."""

    def _dependency(request: Request, db: Session = Depends(get_db)) -> None:
        settings = get_settings()
        client_host = request.client.host if request.client else "unknown"
        auth_rate_limiter.check(
            key=f"auth:{bucket}:{client_host}",
            max_attempts=settings.auth_rate_limit_max_attempts,
            window_seconds=settings.auth_rate_limit_window_seconds,
            db=db,
        )

    return _dependency


def rate_limit_identifiers(bucket: str) -> Callable[..., None]:
    """Enforce persistent rate limits on identifier analysis."""

    def _dependency(request: Request, db: Session = Depends(get_db)) -> None:
        settings = get_settings()
        client_host = request.client.host if request.client else "unknown"
        auth_rate_limiter.check(
            key=f"id:{bucket}:{client_host}",
            max_attempts=settings.identifier_rate_limit_max_attempts,
            window_seconds=settings.identifier_rate_limit_window_seconds,
            db=db,
        )

    return _dependency


def rate_limit_osint(bucket: str) -> Callable[..., None]:
    """Enforce persistent rate limits on passive OSINT lookups."""

    def _dependency(request: Request, db: Session = Depends(get_db)) -> None:
        settings = get_settings()
        client_host = request.client.host if request.client else "unknown"
        auth_rate_limiter.check(
            key=f"osint:{bucket}:{client_host}",
            max_attempts=settings.osint_rate_limit_max_attempts,
            window_seconds=settings.osint_rate_limit_window_seconds,
            db=db,
        )

    return _dependency
