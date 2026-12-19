from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional
import uuid

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.exceptions import AppException
from app.models.security import RevokedToken

_password_hasher = PasswordHasher()


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2 hash."""
    try:
        return _password_hasher.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def create_access_token(
    subject: str,
    role: str,
    token_version: int = 1,
    expires_delta: Optional[timedelta] = None,
) -> tuple[str, int]:
    """Create a signed JWT access token with unique jti, issuer, audience, and token version."""
    settings = get_settings()
    now = datetime.now(timezone.utc)
    delta = expires_delta or timedelta(minutes=settings.access_token_expire_minutes)
    expire_at = now + delta

    payload: Dict[str, Any] = {
        "sub": subject,
        "role": role,
        "type": "access",
        "jti": uuid.uuid4().hex,
        "ver": int(token_version),
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": int(now.timestamp()),
        "exp": int(expire_at.timestamp()),
    }
    encoded_jwt = jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)
    return encoded_jwt, int(delta.total_seconds())


def decode_access_token(token: str) -> Dict[str, Any]:
    """Decode and validate JWT signature, expiration, issuer, audience, and required claims."""
    settings = get_settings()
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={"require": ["sub", "exp", "iat", "type", "jti"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AppException(
            status_code=401,
            code="TOKEN_EXPIRED",
            message="Authentication session has expired. Please sign in again.",
        ) from exc
    except jwt.InvalidTokenError as exc:
        raise AppException(
            status_code=401,
            code="INVALID_TOKEN",
            message="Invalid authentication credentials.",
        ) from exc

    if payload.get("type") != "access":
        raise AppException(
            status_code=401,
            code="INVALID_TOKEN",
            message="Invalid authentication credentials.",
        )

    return payload


def is_token_revoked(db: Session, jti: str) -> bool:
    """Check whether a JWT jti has been revoked server-side."""
    if not jti:
        return True
    found = db.scalar(select(RevokedToken.id).where(RevokedToken.jti == jti).limit(1))
    return found is not None


def revoke_token(
    db: Session,
    payload: Dict[str, Any],
    *,
    reason: str = "logout",
) -> None:
    """Persist a JWT jti in the server-side revocation table until its expiration."""
    jti = str(payload.get("jti") or "").strip()
    if not jti:
        return
    if is_token_revoked(db, jti):
        return

    try:
        user_id = int(payload.get("sub"))
    except (TypeError, ValueError):
        user_id = None

    exp_ts = payload.get("exp")
    expires_at = (
        datetime.fromtimestamp(int(exp_ts), tz=timezone.utc)
        if exp_ts is not None
        else datetime.now(timezone.utc)
    )
    db.add(
        RevokedToken(
            jti=jti,
            user_id=user_id,
            reason=reason,
            expires_at=expires_at,
        )
    )
