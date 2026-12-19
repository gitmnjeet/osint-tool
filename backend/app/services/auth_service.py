from typing import Any, Dict, Optional

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.exceptions import AppException
from app.core.security import (
    create_access_token,
    hash_password,
    revoke_token,
    verify_password,
)
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.auth import ChangePasswordRequest, LoginRequest, RegisterRequest
from app.services.audit_service import record_audit_event


def register_user(db: Session, payload: RegisterRequest) -> User:
    """Register a new standard INVESTIGATOR account with duplicate email prevention."""
    existing = db.scalar(select(User).where(User.email == payload.email))
    if existing:
        raise AppException(
            status_code=409,
            code="EMAIL_ALREADY_EXISTS",
            message="An account with this email already exists.",
        )

    user = User(
        full_name=payload.full_name,
        email=payload.email,
        password_hash=hash_password(payload.password),
        # Public registration always assigns INVESTIGATOR; never trust client role values.
        role=UserRole.INVESTIGATOR.value,
        is_active=True,
        token_version=1,
    )
    db.add(user)

    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppException(
            status_code=409,
            code="EMAIL_ALREADY_EXISTS",
            message="An account with this email already exists.",
        ) from exc

    record_audit_event(
        db,
        user_id=user.id,
        action="USER_REGISTERED",
        resource_type="user",
        resource_id=user.id,
        details={"role": user.role},
    )
    db.commit()
    db.refresh(user)
    return user


def authenticate_user(db: Session, payload: LoginRequest) -> tuple[User, str, int]:
    """Authenticate a user and issue a signed JWT access token."""
    user = db.scalar(select(User).where(User.email == payload.email))

    # Generic error avoids leaking whether the email exists or account is inactive.
    if not user or not verify_password(payload.password, user.password_hash) or not user.is_active:
        record_audit_event(
            db,
            user_id=user.id if user else None,
            action="USER_LOGIN_FAILED",
            resource_type="auth",
            resource_id=user.id if user else None,
            details={"reason": "invalid_credentials_or_inactive"},
        )
        db.commit()
        raise AppException(
            status_code=401,
            code="INVALID_CREDENTIALS",
            message="Invalid email or password.",
        )

    token, expires_in = create_access_token(
        subject=str(user.id),
        role=user.role,
        token_version=int(user.token_version or 1),
    )
    record_audit_event(
        db,
        user_id=user.id,
        action="USER_LOGGED_IN",
        resource_type="auth",
        resource_id=user.id,
        details={"role": user.role},
    )
    db.commit()
    return user, token, expires_in


def change_user_password(
    db: Session,
    current_user: User,
    payload: ChangePasswordRequest,
    current_token_payload: Optional[Dict[str, Any]] = None,
) -> None:
    """Update password hash, revoke active token, and bump token_version to invalidate all prior sessions."""
    if not verify_password(payload.current_password, current_user.password_hash):
        raise AppException(
            status_code=401,
            code="INVALID_CREDENTIALS",
            message="Current password is incorrect.",
        )

    if verify_password(payload.new_password, current_user.password_hash):
        raise AppException(
            status_code=400,
            code="PASSWORD_UNCHANGED",
            message="New password must differ from your current password.",
        )

    current_user.password_hash = hash_password(payload.new_password)
    current_user.token_version = int(current_user.token_version or 1) + 1
    if current_token_payload:
        revoke_token(db, current_token_payload, reason="password_change")

    record_audit_event(
        db,
        user_id=current_user.id,
        action="PASSWORD_CHANGED",
        resource_type="user",
        resource_id=current_user.id,
        details={"token_version": current_user.token_version},
    )
    db.commit()
