from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.core.exceptions import AppException
from app.core.security import create_access_token, hash_password, verify_password
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.auth import LoginRequest, RegisterRequest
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

    token, expires_in = create_access_token(subject=str(user.id), role=user.role)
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
