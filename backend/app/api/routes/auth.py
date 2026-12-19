from fastapi import APIRouter, Depends, Request, Response, status
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.core.deps import extract_access_token, get_current_user
from app.core.rate_limit import rate_limit_auth
from app.core.security import decode_access_token, revoke_token
from app.db.session import get_db
from app.models.user import User
from app.schemas.auth import (
    AuthSessionResponse,
    ChangePasswordRequest,
    ChangePasswordResponse,
    LoginRequest,
    LogoutResponse,
    RegisterRequest,
    UserPublic,
)
from app.services.audit_service import record_audit_event
from app.services.auth_service import authenticate_user, change_user_password, register_user

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/register",
    response_model=UserPublic,
    status_code=status.HTTP_201_CREATED,
    dependencies=[Depends(rate_limit_auth("register"))],
    summary="Register a new investigator account",
)
def register(
    payload: RegisterRequest,
    db: Session = Depends(get_db),
) -> UserPublic:
    """Create a new user account with the default INVESTIGATOR role."""
    user = register_user(db, payload)
    return UserPublic.model_validate(user)


@router.post(
    "/login",
    response_model=AuthSessionResponse,
    dependencies=[Depends(rate_limit_auth("login"))],
    summary="Authenticate user and start session",
)
def login(
    payload: LoginRequest,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> AuthSessionResponse:
    """Validate credentials, set HttpOnly session cookie, and return session metadata."""
    user, token, expires_in = authenticate_user(db, payload)

    response.set_cookie(
        key=settings.auth_cookie_name,
        value=token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        max_age=expires_in,
        path="/",
    )

    return AuthSessionResponse(
        user=UserPublic.model_validate(user),
        access_token=token,
        expires_in=expires_in,
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
    summary="End current user session and revoke token server-side",
)
def logout(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> LogoutResponse:
    """Revoke the active JWT server-side, clear the HttpOnly cookie, and log termination."""
    cookie_token = request.cookies.get(settings.auth_cookie_name)
    auth_header = request.headers.get("Authorization", "")
    token = None
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    elif cookie_token:
        token = cookie_token

    if token:
        try:
            payload = decode_access_token(token)
            revoke_token(db, payload, reason="logout")
            user_id = int(payload.get("sub"))
            record_audit_event(
                db,
                user_id=user_id,
                action="USER_LOGGED_OUT",
                resource_type="auth",
                resource_id=user_id,
                details={"jti": payload.get("jti")},
            )
            db.commit()
        except Exception:
            db.rollback()

    response.delete_cookie(
        key=settings.auth_cookie_name,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )
    return LogoutResponse(message="Logged out successfully.")


@router.post(
    "/change-password",
    response_model=ChangePasswordResponse,
    dependencies=[Depends(rate_limit_auth("change_password"))],
    summary="Rotate current user password and invalidate existing sessions",
)
def change_password(
    payload: ChangePasswordRequest,
    response: Response,
    token: str = Depends(extract_access_token),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> ChangePasswordResponse:
    """Change user password and invalidate prior tokens."""
    token_payload = decode_access_token(token)
    change_user_password(db, current_user, payload, current_token_payload=token_payload)
    response.delete_cookie(
        key=settings.auth_cookie_name,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )
    return ChangePasswordResponse(
        message="Password updated successfully. All previous sessions have been invalidated."
    )


@router.get(
    "/me",
    response_model=UserPublic,
    summary="Get current authenticated user profile",
)
def read_current_user(current_user: User = Depends(get_current_user)) -> UserPublic:
    """Return the active user profile from the verified session."""
    return UserPublic.model_validate(current_user)
