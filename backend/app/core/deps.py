from typing import Callable

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.exceptions import AppException
from app.core.security import decode_access_token, is_token_revoked
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.user import User

_bearer_scheme = HTTPBearer(auto_error=False)


def extract_access_token(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
) -> str:
    """Extract JWT from Authorization Bearer header or HttpOnly session cookie."""
    if credentials and credentials.scheme.lower() == "bearer" and credentials.credentials:
        return credentials.credentials

    settings = get_settings()
    cookie_token = request.cookies.get(settings.auth_cookie_name)
    if cookie_token:
        return cookie_token

    raise AppException(
        status_code=401,
        code="NOT_AUTHENTICATED",
        message="Authentication required.",
    )


def get_current_user(
    token: str = Depends(extract_access_token),
    db: Session = Depends(get_db),
) -> User:
    """Resolve and validate the currently authenticated active user and token revocation state."""
    payload = decode_access_token(token)
    jti = str(payload.get("jti") or "")
    if is_token_revoked(db, jti):
        raise AppException(
            status_code=401,
            code="TOKEN_REVOKED",
            message="Session has been revoked. Please sign in again.",
        )

    subject = payload.get("sub")
    try:
        user_id = int(subject)
    except (TypeError, ValueError) as exc:
        raise AppException(
            status_code=401,
            code="INVALID_TOKEN",
            message="Invalid authentication credentials.",
        ) from exc

    user = db.get(User, user_id)
    if not user or not user.is_active:
        raise AppException(
            status_code=401,
            code="INVALID_TOKEN",
            message="Authentication credentials are no longer valid.",
        )

    token_ver = payload.get("ver")
    if token_ver is not None and int(token_ver) != int(user.token_version or 1):
        raise AppException(
            status_code=401,
            code="TOKEN_REVOKED",
            message="Session invalidated due to account security update. Please sign in again.",
        )

    return user


def require_roles(*allowed_roles: UserRole) -> Callable[[User], User]:
    """Enforce role-based access control on an endpoint."""
    allowed_values = {role.value for role in allowed_roles}

    def _role_dependency(current_user: User = Depends(get_current_user)) -> User:
        if current_user.role not in allowed_values:
            raise AppException(
                status_code=403,
                code="FORBIDDEN",
                message="You do not have permission to perform this action.",
            )
        return current_user

    return _role_dependency
