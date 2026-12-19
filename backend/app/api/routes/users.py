from typing import List

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import require_roles
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.auth import UserPublic
from app.schemas.user import UserRoleUpdateRequest, UserStatusUpdateRequest
from app.services import user_service

router = APIRouter(prefix="/users", tags=["Users"])


@router.get(
    "",
    response_model=List[UserPublic],
    summary="List all users (ADMIN only)",
)
def list_users(
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> List[UserPublic]:
    """Return all registered accounts for administrative management."""
    return [UserPublic.model_validate(u) for u in user_service.list_users(db)]


@router.patch(
    "/{user_id}/role",
    response_model=UserPublic,
    summary="Update user role (ADMIN only)",
)
def update_role(
    user_id: int,
    payload: UserRoleUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserPublic:
    """Assign ADMIN, INVESTIGATOR, or VIEWER role to a user."""
    updated = user_service.update_user_role(
        db,
        admin_user=admin,
        target_user_id=user_id,
        new_role=payload.role,
    )
    return UserPublic.model_validate(updated)


@router.patch(
    "/{user_id}/status",
    response_model=UserPublic,
    summary="Activate or deactivate user (ADMIN only)",
)
def update_status(
    user_id: int,
    payload: UserStatusUpdateRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> UserPublic:
    """Enable or disable an existing user account."""
    updated = user_service.update_user_status(
        db,
        admin_user=admin,
        target_user_id=user_id,
        is_active=payload.is_active,
    )
    return UserPublic.model_validate(updated)
