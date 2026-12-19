from typing import List

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import AppException
from app.models.enums import UserRole
from app.models.user import User
from app.services.audit_service import record_audit_event


def list_users(db: Session) -> List[User]:
    """List all users ordered by creation time (ADMIN only)."""
    return list(db.scalars(select(User).order_by(User.id.asc())).all())


def update_user_role(
    db: Session,
    *,
    admin_user: User,
    target_user_id: int,
    new_role: UserRole,
) -> User:
    """Update a user's system role and record an audit event."""
    target = db.get(User, target_user_id)
    if not target:
        raise AppException(status_code=404, code="USER_NOT_FOUND", message="User not found.")

    if target.id == admin_user.id and new_role != UserRole.ADMIN:
        raise AppException(
            status_code=400,
            code="SELF_DEMOTION_BLOCKED",
            message="Administrators cannot demote their own active role.",
        )

    previous_role = target.role
    target.role = new_role.value
    record_audit_event(
        db,
        user_id=admin_user.id,
        action="UPDATE_USER_ROLE",
        resource_type="user",
        resource_id=target.id,
        details={"previous_role": previous_role, "new_role": target.role},
    )
    db.commit()
    db.refresh(target)
    return target


def update_user_status(
    db: Session,
    *,
    admin_user: User,
    target_user_id: int,
    is_active: bool,
) -> User:
    """Enable or disable a user account and record an audit event."""
    target = db.get(User, target_user_id)
    if not target:
        raise AppException(status_code=404, code="USER_NOT_FOUND", message="User not found.")

    if target.id == admin_user.id and not is_active:
        raise AppException(
            status_code=400,
            code="SELF_DEACTIVATION_BLOCKED",
            message="Administrators cannot deactivate their own account.",
        )

    target.is_active = is_active
    if not is_active:
        target.token_version = int(target.token_version or 1) + 1
    record_audit_event(
        db,
        user_id=admin_user.id,
        action="UPDATE_USER_STATUS",
        resource_type="user",
        resource_id=target.id,
        details={"is_active": is_active},
    )
    db.commit()
    db.refresh(target)
    return target
