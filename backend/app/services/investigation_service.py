from typing import List, Optional

from sqlalchemy import func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.core.exceptions import AppException
from app.models.enums import InvestigationStatus, MemberPermission, UserRole
from app.models.investigation import Investigation
from app.models.investigation_member import InvestigationMember
from app.models.user import User
from app.schemas.investigation import (
    InvestigationCreateRequest,
    InvestigationMemberAddRequest,
    InvestigationUpdateRequest,
)
from app.services.audit_service import record_audit_event


def _base_investigation_query():
    return select(Investigation).options(
        selectinload(Investigation.creator),
        selectinload(Investigation.members).selectinload(InvestigationMember.user),
    )


def _get_investigation_or_404(db: Session, investigation_id: int) -> Investigation:
    investigation = db.scalar(
        _base_investigation_query().where(Investigation.id == investigation_id)
    )
    if not investigation:
        raise AppException(
            status_code=404,
            code="INVESTIGATION_NOT_FOUND",
            message="Investigation not found.",
        )
    return investigation


def _get_member_permission(investigation: Investigation, user: User) -> Optional[str]:
    for member in investigation.members:
        if member.user_id == user.id:
            return member.permission
    if investigation.created_by == user.id:
        return MemberPermission.OWNER.value
    return None


def _ensure_can_view(investigation: Investigation, user: User) -> None:
    if user.role == UserRole.ADMIN.value:
        return
    if _get_member_permission(investigation, user) is not None:
        return
    raise AppException(
        status_code=403,
        code="FORBIDDEN",
        message="You do not have permission to access this investigation.",
    )


def _ensure_can_edit(investigation: Investigation, user: User) -> None:
    if user.role == UserRole.VIEWER.value:
        raise AppException(
            status_code=403,
            code="FORBIDDEN",
            message="Read-only users cannot modify investigations.",
        )
    if user.role == UserRole.ADMIN.value:
        return

    permission = _get_member_permission(investigation, user)
    if permission in {MemberPermission.OWNER.value, MemberPermission.EDITOR.value}:
        return

    raise AppException(
        status_code=403,
        code="FORBIDDEN",
        message="You do not have permission to update this investigation.",
    )


def _ensure_can_archive_or_manage_members(investigation: Investigation, user: User) -> None:
    if user.role == UserRole.VIEWER.value:
        raise AppException(
            status_code=403,
            code="FORBIDDEN",
            message="Read-only users cannot archive or manage investigation access.",
        )
    if user.role == UserRole.ADMIN.value:
        return

    permission = _get_member_permission(investigation, user)
    if permission == MemberPermission.OWNER.value:
        return

    raise AppException(
        status_code=403,
        code="FORBIDDEN",
        message="Only an administrator or case owner can perform this action.",
    )


def create_investigation(
    db: Session,
    current_user: User,
    payload: InvestigationCreateRequest,
) -> Investigation:
    """Create a new investigation and grant the creator OWNER case membership."""
    if current_user.role not in {UserRole.ADMIN.value, UserRole.INVESTIGATOR.value}:
        raise AppException(
            status_code=403,
            code="FORBIDDEN",
            message="Your role does not allow creating investigations.",
        )

    existing_ref = db.scalar(
        select(Investigation).where(Investigation.case_reference == payload.case_reference)
    )
    if existing_ref:
        raise AppException(
            status_code=409,
            code="CASE_REFERENCE_EXISTS",
            message="An investigation with this case reference already exists.",
        )

    investigation = Investigation(
        case_title=payload.case_title,
        case_description=payload.case_description,
        case_reference=payload.case_reference,
        investigation_purpose=payload.investigation_purpose,
        status=payload.status.value,
        created_by=current_user.id,
    )
    db.add(investigation)

    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppException(
            status_code=409,
            code="CASE_REFERENCE_EXISTS",
            message="An investigation with this case reference already exists.",
        ) from exc

    owner_member = InvestigationMember(
        investigation_id=investigation.id,
        user_id=current_user.id,
        permission=MemberPermission.OWNER.value,
    )
    db.add(owner_member)

    record_audit_event(
        db,
        user_id=current_user.id,
        action="CREATE_INVESTIGATION",
        resource_type="investigation",
        resource_id=investigation.id,
        details={
            "case_reference": investigation.case_reference,
            "status": investigation.status,
        },
    )
    db.commit()
    return _get_investigation_or_404(db, investigation.id)


def list_investigations(
    db: Session,
    current_user: User,
    *,
    search: Optional[str] = None,
    status: Optional[InvestigationStatus] = None,
    include_archived: bool = True,
) -> List[Investigation]:
    """List investigations authorized for the current user with optional filters."""
    stmt = _base_investigation_query()

    if current_user.role != UserRole.ADMIN.value:
        member_subquery = select(InvestigationMember.investigation_id).where(
            InvestigationMember.user_id == current_user.id
        )
        stmt = stmt.where(
            or_(
                Investigation.created_by == current_user.id,
                Investigation.id.in_(member_subquery),
            )
        )

    if status is not None:
        stmt = stmt.where(Investigation.status == status.value)
    elif not include_archived:
        stmt = stmt.where(Investigation.status != InvestigationStatus.ARCHIVED.value)

    if search and search.strip():
        pattern = f"%{search.strip().lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(Investigation.case_title).like(pattern),
                func.lower(Investigation.case_reference).like(pattern),
                func.lower(Investigation.case_description).like(pattern),
            )
        )

    stmt = stmt.order_by(Investigation.updated_at.desc(), Investigation.id.desc())
    return list(db.scalars(stmt).unique().all())


def get_investigation(
    db: Session,
    current_user: User,
    investigation_id: int,
) -> Investigation:
    """Retrieve a single investigation if the current user is permitted."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)
    return investigation


def update_investigation(
    db: Session,
    current_user: User,
    investigation_id: int,
    payload: InvestigationUpdateRequest,
) -> Investigation:
    """Update permitted investigation fields and log the change."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)

    updates = payload.model_dump(exclude_unset=True)
    if not updates:
        return investigation

    if "case_reference" in updates and updates["case_reference"] != investigation.case_reference:
        duplicate = db.scalar(
            select(Investigation).where(
                Investigation.case_reference == updates["case_reference"],
                Investigation.id != investigation.id,
            )
        )
        if duplicate:
            raise AppException(
                status_code=409,
                code="CASE_REFERENCE_EXISTS",
                message="An investigation with this case reference already exists.",
            )

    changed_fields = []
    for field, value in updates.items():
        if field == "status" and value is not None:
            new_val = value.value if isinstance(value, InvestigationStatus) else value
        else:
            new_val = value
        if getattr(investigation, field) != new_val:
            setattr(investigation, field, new_val)
            changed_fields.append(field)

    record_audit_event(
        db,
        user_id=current_user.id,
        action="UPDATE_INVESTIGATION",
        resource_type="investigation",
        resource_id=investigation.id,
        details={
            "case_reference": investigation.case_reference,
            "changed_fields": changed_fields,
            "status": investigation.status,
        },
    )
    db.commit()
    return _get_investigation_or_404(db, investigation.id)


def archive_investigation(
    db: Session,
    current_user: User,
    investigation_id: int,
) -> Investigation:
    """Archive an investigation instead of permanently deleting case history."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_archive_or_manage_members(investigation, current_user)

    previous_status = investigation.status
    investigation.status = InvestigationStatus.ARCHIVED.value

    record_audit_event(
        db,
        user_id=current_user.id,
        action="ARCHIVE_INVESTIGATION",
        resource_type="investigation",
        resource_id=investigation.id,
        details={
            "case_reference": investigation.case_reference,
            "previous_status": previous_status,
            "new_status": investigation.status,
        },
    )
    db.commit()
    return _get_investigation_or_404(db, investigation.id)


def list_available_users_for_investigation(
    db: Session,
    current_user: User,
    investigation_id: int,
) -> List[User]:
    """Return active users not yet assigned to this investigation (ADMIN or OWNER only)."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_archive_or_manage_members(investigation, current_user)

    assigned_ids = {member.user_id for member in investigation.members}
    assigned_ids.add(investigation.created_by)

    stmt = (
        select(User)
        .where(User.is_active.is_(True), User.id.notin_(assigned_ids))
        .order_by(User.full_name.asc(), User.id.asc())
    )
    return list(db.scalars(stmt).all())


def add_investigation_member(
    db: Session,
    current_user: User,
    investigation_id: int,
    payload: InvestigationMemberAddRequest,
) -> Investigation:
    """Assign or update a user's permission on a specific investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_archive_or_manage_members(investigation, current_user)

    target_user = db.get(User, payload.user_id)
    if not target_user or not target_user.is_active:
        raise AppException(
            status_code=404,
            code="USER_NOT_FOUND",
            message="Target user not found or inactive.",
        )

    if payload.user_id == investigation.created_by and payload.permission != MemberPermission.OWNER:
        raise AppException(
            status_code=400,
            code="CANNOT_DOWNGRADE_CREATOR",
            message="The case creator must retain OWNER permission.",
        )

    if (
        target_user.role == UserRole.VIEWER.value
        and payload.permission != MemberPermission.VIEWER
    ):
        raise AppException(
            status_code=400,
            code="VIEWER_PERMISSION_MISMATCH",
            message="Read-only VIEWER accounts can only be assigned VIEWER case access.",
        )

    existing_member = db.scalar(
        select(InvestigationMember).where(
            InvestigationMember.investigation_id == investigation.id,
            InvestigationMember.user_id == payload.user_id,
        )
    )
    if existing_member:
        existing_member.permission = payload.permission.value
    else:
        db.add(
            InvestigationMember(
                investigation_id=investigation.id,
                user_id=payload.user_id,
                permission=payload.permission.value,
            )
        )

    record_audit_event(
        db,
        user_id=current_user.id,
        action="ASSIGN_INVESTIGATION_MEMBER",
        resource_type="investigation",
        resource_id=investigation.id,
        details={
            "target_user_id": payload.user_id,
            "permission": payload.permission.value,
        },
    )
    db.commit()
    return _get_investigation_or_404(db, investigation.id)


def remove_investigation_member(
    db: Session,
    current_user: User,
    investigation_id: int,
    target_user_id: int,
) -> Investigation:
    """Revoke a user's access to an investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_archive_or_manage_members(investigation, current_user)

    if target_user_id == investigation.created_by:
        raise AppException(
            status_code=400,
            code="CANNOT_REMOVE_CREATOR",
            message="The case creator cannot be removed from the investigation.",
        )

    member = db.scalar(
        select(InvestigationMember).where(
            InvestigationMember.investigation_id == investigation.id,
            InvestigationMember.user_id == target_user_id,
        )
    )
    if not member:
        raise AppException(
            status_code=404,
            code="MEMBER_NOT_FOUND",
            message="Investigation member not found.",
        )

    db.delete(member)
    record_audit_event(
        db,
        user_id=current_user.id,
        action="REMOVE_INVESTIGATION_MEMBER",
        resource_type="investigation",
        resource_id=investigation.id,
        details={"target_user_id": target_user_id},
    )
    db.commit()
    return _get_investigation_or_404(db, investigation.id)
