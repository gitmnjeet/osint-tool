from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import require_roles
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.retention import (
    RetentionActionRequest,
    RetentionExecuteResponse,
    RetentionPolicyResponse,
    RetentionPreviewResponse,
)
from app.services import retention_service

router = APIRouter(prefix="/retention", tags=["Retention & Governance"])


@router.get(
    "/policy",
    response_model=RetentionPolicyResponse,
    summary="View active data retention configuration (ADMIN only)",
)
def read_retention_policy(
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> RetentionPolicyResponse:
    return retention_service.get_retention_policy()


@router.post(
    "/preview",
    response_model=RetentionPreviewResponse,
    summary="Dry-run preview of retention purge candidates (ADMIN only)",
)
def preview_retention_purge(
    payload: RetentionActionRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> RetentionPreviewResponse:
    return retention_service.preview_retention(db, admin, payload)


@router.post(
    "/execute",
    response_model=RetentionExecuteResponse,
    summary="Execute confirmed retention purge preserving evidence and audit logs (ADMIN only)",
)
def execute_retention_purge(
    payload: RetentionActionRequest,
    db: Session = Depends(get_db),
    admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> RetentionExecuteResponse:
    return retention_service.execute_retention(db, admin, payload)
