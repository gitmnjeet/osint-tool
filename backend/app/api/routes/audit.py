from fastapi import APIRouter, Depends, Query
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.core.deps import require_roles
from app.db.session import get_db
from app.models.audit_log import AuditLog
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.audit import AuditLogListResponse, AuditLogResponse

router = APIRouter(prefix="/audit-logs", tags=["Audit Logs"])


@router.get(
    "",
    response_model=AuditLogListResponse,
    summary="View audit logs (ADMIN only)",
)
def list_audit_logs(
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    _admin: User = Depends(require_roles(UserRole.ADMIN)),
) -> AuditLogListResponse:
    """Return recent security and investigation audit trail entries."""
    logs = list(
        db.scalars(
            select(AuditLog)
            .options(selectinload(AuditLog.actor))
            .order_by(AuditLog.timestamp.desc(), AuditLog.id.desc())
            .limit(limit)
        ).all()
    )
    return AuditLogListResponse(
        items=[AuditLogResponse.model_validate(item) for item in logs],
        total=len(logs),
    )
