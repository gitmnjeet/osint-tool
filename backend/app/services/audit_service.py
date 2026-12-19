from typing import Any, Dict, Optional

from sqlalchemy.orm import Session

from app.models.audit_log import AuditLog


def record_audit_event(
    db: Session,
    *,
    action: str,
    resource_type: str,
    user_id: Optional[int] = None,
    resource_id: Optional[str | int] = None,
    details: Optional[Dict[str, Any]] = None,
) -> AuditLog:
    """Persist an audit log entry. Never include passwords, tokens, or secrets in details."""
    entry = AuditLog(
        user_id=user_id,
        action=action,
        resource_type=resource_type,
        resource_id=str(resource_id) if resource_id is not None else None,
        details=details,
    )
    db.add(entry)
    return entry
