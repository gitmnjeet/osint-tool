from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict

from app.schemas.auth import UserPublic


class AuditLogResponse(BaseModel):
    """Audit log entry returned to ADMIN users."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: Optional[int]
    actor: Optional[UserPublic] = None
    action: str
    resource_type: str
    resource_id: Optional[str]
    timestamp: datetime
    details: Optional[Dict[str, Any]] = None


class AuditLogListResponse(BaseModel):
    """List wrapper for audit log queries."""

    items: List[AuditLogResponse]
    total: int
