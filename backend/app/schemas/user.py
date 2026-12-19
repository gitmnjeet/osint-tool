from pydantic import BaseModel, ConfigDict

from app.models.enums import UserRole


class UserRoleUpdateRequest(BaseModel):
    """Admin request to update a user's system role."""

    model_config = ConfigDict(extra="forbid")

    role: UserRole


class UserStatusUpdateRequest(BaseModel):
    """Admin request to activate or deactivate a user account."""

    model_config = ConfigDict(extra="forbid")

    is_active: bool
