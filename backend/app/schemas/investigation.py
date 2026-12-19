import re
from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import InvestigationStatus, MemberPermission
from app.schemas.auth import UserPublic

_CASE_REF_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{2,63}$")
_DISALLOWED_PURPOSES = {"test", "testing", "none", "na", "n/a", "temp", "demo"}


def _validate_purpose_text(value: str) -> str:
    cleaned = " ".join(value.strip().split())
    if len(cleaned) < 10:
        raise ValueError(
            "Investigation purpose must explain a legitimate authorized-use reason (at least 10 characters)."
        )
    if cleaned.lower() in _DISALLOWED_PURPOSES:
        raise ValueError(
            "Investigation purpose must state a specific, legitimate authorized-use reason."
        )
    return cleaned


class InvestigationCreateRequest(BaseModel):
    """Payload for creating a new investigation case."""

    model_config = ConfigDict(extra="forbid")

    case_title: str = Field(min_length=3, max_length=200)
    case_description: str = Field(min_length=10, max_length=4000)
    case_reference: str = Field(min_length=3, max_length=64)
    investigation_purpose: str = Field(min_length=10, max_length=1000)
    status: InvestigationStatus = InvestigationStatus.ACTIVE

    @field_validator("case_title")
    @classmethod
    def validate_title(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Case title must be at least 3 characters.")
        return cleaned

    @field_validator("case_description")
    @classmethod
    def validate_description(cls, value: str) -> str:
        cleaned = value.strip()
        if len(cleaned) < 10:
            raise ValueError("Case description must be at least 10 characters.")
        return cleaned

    @field_validator("case_reference")
    @classmethod
    def validate_reference(cls, value: str) -> str:
        cleaned = value.strip().upper()
        if not _CASE_REF_PATTERN.match(cleaned):
            raise ValueError(
                "Case reference must be 3-64 characters using letters, numbers, hyphens, or underscores."
            )
        return cleaned

    @field_validator("investigation_purpose")
    @classmethod
    def validate_purpose(cls, value: str) -> str:
        return _validate_purpose_text(value)


class InvestigationUpdateRequest(BaseModel):
    """Payload for updating permitted investigation fields."""

    model_config = ConfigDict(extra="forbid")

    case_title: Optional[str] = Field(default=None, min_length=3, max_length=200)
    case_description: Optional[str] = Field(default=None, min_length=10, max_length=4000)
    case_reference: Optional[str] = Field(default=None, min_length=3, max_length=64)
    investigation_purpose: Optional[str] = Field(default=None, min_length=10, max_length=1000)
    status: Optional[InvestigationStatus] = None

    @field_validator("case_title")
    @classmethod
    def validate_title(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 3:
            raise ValueError("Case title must be at least 3 characters.")
        return cleaned

    @field_validator("case_description")
    @classmethod
    def validate_description(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        if len(cleaned) < 10:
            raise ValueError("Case description must be at least 10 characters.")
        return cleaned

    @field_validator("case_reference")
    @classmethod
    def validate_reference(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip().upper()
        if not _CASE_REF_PATTERN.match(cleaned):
            raise ValueError(
                "Case reference must be 3-64 characters using letters, numbers, hyphens, or underscores."
            )
        return cleaned

    @field_validator("investigation_purpose")
    @classmethod
    def validate_purpose(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        return _validate_purpose_text(value)


class InvestigationMemberAddRequest(BaseModel):
    """Payload for assigning a user permission on an investigation."""

    model_config = ConfigDict(extra="forbid")

    user_id: int
    permission: MemberPermission = MemberPermission.VIEWER


class InvestigationMemberResponse(BaseModel):
    """Member entry exposed inside investigation details."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    user_id: int
    permission: str
    added_at: datetime
    user: UserPublic


class InvestigationResponse(BaseModel):
    """Full investigation case representation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    case_title: str
    case_description: str
    case_reference: str
    investigation_purpose: str
    status: str
    created_by: int
    creator: UserPublic
    created_at: datetime
    updated_at: datetime
    members: List[InvestigationMemberResponse] = []


class InvestigationListResponse(BaseModel):
    """Response envelope for investigation listings."""

    items: List[InvestigationResponse]
    total: int
