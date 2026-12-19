from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import IdentifierType, ValidationStatus
from app.schemas.auth import UserPublic


class IdentifierDetectRequest(BaseModel):
    """Input payload for automatic identifier type detection."""

    model_config = ConfigDict(extra="forbid")

    value: str = Field(min_length=1, max_length=2048)

    @field_validator("value")
    @classmethod
    def ensure_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Identifier value cannot be blank.")
        return value


class IdentifierDetectResponse(BaseModel):
    """Structured response for identifier type detection."""

    original_value: str
    detected_type: Optional[IdentifierType] = None
    is_ambiguous: bool
    candidate_types: List[IdentifierType] = []
    validation_status: ValidationStatus
    message: str


class IdentifierValidateRequest(BaseModel):
    """Input payload for validating, normalizing, and optionally saving an identifier."""

    model_config = ConfigDict(extra="forbid")

    value: str = Field(min_length=1, max_length=2048)
    identifier_type: Optional[IdentifierType] = None
    default_region: Optional[str] = Field(default=None, min_length=2, max_length=2)
    investigation_id: Optional[int] = Field(default=None, ge=1)
    save_to_investigation: bool = False

    @field_validator("value")
    @classmethod
    def ensure_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Identifier value cannot be blank.")
        return value

    @field_validator("default_region")
    @classmethod
    def normalize_region(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip().upper()
        if len(cleaned) != 2 or not cleaned.isalpha():
            raise ValueError("Region code must be a 2-letter ISO country code (e.g. US, IN, GB).")
        return cleaned


class IdentifierValidationResponse(BaseModel):
    """Structured identifier validation and normalization result."""

    original_value: str
    normalized_value: Optional[str] = None
    detected_type: Optional[IdentifierType] = None
    validation_status: ValidationStatus
    validation_message: str
    classification: str
    metadata: Dict[str, Any] = {}
    created_at: datetime
    saved_record_id: Optional[int] = None
    investigation_id: Optional[int] = None


class SupportedIdentifierTypeInfo(BaseModel):
    """Descriptor for each supported identifier type."""

    type: IdentifierType
    label: str
    description: str
    example: str


class SupportedTypesResponse(BaseModel):
    """List of supported identifier types."""

    items: List[SupportedIdentifierTypeInfo]


class InvestigationIdentifierResponse(BaseModel):
    """Stored identifier record associated with an investigation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    identifier_type: IdentifierType
    original_value: str
    normalized_value: str
    validation_status: ValidationStatus
    validation_message: str
    classification: str
    metadata: Dict[str, Any] = Field(default_factory=dict, validation_alias="details")
    added_by: int
    added_by_user: Optional[UserPublic] = None
    created_at: datetime


class InvestigationIdentifierListResponse(BaseModel):
    """List wrapper for identifiers associated with an investigation."""

    items: List[InvestigationIdentifierResponse]
    total: int
