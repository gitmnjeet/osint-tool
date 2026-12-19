from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import IdentifierType, OsintLookupStatus
from app.schemas.auth import UserPublic


class OsintSourceDescriptor(BaseModel):
    """Metadata describing a registered passive OSINT source."""

    source_name: str
    display_name: str
    description: str
    supported_types: List[IdentifierType]
    requires_api_key: bool
    configured: bool
    usage_note: str


class OsintSourcesResponse(BaseModel):
    """List of available passive OSINT connectors."""

    items: List[OsintSourceDescriptor]


class OsintLookupRequest(BaseModel):
    """Request payload for running a passive multi-source OSINT lookup."""

    model_config = ConfigDict(extra="forbid")

    value: str = Field(min_length=1, max_length=2048)
    identifier_type: Optional[IdentifierType] = None
    sources: Optional[List[str]] = None
    investigation_id: Optional[int] = Field(default=None, ge=1)
    save_to_investigation: bool = False
    force_refresh: bool = False

    @field_validator("value")
    @classmethod
    def ensure_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Indicator value cannot be blank.")
        return value

    @field_validator("sources")
    @classmethod
    def normalize_sources(cls, value: Optional[List[str]]) -> Optional[List[str]]:
        if value is None:
            return None
        cleaned = [s.strip().lower() for s in value if s and s.strip()]
        return list(dict.fromkeys(cleaned))


class OsintRawResponseSchema(BaseModel):
    """Sanitized, size-bounded original upstream OSINT response preserved separately."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    osint_result_id: int
    lookup_id: int
    investigation_id: Optional[int] = None
    case_reference: Optional[str] = None
    provider_name: str
    connector_name: str
    lookup_type: str
    lookup_status: OsintLookupStatus
    lookup_timestamp_utc: datetime
    response_format: str
    content_type: Optional[str] = None
    http_status_code: Optional[int] = None
    raw_body: str
    response_sha256: str
    original_byte_size: int
    stored_byte_size: int
    is_truncated: bool
    request_metadata: Dict[str, Any] = {}
    created_at: datetime


class OsintConnectorResultSchema(BaseModel):
    """Normalized per-source connector result matching Phase 5 & Phase 6 Evidence preparation."""

    model_config = ConfigDict(from_attributes=True)

    id: Optional[int] = None
    source_name: str
    indicator: str
    lookup_status: OsintLookupStatus
    collected_at_utc: datetime
    source_reference: str
    normalized_data: Dict[str, Any] = {}
    error_message: Optional[str] = None
    has_raw_response: bool = False
    raw_response_sha256: Optional[str] = None
    response_format: Optional[str] = None


class OsintLookupResponse(BaseModel):
    """Full response returned for an OSINT lookup job."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: Optional[int] = None
    identifier_type: IdentifierType
    original_value: str
    normalized_value: str
    requested_sources: List[str] = []
    saved_to_investigation: bool
    deduplicated: bool = False
    initiated_by: int
    initiator: Optional[UserPublic] = None
    created_at: datetime
    results: List[OsintConnectorResultSchema] = []


class OsintLookupListResponse(BaseModel):
    """List wrapper for saved OSINT lookups in an investigation."""

    items: List[OsintLookupResponse]
    total: int
