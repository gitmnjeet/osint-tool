from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import CheckpointComparisonStatus, IntegrityStatus
from app.schemas.auth import UserPublic


class EvidenceCreateRequest(BaseModel):
    """Create a tamper-evident ledger record from an existing OSINT connector result."""

    model_config = ConfigDict(extra="forbid")

    osint_result_id: int = Field(ge=1)
    allow_failed_lookup: bool = False


class EvidenceRecordResponse(BaseModel):
    """Tamper-evident evidence record returned by the API."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    osint_result_id: Optional[int] = None
    raw_response_id: Optional[int] = None
    raw_response_sha256: Optional[str] = None
    has_raw_response: bool = False
    raw_response_format: Optional[str] = None
    record_category: str = "OBSERVATION"
    lookup_status: str = "SUCCESS"
    evidence_type: str
    source_name: str
    source_reference: str
    original_indicator: str
    normalized_data: Dict[str, Any] = {}
    collected_at_utc: datetime
    created_by: int
    collector: Optional[UserPublic] = None
    content_hash: str
    previous_chain_hash: str
    chain_hash: str
    integrity_status: IntegrityStatus = IntegrityStatus.INTACT
    created_at: datetime


class EvidenceListResponse(BaseModel):
    """Paginated evidence ledger list with latest verification summary."""

    items: List[EvidenceRecordResponse]
    total: int
    page: int
    page_size: int
    latest_verification: Optional["IntegrityVerificationResponse"] = None
    distinct_sources: List[str] = []
    status_counts: Dict[str, int] = {}


class EvidenceLookupAttemptItem(BaseModel):
    """Historical OSINT lookup attempt linked to its preserved raw response and evidence status."""

    osint_result_id: int
    lookup_id: int
    investigation_id: Optional[int] = None
    identifier_type: str
    indicator: str
    source_name: str
    lookup_status: str
    collected_at_utc: datetime
    source_reference: str
    error_message: Optional[str] = None
    has_raw_response: bool = False
    raw_response_sha256: Optional[str] = None
    raw_response_format: Optional[str] = None
    evidence_record_id: Optional[int] = None


class EvidenceLookupAttemptListResponse(BaseModel):
    """Paginated OSINT lookup attempt history for an investigation."""

    items: List[EvidenceLookupAttemptItem]
    total: int
    page: int
    page_size: int


class CheckpointCreateRequest(BaseModel):
    """Create a canonical external integrity checkpoint from the current chain tip."""

    model_config = ConfigDict(extra="forbid")

    external_reference: Optional[str] = Field(default=None, max_length=1024)
    notes: Optional[str] = Field(default=None, max_length=2000)


class CheckpointAcknowledgeRequest(BaseModel):
    """Record external storage acknowledgement without modifying the immutable checkpoint payload."""

    model_config = ConfigDict(extra="forbid")

    external_reference: str = Field(min_length=3, max_length=1024)
    notes: Optional[str] = Field(default=None, max_length=2000)


class CheckpointVerifyRequest(BaseModel):
    """Import and compare a previously exported checkpoint JSON against the current ledger chain."""

    model_config = ConfigDict(extra="forbid")

    checkpoint_format_version: Optional[str] = Field(default="1.0", max_length=32)
    checkpoint_payload: Dict[str, Any]
    checkpoint_hash: str = Field(min_length=64, max_length=64)


class EvidenceCheckpointResponse(BaseModel):
    """Persisted integrity checkpoint snapshot metadata."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    checkpoint_uid: str
    checkpoint_format_version: str
    chain_tip_evidence_id: Optional[int] = None
    evidence_count: int
    final_chain_hash: str
    checkpoint_payload: Dict[str, Any]
    checkpoint_hash: str
    external_reference: Optional[str] = None
    acknowledged_externally: bool = False
    acknowledged_at_utc: Optional[datetime] = None
    notes: Optional[str] = None
    last_compared_at_utc: Optional[datetime] = None
    last_compared_status: Optional[CheckpointComparisonStatus] = None
    created_by: int
    creator: Optional[UserPublic] = None
    created_at_utc: datetime


class EvidenceCheckpointListResponse(BaseModel):
    """Paginated checkpoint history for an investigation."""

    items: List[EvidenceCheckpointResponse]
    total: int
    page: int
    page_size: int
    current_final_chain_hash: str
    current_evidence_count: int
    current_chain_status: IntegrityStatus


class CheckpointVerificationResultResponse(BaseModel):
    """Comparison result between an imported checkpoint and the active investigation ledger."""

    investigation_id: int
    comparison_status: CheckpointComparisonStatus
    checkpoint_payload_valid: bool
    checkpoint_file_intact: bool
    chain_intact: bool
    imported_checkpoint_hash: str
    computed_checkpoint_hash: str
    imported_final_chain_hash: Optional[str] = None
    current_final_chain_hash: str
    imported_evidence_count: Optional[int] = None
    current_evidence_count: int
    summary: str
    honest_limitation: str
    verified_at_utc: datetime


class IntegrityVerificationResponse(BaseModel):
    """Result of verifying the SHA-256 hash chain for an investigation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    verified_by: int
    verifier: Optional[UserPublic] = None
    verification_status: IntegrityStatus
    first_failed_evidence_id: Optional[int] = None
    verification_summary: str
    verified_at_utc: datetime
    total_records_checked: Optional[int] = None


class VerificationHistoryResponse(BaseModel):
    """Historical verification runs for an investigation."""

    items: List[IntegrityVerificationResponse]
    total: int


EvidenceListResponse.model_rebuild()
