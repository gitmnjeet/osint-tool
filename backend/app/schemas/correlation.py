from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.models.enums import (
    ConfidenceLevel,
    ConflictStatus,
    CorrelationReviewStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
    SourceReliabilityCategory,
)
from app.schemas.auth import UserPublic
from app.schemas.evidence import EvidenceRecordResponse


class CorrelationRunRequest(BaseModel):
    """Optional parameters when running correlation over an investigation."""

    model_config = ConfigDict(extra="forbid")

    evidence_ids: Optional[List[int]] = None


class CorrelationRunResponse(BaseModel):
    """Summary of an executed correlation run."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    initiated_by: int
    initiator: Optional[UserPublic] = None
    status: str
    evidence_count: int
    relationships_found: int
    warnings_found: int
    summary: str
    created_at: datetime


class CorrelationWarningResponse(BaseModel):
    """False-link or data-quality warning raised by correlation analysis."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    run_id: int
    investigation_id: int
    relationship_id: Optional[int] = None
    warning_type: str
    severity: str
    reason: str
    affected_evidence_ids: List[int] = []
    recommended_review: str
    status: str
    created_at: datetime


class CorrelationReviewHistoryResponse(BaseModel):
    """Immutable analyst decision record for governance auditability."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    relationship_id: int
    investigation_id: int
    reviewer_id: int
    reviewer: Optional[UserPublic] = None
    previous_review_status: CorrelationReviewStatus
    new_review_status: CorrelationReviewStatus
    previous_confidence_label: EvidenceConfidenceLabel
    new_confidence_label: EvidenceConfidenceLabel
    calculated_confidence_label: EvidenceConfidenceLabel
    reason: str
    supporting_evidence_ids: List[int] = []
    reviewed_at_utc: datetime


class ConflictItemSchema(BaseModel):
    """Structured conflict detected across supporting evidence observations."""

    conflict_type: str
    severity: str
    reason: str
    affected_evidence_ids: List[int] = []
    recommended_review: str


class CorrelationRelationshipResponse(BaseModel):
    """Rule-based correlation relationship between investigation evidence records."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    run_id: int
    investigation_id: int
    rule_id: str
    rule_name: str
    source_evidence_ids: List[int] = []
    target_evidence_ids: List[int] = []
    source_indicator: str
    target_indicator: str
    matching_attributes: Dict[str, Any] = {}
    source_references: List[str] = []
    collection_timestamps: List[str] = []
    confidence: ConfidenceLevel
    confidence_label: EvidenceConfidenceLabel = EvidenceConfidenceLabel.UNVERIFIED_LEAD
    effective_confidence_label: EvidenceConfidenceLabel = (
        EvidenceConfidenceLabel.UNVERIFIED_LEAD
    )
    confidence_explanation: List[str] = []
    source_reliability_category: str = SourceReliabilityCategory.UNCLASSIFIED.value
    freshness_status: FreshnessStatus = FreshnessStatus.UNKNOWN
    corroboration_count: int = 0
    conflict_status: ConflictStatus = ConflictStatus.NO_CONFLICT
    evaluated_at_utc: Optional[datetime] = None
    score_components: Dict[str, Any] = {}
    explanation: str
    limitations: str
    review_status: CorrelationReviewStatus
    reviewed_by: Optional[int] = None
    reviewer: Optional[UserPublic] = None
    review_notes: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    created_at: datetime
    updated_at: datetime
    warnings: List[CorrelationWarningResponse] = []


class CorrelationDetailResponse(CorrelationRelationshipResponse):
    """Detailed correlation view hydrated with evidence, conflicts, and review history."""

    supporting_evidence: List[EvidenceRecordResponse] = []
    review_history: List[CorrelationReviewHistoryResponse] = []
    conflicts: List[ConflictItemSchema] = []
    source_reliability_details: List[Dict[str, Any]] = []
    freshness_details: List[Dict[str, Any]] = []


class CorrelationSummaryCounts(BaseModel):
    """Aggregate relationship & warning counts for an investigation."""

    total_relationships: int
    high_confidence: int
    medium_confidence: int
    low_confidence: int
    insufficient_data: int
    verified_count: int = 0
    matching_indicator_count: int = 0
    unverified_lead_count: int = 0
    conflict_count: int = 0
    stale_count: int = 0
    total_warnings: int


class CorrelationListResponse(BaseModel):
    """Paginated correlation relationships with summary metrics and latest run."""

    items: List[CorrelationRelationshipResponse]
    total: int
    page: int
    page_size: int
    summary: CorrelationSummaryCounts
    latest_run: Optional[CorrelationRunResponse] = None


class CorrelationWarningsListResponse(BaseModel):
    """List of false-link warnings for an investigation."""

    items: List[CorrelationWarningResponse]
    total: int


class CorrelationConflictsResponse(BaseModel):
    """Detected conflicts for a specific correlation relationship."""

    relationship_id: int
    investigation_id: int
    conflict_status: ConflictStatus
    items: List[ConflictItemSchema]
    total: int


class CorrelationReviewHistoryListResponse(BaseModel):
    """Immutable analyst decision history for a relationship."""

    relationship_id: int
    investigation_id: int
    items: List[CorrelationReviewHistoryResponse]
    total: int


class SourceReliabilityPolicyResponse(BaseModel):
    """Configurable source reliability and freshness policy descriptors."""

    investigation_id: int
    observed_sources: List[Dict[str, Any]] = []
    sources: List[Dict[str, Any]] = []
    freshness_policies: List[Dict[str, Any]] = []


class CorrelationReviewRequest(BaseModel):
    """Analyst review update for a correlation relationship (reason validated in service)."""

    model_config = ConfigDict(extra="forbid")

    review_status: CorrelationReviewStatus
    review_notes: Optional[str] = Field(default=None, max_length=2000)

    @field_validator("review_notes")
    @classmethod
    def clean_notes(cls, value: Optional[str]) -> Optional[str]:
        if value is None:
            return None
        cleaned = value.strip()
        return cleaned or None
