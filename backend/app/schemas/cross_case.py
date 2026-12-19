from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel

from app.models.enums import (
    ConflictStatus,
    CorrelationReviewStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
    SourceReliabilityCategory,
)


class CrossCaseSummaryResponse(BaseModel):
    """Summary KPIs scoped strictly to investigations accessible by current user."""

    accessible_investigations_count: int
    shared_indicators_count: int
    cross_case_relationships_count: int
    needs_review_count: int
    by_indicator_type: Dict[str, int] = {}
    by_confidence_label: Dict[str, int] = {}


class CrossCaseEvidenceRefSchema(BaseModel):
    """Traceable supporting evidence or identifier reference inside an accessible case."""

    record_kind: str  # EVIDENCE | IDENTIFIER
    record_id: int
    investigation_id: int
    case_reference: str
    case_title: str
    link_origin: str  # DIRECT_EVIDENCE | DIRECT_IDENTIFIER | EXTRACTED_TELEMETRY
    source_name: str
    source_reference: Optional[str] = None
    lookup_status: Optional[str] = None
    collected_at_utc: datetime
    content_hash: Optional[str] = None
    chain_hash: Optional[str] = None


class CrossCaseWarningSchema(BaseModel):
    """Explainable false-link, freshness, or non-attribution warning."""

    warning_type: str
    severity: str  # HIGH | MEDIUM | LOW
    reason: str
    recommended_review: str


class CrossCaseReviewDecisionSchema(BaseModel):
    """Existing analyst correlation review decision within accessible cases."""

    correlation_id: int
    investigation_id: int
    case_reference: str
    rule_name: str
    review_status: CorrelationReviewStatus
    effective_confidence_label: EvidenceConfidenceLabel
    review_notes: Optional[str] = None
    reviewed_at: Optional[datetime] = None


class CrossCaseInvestigationBriefSchema(BaseModel):
    """Accessible investigation summary participating in a cross-case match."""

    investigation_id: int
    case_reference: str
    case_title: str
    status: str
    link_origins: List[str] = []
    evidence_count: int = 0
    identifier_count: int = 0
    first_seen_utc: datetime
    last_seen_utc: datetime


class CrossCaseSharedIndicatorItem(BaseModel):
    """Aggregated cross-case technical indicator overlap row."""

    match_key: str
    indicator_type: str
    normalized_value: str
    display_value: str
    investigation_count: int
    investigations: List[CrossCaseInvestigationBriefSchema] = []
    confidence_label: EvidenceConfidenceLabel
    supporting_evidence_count: int
    independent_provider_count: int
    underlying_providers: List[str] = []
    source_reliability_category: SourceReliabilityCategory
    freshness_status: FreshnessStatus
    conflict_status: ConflictStatus
    review_status: CorrelationReviewStatus
    warning_count: int = 0
    has_false_link_warning: bool = False
    first_seen_utc: datetime
    last_seen_utc: datetime
    confidence_explanation: List[str] = []


class CrossCaseSharedIndicatorListResponse(BaseModel):
    """Paginated cross-case indicator matches with summary counts."""

    items: List[CrossCaseSharedIndicatorItem]
    total: int
    page: int
    page_size: int
    summary: CrossCaseSummaryResponse


class CrossCaseIndicatorDetailResponse(BaseModel):
    """Full cross-case match detail drawer payload scoped to accessible cases."""

    match_key: str
    indicator_type: str
    normalized_value: str
    display_value: str
    investigation_count: int
    confidence_label: EvidenceConfidenceLabel
    supporting_evidence_count: int
    independent_provider_count: int
    underlying_providers: List[str] = []
    source_reliability_category: SourceReliabilityCategory
    source_reliability_details: List[Dict[str, Any]] = []
    freshness_status: FreshnessStatus
    freshness_details: List[Dict[str, Any]] = []
    conflict_status: ConflictStatus
    conflicts: List[Dict[str, Any]] = []
    warnings: List[CrossCaseWarningSchema] = []
    confidence_explanation: List[str] = []
    investigations: List[CrossCaseInvestigationBriefSchema] = []
    supporting_evidence: List[CrossCaseEvidenceRefSchema] = []
    analyst_review_decisions: List[CrossCaseReviewDecisionSchema] = []
    review_status: CorrelationReviewStatus
    first_seen_utc: datetime
    last_seen_utc: datetime
    ethical_limitation_note: str


class CrossCaseGraphNodeSchema(BaseModel):
    """Investigation or shared indicator node for Cross-Case React Flow visualization."""

    id: str
    node_kind: str  # INVESTIGATION | INDICATOR
    label: str
    subtitle: str
    investigation_id: Optional[int] = None
    case_reference: Optional[str] = None
    indicator_type: Optional[str] = None
    normalized_value: Optional[str] = None
    confidence_label: Optional[EvidenceConfidenceLabel] = None
    warning_count: int = 0
    investigation_count: Optional[int] = None
    supporting_evidence_count: int = 0
    position_x: float
    position_y: float


class CrossCaseGraphEdgeSchema(BaseModel):
    """Deduplicated relationship connecting an investigation to a shared indicator."""

    id: str
    source: str
    target: str
    investigation_id: int
    case_reference: str
    indicator_type: str
    normalized_value: str
    link_kind: str  # DIRECT_EVIDENCE | DIRECT_IDENTIFIER | EXTRACTED_TELEMETRY
    link_label: str
    confidence_label: EvidenceConfidenceLabel
    review_status: CorrelationReviewStatus
    supporting_evidence_count: int
    has_warning: bool = False
    warning_count: int = 0


class CrossCaseGraphResponse(BaseModel):
    """Graph payload connecting accessible investigations via shared indicators."""

    nodes: List[CrossCaseGraphNodeSchema]
    edges: List[CrossCaseGraphEdgeSchema]
    summary: CrossCaseSummaryResponse
