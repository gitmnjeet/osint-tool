from datetime import datetime
from typing import Dict, List, Optional

from pydantic import BaseModel

from app.models.enums import (
    ConfidenceLevel,
    ConflictStatus,
    CorrelationReviewStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
)
from app.schemas.correlation import CorrelationWarningResponse


class GraphPositionSchema(BaseModel):
    """Canvas coordinates for deterministic initial node placement."""

    x: float
    y: float


class GraphNodeSchema(BaseModel):
    """Aggregated indicator or technical artifact node traced to investigation evidence."""

    id: str
    node_type: str
    indicator_value: str
    normalized_value: str
    confidence: Optional[ConfidenceLevel] = None
    evidence_count: int
    evidence_ids: List[int] = []
    primary_evidence_id: Optional[int] = None
    source_names: List[str] = []
    warning_count: int = 0
    max_warning_severity: Optional[str] = None
    warning_types: List[str] = []
    related_node_ids: List[str] = []
    position: GraphPositionSchema


class GraphEdgeSchema(BaseModel):
    """Traceable relationship edge derived directly from a CorrelationRelationship record."""

    id: str
    correlation_id: int
    source: str
    target: str
    rule_id: str
    rule_name: str
    edge_type: str
    edge_label: str
    confidence: ConfidenceLevel
    confidence_label: EvidenceConfidenceLabel = EvidenceConfidenceLabel.UNVERIFIED_LEAD
    effective_confidence_label: EvidenceConfidenceLabel = (
        EvidenceConfidenceLabel.UNVERIFIED_LEAD
    )
    confidence_explanation: List[str] = []
    source_reliability_category: Optional[str] = None
    freshness_status: FreshnessStatus = FreshnessStatus.UNKNOWN
    corroboration_count: int = 0
    conflict_status: ConflictStatus = ConflictStatus.NO_CONFLICT
    supporting_evidence_ids: List[int] = []
    supporting_evidence_count: int
    review_status: CorrelationReviewStatus
    review_notes: Optional[str] = None
    reviewed_at: Optional[datetime] = None
    has_warning: bool = False
    warning_count: int = 0
    max_warning_severity: Optional[str] = None
    warnings: List[CorrelationWarningResponse] = []
    limitations: str


class GraphSummarySchema(BaseModel):
    """Aggregate counts and safety metrics for the rendered investigation graph."""

    total_nodes: int
    filtered_nodes: int
    total_edges: int
    filtered_edges: int
    warning_count: int
    missing_evidence_references: int = 0
    node_type_counts: Dict[str, int] = {}
    confidence_counts: Dict[str, int] = {}
    edge_type_counts: Dict[str, int] = {}


class InvestigationGraphResponse(BaseModel):
    """Investigation-scoped interactive graph payload with RBAC and pagination."""

    investigation_id: int
    nodes: List[GraphNodeSchema] = []
    edges: List[GraphEdgeSchema] = []
    warnings: List[CorrelationWarningResponse] = []
    summary: GraphSummarySchema
    page: int
    page_size: int
    total_edges_unfiltered: int
    truncated: bool = False
