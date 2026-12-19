from datetime import datetime
from typing import List

from pydantic import BaseModel


class DashboardSummarySchema(BaseModel):
    """Database-backed investigation and intelligence KPI counts."""

    total_investigations: int
    active_investigations: int
    in_review_investigations: int
    completed_investigations: int
    archived_investigations: int
    total_evidence_records: int
    total_identifiers_analyzed: int
    total_correlations: int
    total_reports: int


class DashboardActivityPointSchema(BaseModel):
    """Daily UTC activity counts across permitted investigations."""

    date_utc: str
    label: str
    investigations_opened: int
    evidence_added: int
    correlations_found: int


class DashboardBreakdownItemSchema(BaseModel):
    """Grouped count item for chart breakdown panels."""

    key: str
    name: str
    value: int
    color: str


class DashboardRecentInvestigationSchema(BaseModel):
    """Summary row for a recently updated permitted investigation."""

    id: int
    case_reference: str
    case_title: str
    status: str
    updated_at: datetime
    created_at: datetime
    evidence_count: int
    identifier_count: int
    correlation_count: int


class DashboardRecentActivitySchema(BaseModel):
    """Recent database-backed investigation activity entry."""

    event_type: str
    title: str
    investigation_id: int
    case_reference: str
    timestamp_utc: datetime


class DashboardOverviewResponse(BaseModel):
    """Permission-scoped live overview dashboard payload."""

    user_role: str
    generated_at_utc: datetime
    summary: DashboardSummarySchema
    activity_series: List[DashboardActivityPointSchema]
    confidence_distribution: List[DashboardBreakdownItemSchema]
    confidence_label_distribution: List[DashboardBreakdownItemSchema] = []
    status_distribution: List[DashboardBreakdownItemSchema]
    recent_investigations: List[DashboardRecentInvestigationSchema]
    recent_activity: List[DashboardRecentActivitySchema]
