from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel

TimelineCategory = Literal[
    "INVESTIGATION",
    "EVIDENCE",
    "OSINT",
    "CORRELATION",
    "ANALYST_ACTIVITY",
]


class TimelineActorOption(BaseModel):
    """Authorized actor present in the investigation timeline."""

    user_id: int
    display_name: str
    role: Optional[str] = None


class TimelineNavigationTarget(BaseModel):
    """Verified cross-module navigation link for an existing authorized record."""

    route: str
    label: str
    available: bool = True


class TimelineInvestigationBrief(BaseModel):
    """Investigation header metadata returned with timeline payloads."""

    id: int
    case_reference: str
    case_title: str
    status: str
    created_at: datetime
    updated_at: datetime


class TimelineSummaryResponse(BaseModel):
    """Aggregate summary counts and date bounds for the selected investigation."""

    total_events: int
    events_by_category: Dict[str, int]
    first_event_at_utc: Optional[datetime] = None
    latest_event_at_utc: Optional[datetime] = None
    available_categories: List[str] = []
    available_event_types: List[str] = []
    available_actors: List[TimelineActorOption] = []


class TimelineEventItem(BaseModel):
    """Normalized chronological timeline event backed by persisted database records."""

    event_id: str
    event_type: str
    category: TimelineCategory
    investigation_id: int
    timestamp_utc: datetime
    actor_id: Optional[int] = None
    actor_name: Optional[str] = None
    title: str
    description: str
    status: Optional[str] = None
    source_table: str
    original_record_id: str
    reference_label: Optional[str] = None
    related_evidence_ids: List[int] = []
    related_correlation_id: Optional[int] = None
    related_report_id: Optional[int] = None
    confidence_label: Optional[str] = None
    source_references: List[str] = []
    navigation: Optional[TimelineNavigationTarget] = None
    metadata: Dict[str, Any] = {}


class TimelineListResponse(BaseModel):
    """Paginated investigation timeline with summary statistics."""

    investigation: TimelineInvestigationBrief
    summary: TimelineSummaryResponse
    items: List[TimelineEventItem]
    total: int
    page: int
    page_size: int


class TimelineEventDetailResponse(BaseModel):
    """Detailed timeline event payload sourced from the original authorized record."""

    investigation: TimelineInvestigationBrief
    event: TimelineEventItem
