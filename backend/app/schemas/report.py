from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.auth import UserPublic


class ReportCreateRequest(BaseModel):
    """Request payload to compile and persist a new investigation report."""

    model_config = ConfigDict(extra="forbid")

    title: Optional[str] = Field(default=None, max_length=255)
    status: Literal["DRAFT", "FINALIZED"] = "DRAFT"
    analyst_notes: str = Field(default="", max_length=10000)


class ReportUpdateRequest(BaseModel):
    """Request payload to update analyst notes, title, or publication status."""

    model_config = ConfigDict(extra="forbid")

    title: Optional[str] = Field(default=None, min_length=2, max_length=255)
    status: Optional[Literal["DRAFT", "FINALIZED", "ARCHIVED"]] = None
    analyst_notes: Optional[str] = Field(default=None, max_length=10000)


class ReportSummaryResponse(BaseModel):
    """Summary metadata for listing generated investigation reports."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    case_reference: Optional[str] = None
    case_title: Optional[str] = None
    created_by: int
    creator: Optional[UserPublic] = None
    title: str
    status: str
    evidence_count: int = 0
    correlations_count: int = 0
    integrity_status: str = "UNKNOWN"
    generated_at_utc: datetime
    updated_at: datetime


class ReportDetailResponse(BaseModel):
    """Complete 9-section persisted investigation report snapshot."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    created_by: int
    creator: Optional[UserPublic] = None
    title: str
    status: str
    analyst_notes: str
    report_data: Dict[str, Any] = {}
    generated_at_utc: datetime
    updated_at: datetime


class ReportListResponse(BaseModel):
    """Paginated investigation reports listing."""

    items: List[ReportSummaryResponse]
    total: int
    page: int
    page_size: int
