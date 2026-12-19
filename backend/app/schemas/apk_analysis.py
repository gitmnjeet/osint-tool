from datetime import datetime
from typing import Any, Dict, List, Literal, Optional

from pydantic import BaseModel, ConfigDict, model_validator

from app.schemas.auth import UserPublic


class APKPermissionFindingResponse(BaseModel):
    """Explainable static finding for a declared Android permission."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    apk_analysis_id: int
    investigation_id: int
    permission_name: str
    category: str
    severity: str
    rationale: str
    limitation: str
    created_at: datetime


class APKExtractedIndicatorResponse(BaseModel):
    """Normalized, deduplicated technical indicator extracted statically from an APK."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    apk_analysis_id: int
    investigation_id: int
    indicator_type: str
    original_value: str
    normalized_value: str
    validation_status: str
    source_location: str
    context_note: Optional[str] = None
    evidence_record_id: Optional[int] = None
    created_at: datetime


class APKAnalysisSummaryResponse(BaseModel):
    """Summary item for listing APK static analyses within an investigation."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    uploaded_by: int
    uploader: Optional[UserPublic] = None
    original_filename: str
    file_size_bytes: int
    sha256_hash: str
    validation_status: str
    package_name: Optional[str] = None
    version_name: Optional[str] = None
    version_code: Optional[str] = None
    min_sdk: Optional[str] = None
    target_sdk: Optional[str] = None
    declared_permissions_count: int = 0
    permission_findings_count: int = 0
    extracted_indicators_count: int = 0
    evidence_record_id: Optional[int] = None
    analysis_summary: str
    created_at: datetime


class APKAnalysisDetailResponse(BaseModel):
    """Complete static APK metadata, findings, and extracted indicators."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    uploaded_by: int
    uploader: Optional[UserPublic] = None
    original_filename: str
    file_size_bytes: int
    sha256_hash: str
    validation_status: str
    package_name: Optional[str] = None
    version_name: Optional[str] = None
    version_code: Optional[str] = None
    min_sdk: Optional[str] = None
    target_sdk: Optional[str] = None
    declared_permissions: List[str] = []
    activities: List[str] = []
    services: List[str] = []
    receivers: List[str] = []
    providers: List[str] = []
    manifest_metadata: Dict[str, Any] = {}
    signing_certificates: List[Dict[str, Any]] = []
    analysis_summary: str
    evidence_record_id: Optional[int] = None
    created_at: datetime
    permission_findings: List[APKPermissionFindingResponse] = []
    extracted_indicators: List[APKExtractedIndicatorResponse] = []


class APKAnalysisListResponse(BaseModel):
    """Paginated list of APK static analyses in an investigation."""

    items: List[APKAnalysisSummaryResponse]
    total: int
    page: int
    page_size: int


class APKExtractedIndicatorsListResponse(BaseModel):
    """Filtered list of extracted technical indicators for an APK analysis."""

    items: List[APKExtractedIndicatorResponse]
    total: int


class APKEvidenceSaveRequest(BaseModel):
    """Request to preserve static APK metadata or an extracted indicator in the Evidence Ledger."""

    model_config = ConfigDict(extra="forbid")

    target: Literal["METADATA", "INDICATOR"] = "INDICATOR"
    indicator_id: Optional[int] = None

    @model_validator(mode="after")
    def validate_target_fields(self):
        if self.target == "INDICATOR" and self.indicator_id is None:
            raise ValueError("indicator_id is required when target is 'INDICATOR'.")
        return self
