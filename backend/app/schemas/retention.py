from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict, Field


class RetentionPolicyResponse(BaseModel):
    """Active retention configuration and protection guarantees."""

    archived_case_days: int
    raw_osint_days: int
    revoked_tokens_days: int
    rate_limit_days: int
    evidence_and_integrity_protected: bool = True
    audit_logs_protected: bool = True
    protection_note: str


class RetentionActionRequest(BaseModel):
    """Parameters for dry-run preview or authorized ADMIN retention purge."""

    model_config = ConfigDict(extra="forbid")

    archived_case_days: Optional[int] = Field(default=None, ge=1, le=3650)
    raw_osint_days: Optional[int] = Field(default=None, ge=1, le=3650)
    revoked_tokens_days: Optional[int] = Field(default=None, ge=0, le=3650)
    rate_limit_days: Optional[int] = Field(default=None, ge=0, le=3650)
    purge_expired_tokens: bool = True
    purge_rate_limit_entries: bool = True
    purge_unlinked_raw_osint: bool = False
    delete_empty_archived_cases: bool = False
    confirm_purge: bool = False


class RetentionProtectedCaseSchema(BaseModel):
    """Archived case skipped from purge because it holds protected evidence or integrity records."""

    investigation_id: int
    case_reference: str
    evidence_count: int
    integrity_records_count: int
    reason: str


class RetentionPreviewResponse(BaseModel):
    """Dry-run counts of eligible operational vs protected forensic records."""

    dry_run: bool = True
    evaluated_at_utc: datetime
    cutoffs_utc: Dict[str, str]
    expired_revoked_tokens_eligible: int
    stale_rate_limit_entries_eligible: int
    unlinked_raw_osint_eligible: int
    empty_archived_cases_eligible: int
    protected_evidence_records_count: int
    protected_integrity_records_count: int
    protected_audit_logs_count: int
    skipped_protected_cases: List[RetentionProtectedCaseSchema] = []


class RetentionExecuteResponse(BaseModel):
    """Summary of an authorized administrative retention purge."""

    dry_run: bool = False
    executed_at_utc: datetime
    executed_by_user_id: int
    deleted_revoked_tokens: int
    deleted_rate_limit_entries: int
    deleted_unlinked_raw_osint: int
    deleted_empty_archived_cases: int
    skipped_protected_cases: List[RetentionProtectedCaseSchema] = []
    audit_log_id: Optional[int] = None
    storage_note: str
