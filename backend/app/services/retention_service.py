from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List

from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.exceptions import AppException
from app.models.audit_log import AuditLog
from app.models.enums import InvestigationStatus
from app.models.evidence import (
    EvidenceCheckpoint,
    EvidenceRecord,
    IntegrityVerificationRecord,
)
from app.models.investigation import Investigation
from app.models.osint_lookup import OsintRawResponse
from app.models.security import RateLimitEntry, RevokedToken
from app.models.user import User
from app.schemas.retention import (
    RetentionActionRequest,
    RetentionExecuteResponse,
    RetentionPolicyResponse,
    RetentionPreviewResponse,
    RetentionProtectedCaseSchema,
)
from app.services.audit_service import record_audit_event


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def get_retention_policy() -> RetentionPolicyResponse:
    """Return active configurable retention windows and forensic preservation policy."""
    settings = get_settings()
    return RetentionPolicyResponse(
        archived_case_days=settings.retention_archived_case_days,
        raw_osint_days=settings.retention_raw_osint_days,
        revoked_tokens_days=settings.retention_revoked_tokens_days,
        rate_limit_days=settings.retention_rate_limit_days,
        evidence_and_integrity_protected=True,
        audit_logs_protected=True,
        protection_note=(
            "Active investigations, Evidence Ledger records, Integrity Verification records, "
            "Evidence Checkpoints, and Audit Logs are strictly protected from retention purges. "
            "Purge operations only remove expired operational records and explicitly empty ARCHIVED cases."
        ),
    )


def _evaluate_candidates(
    db: Session, payload: RetentionActionRequest
) -> Dict[str, Any]:
    settings = get_settings()
    now = _utc_now()

    archived_days = payload.archived_case_days or settings.retention_archived_case_days
    raw_days = payload.raw_osint_days or settings.retention_raw_osint_days
    tok_days = (
        payload.revoked_tokens_days
        if payload.revoked_tokens_days is not None
        else settings.retention_revoked_tokens_days
    )
    rl_days = (
        payload.rate_limit_days
        if payload.rate_limit_days is not None
        else settings.retention_rate_limit_days
    )

    token_cutoff = now - timedelta(days=tok_days)
    rl_cutoff = now - timedelta(days=rl_days)
    raw_cutoff = now - timedelta(days=raw_days)
    case_cutoff = now - timedelta(days=archived_days)

    token_ids: List[int] = []
    if payload.purge_expired_tokens:
        token_ids = list(
            db.scalars(
                select(RevokedToken.id).where(RevokedToken.expires_at < token_cutoff)
            ).all()
        )

    rl_ids: List[int] = []
    if payload.purge_rate_limit_entries:
        rl_ids = list(
            db.scalars(
                select(RateLimitEntry.id).where(RateLimitEntry.created_at < rl_cutoff)
            ).all()
        )

    # Protect any raw response linked to an EvidenceRecord or an ACTIVE/IN_REVIEW case
    referenced_raw_ids = set(
        db.scalars(
            select(EvidenceRecord.raw_response_id).where(
                EvidenceRecord.raw_response_id.is_not(None)
            )
        ).all()
    )
    active_case_ids = set(
        db.scalars(
            select(Investigation.id).where(
                Investigation.status != InvestigationStatus.ARCHIVED.value
            )
        ).all()
    )

    raw_ids: List[int] = []
    if payload.purge_unlinked_raw_osint:
        candidates = db.scalars(
            select(OsintRawResponse).where(OsintRawResponse.created_at < raw_cutoff)
        ).all()
        for rr in candidates:
            if rr.id in referenced_raw_ids:
                continue
            if rr.investigation_id is not None and rr.investigation_id in active_case_ids:
                continue
            raw_ids.append(rr.id)

    empty_archived_ids: List[int] = []
    skipped_protected: List[RetentionProtectedCaseSchema] = []
    if payload.delete_empty_archived_cases:
        archived_cases = db.scalars(
            select(Investigation).where(
                Investigation.status == InvestigationStatus.ARCHIVED.value,
                Investigation.updated_at < case_cutoff,
            )
        ).all()
        for inv in archived_cases:
            ev_count = (
                db.scalar(
                    select(func.count(EvidenceRecord.id)).where(
                        EvidenceRecord.investigation_id == inv.id
                    )
                )
                or 0
            )
            int_count = (
                (
                    db.scalar(
                        select(func.count(IntegrityVerificationRecord.id)).where(
                            IntegrityVerificationRecord.investigation_id == inv.id
                        )
                    )
                    or 0
                )
                + (
                    db.scalar(
                        select(func.count(EvidenceCheckpoint.id)).where(
                            EvidenceCheckpoint.investigation_id == inv.id
                        )
                    )
                    or 0
                )
            )
            if ev_count > 0 or int_count > 0:
                skipped_protected.append(
                    RetentionProtectedCaseSchema(
                        investigation_id=inv.id,
                        case_reference=inv.case_reference,
                        evidence_count=ev_count,
                        integrity_records_count=int_count,
                        reason="Protected: archived case retains Evidence Ledger or Integrity records.",
                    )
                )
            else:
                empty_archived_ids.append(inv.id)

    ev_total = db.scalar(select(func.count(EvidenceRecord.id))) or 0
    int_total = (db.scalar(select(func.count(IntegrityVerificationRecord.id))) or 0) + (
        db.scalar(select(func.count(EvidenceCheckpoint.id))) or 0
    )
    audit_total = db.scalar(select(func.count(AuditLog.id))) or 0

    return {
        "now": now,
        "cutoffs": {
            "revoked_tokens_before": token_cutoff.isoformat(),
            "rate_limit_entries_before": rl_cutoff.isoformat(),
            "unlinked_raw_osint_before": raw_cutoff.isoformat(),
            "archived_cases_before": case_cutoff.isoformat(),
        },
        "token_ids": token_ids,
        "rl_ids": rl_ids,
        "raw_ids": raw_ids,
        "empty_archived_ids": empty_archived_ids,
        "skipped_protected": skipped_protected,
        "ev_total": ev_total,
        "int_total": int_total,
        "audit_total": audit_total,
    }


def preview_retention(
    db: Session,
    current_user: User,
    payload: RetentionActionRequest,
) -> RetentionPreviewResponse:
    """Preview eligible records without deleting any data."""
    res = _evaluate_candidates(db, payload)
    record_audit_event(
        db,
        user_id=current_user.id,
        action="PREVIEW_DATA_RETENTION",
        resource_type="retention_policy",
        resource_id=0,
        details={
            "expired_revoked_tokens_eligible": len(res["token_ids"]),
            "stale_rate_limit_entries_eligible": len(res["rl_ids"]),
            "unlinked_raw_osint_eligible": len(res["raw_ids"]),
            "empty_archived_cases_eligible": len(res["empty_archived_ids"]),
            "skipped_protected_cases": len(res["skipped_protected"]),
        },
    )
    db.commit()
    return RetentionPreviewResponse(
        dry_run=True,
        evaluated_at_utc=res["now"],
        cutoffs_utc=res["cutoffs"],
        expired_revoked_tokens_eligible=len(res["token_ids"]),
        stale_rate_limit_entries_eligible=len(res["rl_ids"]),
        unlinked_raw_osint_eligible=len(res["raw_ids"]),
        empty_archived_cases_eligible=len(res["empty_archived_ids"]),
        protected_evidence_records_count=res["ev_total"],
        protected_integrity_records_count=res["int_total"],
        protected_audit_logs_count=res["audit_total"],
        skipped_protected_cases=res["skipped_protected"],
    )


def execute_retention(
    db: Session,
    current_user: User,
    payload: RetentionActionRequest,
) -> RetentionExecuteResponse:
    """Execute retention purge atomically after explicit confirmation, preserving audit & integrity."""
    if not payload.confirm_purge:
        raise AppException(
            status_code=400,
            code="RETENTION_CONFIRMATION_REQUIRED",
            message="Destructive retention execution requires confirm_purge=true. Run preview first.",
        )

    res = _evaluate_candidates(db, payload)

    del_tokens = 0
    if res["token_ids"]:
        del_tokens = (
            db.execute(
                delete(RevokedToken).where(RevokedToken.id.in_(res["token_ids"]))
            ).rowcount
            or 0
        )

    del_rl = 0
    if res["rl_ids"]:
        del_rl = (
            db.execute(
                delete(RateLimitEntry).where(RateLimitEntry.id.in_(res["rl_ids"]))
            ).rowcount
            or 0
        )

    del_raw = 0
    if res["raw_ids"]:
        del_raw = (
            db.execute(
                delete(OsintRawResponse).where(OsintRawResponse.id.in_(res["raw_ids"]))
            ).rowcount
            or 0
        )

    del_cases = 0
    if res["empty_archived_ids"]:
        for inv_id in res["empty_archived_ids"]:
            inv_obj = db.get(Investigation, inv_id)
            if inv_obj is not None:
                db.delete(inv_obj)
                del_cases += 1

    audit_row = record_audit_event(
        db,
        user_id=current_user.id,
        action="EXECUTE_DATA_RETENTION",
        resource_type="retention_policy",
        resource_id=0,
        details={
            "deleted_revoked_tokens": del_tokens,
            "deleted_rate_limit_entries": del_rl,
            "deleted_unlinked_raw_osint": del_raw,
            "deleted_empty_archived_cases": del_cases,
            "skipped_protected_cases": [c.case_reference for c in res["skipped_protected"]],
        },
    )
    db.commit()
    db.refresh(audit_row)

    return RetentionExecuteResponse(
        dry_run=False,
        executed_at_utc=res["now"],
        executed_by_user_id=current_user.id,
        deleted_revoked_tokens=del_tokens,
        deleted_rate_limit_entries=del_rl,
        deleted_unlinked_raw_osint=del_raw,
        deleted_empty_archived_cases=del_cases,
        skipped_protected_cases=res["skipped_protected"],
        audit_log_id=audit_row.id,
        storage_note=(
            "Logical database rows removed. Note: snapshots or backups stored externally "
            "outside the primary database are governed by infrastructure backup lifecycles."
        ),
    )
