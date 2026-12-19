from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.core.encryption import decrypt_text, encrypt_text
from app.core.exceptions import AppException
from app.models.apk_analysis import APKAnalysis
from app.models.correlation import CorrelationRelationship, CorrelationWarning
from app.models.enums import IntegrityStatus, UserRole
from app.models.evidence import (
    EvidenceCheckpoint,
    EvidenceRecord,
    IntegrityVerificationRecord,
)
from app.models.investigation import Investigation
from app.models.investigation_identifier import InvestigationIdentifier
from app.models.investigation_member import InvestigationMember
from app.models.osint_lookup import OsintLookup, OsintLookupResult
from app.models.report import InvestigationReport
from app.models.user import User
from app.schemas.report import (
    ReportCreateRequest,
    ReportDetailResponse,
    ReportListResponse,
    ReportSummaryResponse,
    ReportUpdateRequest,
)
from app.services.audit_service import record_audit_event
from app.services.evidence_export_service import INTEGRITY_LIMITATIONS_NOTE
from app.services.evidence_hash import GENESIS_CHAIN_HASH, normalize_utc_timestamp
from app.services.evidence_service import _evaluate_chain, _sanitize_evidence_data
from app.services.investigation_service import (
    _ensure_can_edit,
    _ensure_can_view,
    _get_investigation_or_404,
)

REPORT_ANALYTICAL_LIMITATIONS = (
    "TraceSutra reports aggregate technical artifacts, passive OSINT metadata, static APK declarations, "
    "and rule-based overlaps solely from saved investigation records. Matching indicators or permissions "
    "do not prove real-world identity, common ownership, or malicious intent."
)


def _compile_report_sections(
    db: Session,
    investigation: Investigation,
    creator: User,
    *,
    report_title: str,
    report_status: str,
    analyst_notes: str,
    generated_at: datetime,
) -> Dict[str, Any]:
    """Assemble all 9 investigation report sections strictly from persisted database records."""
    generated_iso = normalize_utc_timestamp(generated_at)

    identifiers = list(
        db.scalars(
            select(InvestigationIdentifier)
            .where(InvestigationIdentifier.investigation_id == investigation.id)
            .order_by(InvestigationIdentifier.id.asc())
        ).all()
    )
    evidence_rows = list(
        db.scalars(
            select(EvidenceRecord)
            .options(selectinload(EvidenceRecord.collector))
            .where(EvidenceRecord.investigation_id == investigation.id)
            .order_by(EvidenceRecord.id.asc())
        ).all()
    )
    correlations = list(
        db.scalars(
            select(CorrelationRelationship)
            .options(selectinload(CorrelationRelationship.warnings))
            .where(CorrelationRelationship.investigation_id == investigation.id)
            .order_by(CorrelationRelationship.id.asc())
        ).all()
    )
    warnings = list(
        db.scalars(
            select(CorrelationWarning)
            .where(CorrelationWarning.investigation_id == investigation.id)
            .order_by(CorrelationWarning.id.asc())
        ).all()
    )
    apk_analyses = list(
        db.scalars(
            select(APKAnalysis)
            .options(
                selectinload(APKAnalysis.permission_findings),
                selectinload(APKAnalysis.extracted_indicators),
            )
            .where(APKAnalysis.investigation_id == investigation.id)
            .order_by(APKAnalysis.id.asc())
        ).all()
    )
    osint_lookups = list(
        db.scalars(
            select(OsintLookup)
            .options(selectinload(OsintLookup.results))
            .where(OsintLookup.investigation_id == investigation.id)
            .order_by(OsintLookup.id.asc())
        ).all()
    )
    latest_verification = db.scalar(
        select(IntegrityVerificationRecord)
        .options(selectinload(IntegrityVerificationRecord.verifier))
        .where(IntegrityVerificationRecord.investigation_id == investigation.id)
        .order_by(
            IntegrityVerificationRecord.verified_at_utc.desc(),
            IntegrityVerificationRecord.id.desc(),
        )
        .limit(1)
    )

    overall_status, first_failed_id, chain_summary, per_record_status, _ = _evaluate_chain(
        db, investigation.id
    )

    latest_checkpoint = db.scalar(
        select(EvidenceCheckpoint)
        .where(EvidenceCheckpoint.investigation_id == investigation.id)
        .order_by(EvidenceCheckpoint.created_at_utc.desc(), EvidenceCheckpoint.id.desc())
        .limit(1)
    )
    final_chain_hash = evidence_rows[-1].chain_hash if evidence_rows else GENESIS_CHAIN_HASH
    if latest_checkpoint is None:
        checkpoint_verification_status = "NOT_CREATED"
    elif (
        overall_status == IntegrityStatus.INTACT
        and latest_checkpoint.final_chain_hash == final_chain_hash
        and latest_checkpoint.evidence_count == len(evidence_rows)
    ):
        checkpoint_verification_status = "MATCHES"
    else:
        checkpoint_verification_status = "DIFFERS"

    timestamps: List[datetime] = [investigation.created_at]
    for ev in evidence_rows:
        timestamps.append(ev.collected_at_utc)
    for lk in osint_lookups:
        timestamps.append(lk.created_at)
    for apk in apk_analyses:
        timestamps.append(apk.created_at)
    period_start = normalize_utc_timestamp(min(timestamps))
    period_end = normalize_utc_timestamp(max(timestamps))

    included_sources = sorted(
        {
            *(ev.source_name for ev in evidence_rows if ev.source_name),
            *(
                res.source_name
                for lk in osint_lookups
                for res in (lk.results or [])
                if res.source_name
            ),
            *(["APK_STATIC_ANALYSIS"] if apk_analyses else []),
        }
    )

    missing_data_notes: List[str] = []
    if not evidence_rows:
        missing_data_notes.append("No Evidence Ledger records have been preserved yet.")
    if not correlations:
        missing_data_notes.append("No Correlation Relationships have been generated or persisted.")
    if not osint_lookups:
        missing_data_notes.append("No passive OSINT lookups have been executed within this investigation.")
    if not apk_analyses:
        missing_data_notes.append("No static APK analyses have been submitted in this investigation.")
    if not latest_verification:
        missing_data_notes.append(
            "No manual integrity verification checkpoint has been recorded; report includes real-time chain evaluation."
        )

    osint_findings_rows: List[Dict[str, Any]] = []
    for lk in osint_lookups:
        for res in lk.results or []:
            sanitized_data = _sanitize_evidence_data(res.normalized_data or {})
            osint_findings_rows.append(
                {
                    "lookup_id": lk.id,
                    "result_id": res.id,
                    "indicator": res.indicator,
                    "identifier_type": lk.identifier_type,
                    "source_name": res.source_name,
                    "lookup_timestamp_utc": normalize_utc_timestamp(res.collected_at_utc),
                    "lookup_status": res.lookup_status,
                    "source_reference": res.source_reference,
                    "error_message": res.error_message,
                    "technical_findings": sanitized_data,
                }
            )

    successful_lookup_count = sum(
        1 for item in osint_findings_rows if item.get("lookup_status") == "SUCCESS"
    )
    no_match_lookup_count = sum(
        1 for item in osint_findings_rows if item.get("lookup_status") == "NO_MATCH"
    )
    failed_lookup_count = sum(
        1
        for item in osint_findings_rows
        if item.get("lookup_status")
        in {"ERROR", "RATE_LIMITED", "UNAVAILABLE", "TIMEOUT", "INVALID_RESPONSE"}
    )

    return {
        "cover": {
            "brand": "TraceSutra – Investigator OSINT Assistant",
            "investigation_id": investigation.id,
            "case_reference": investigation.case_reference,
            "case_title": investigation.case_title,
            "report_title": report_title,
            "report_generated_at_utc": generated_iso,
            "report_creator": {
                "id": creator.id,
                "full_name": creator.full_name,
                "email": creator.email,
                "role": creator.role,
            },
            "report_status": report_status,
        },
        "executive_summary": {
            "investigation_purpose": investigation.investigation_purpose,
            "evidence_records_count": len(evidence_rows),
            "indicators_count": len(identifiers),
            "correlation_relationships_count": len(correlations),
            "warnings_count": len(warnings),
            "apk_analyses_count": len(apk_analyses),
            "osint_results_count": len(osint_findings_rows),
            "successful_lookup_count": successful_lookup_count,
            "no_match_lookup_count": no_match_lookup_count,
            "failed_lookup_count": failed_lookup_count,
            "final_chain_hash": final_chain_hash,
            "checkpoint_verification_status": checkpoint_verification_status,
            "latest_ledger_integrity_status": overall_status.value,
        },
        "investigation_scope": {
            "case_description": investigation.case_description,
            "authorized_purpose": investigation.investigation_purpose,
            "analysis_period_start_utc": period_start,
            "analysis_period_end_utc": period_end,
            "included_data_sources": included_sources,
            "explicit_limitations": REPORT_ANALYTICAL_LIMITATIONS,
        },
        "evidence_summary": [
            {
                "evidence_id": ev.id,
                "evidence_type": ev.evidence_type,
                "original_indicator": ev.original_indicator,
                "source_name": ev.source_name,
                "source_reference": ev.source_reference,
                "collected_at_utc": normalize_utc_timestamp(ev.collected_at_utc),
                "content_hash": ev.content_hash,
                "previous_chain_hash": ev.previous_chain_hash,
                "chain_hash": ev.chain_hash,
                "verification_status": per_record_status.get(ev.id, overall_status).value,
            }
            for ev in evidence_rows
        ],
        "correlation_findings": [
            {
                "correlation_id": rel.id,
                "rule_id": rel.rule_id,
                "rule_name": rel.rule_name,
                "source_evidence_ids": rel.source_evidence_ids or [],
                "target_evidence_ids": rel.target_evidence_ids or [],
                "source_indicator": rel.source_indicator,
                "target_indicator": rel.target_indicator,
                "confidence": rel.confidence,
                "matching_attributes": _sanitize_evidence_data(rel.matching_attributes or {}),
                "warnings": [
                    {
                        "id": w.id,
                        "warning_type": w.warning_type,
                        "severity": w.severity,
                        "reason": w.reason,
                    }
                    for w in (rel.warnings or [])
                ],
                "review_status": rel.review_status,
                "explanation": rel.explanation,
                "limitations": rel.limitations,
            }
            for rel in correlations
        ],
        "apk_analysis_summary": [
            {
                "analysis_id": apk.id,
                "original_filename": apk.original_filename,
                "sha256_hash": apk.sha256_hash,
                "package_name": apk.package_name,
                "version_name": apk.version_name,
                "version_code": apk.version_code,
                "min_sdk": apk.min_sdk,
                "target_sdk": apk.target_sdk,
                "permission_findings": [
                    {
                        "permission_name": pf.permission_name,
                        "category": pf.category,
                        "severity": pf.severity,
                        "rationale": pf.rationale,
                    }
                    for pf in (apk.permission_findings or [])
                ],
                "extracted_indicators": [
                    {
                        "id": ind.id,
                        "indicator_type": ind.indicator_type,
                        "normalized_value": ind.normalized_value,
                        "source_location": ind.source_location,
                        "evidence_record_id": ind.evidence_record_id,
                    }
                    for ind in (apk.extracted_indicators or [])
                ],
                "static_limitations": (
                    "Static APK inspection only; manifests, permission requests, and embedded strings do not "
                    "prove runtime execution, dynamic behavior, or malicious intent."
                ),
            }
            for apk in apk_analyses
        ],
        "osint_findings": osint_findings_rows,
        "analyst_notes_and_conclusion": {
            "authored_by": "INVESTIGATION_ANALYST",
            "separated_from_system_findings": True,
            "analyst_notes": analyst_notes or "",
            "conclusion_guardrail": (
                "Analyst notes represent human review commentary and must remain separated from system-verified "
                "hashes and technical observations. Technical artifacts do not claim personal identity or guilt."
            ),
        },
        "integrity_and_limitations": {
            "investigation_id": investigation.id,
            "total_evidence_count": len(evidence_rows),
            "successful_lookup_count": successful_lookup_count,
            "no_match_lookup_count": no_match_lookup_count,
            "failed_lookup_count": failed_lookup_count,
            "final_chain_hash": final_chain_hash,
            "latest_checkpoint_uid": latest_checkpoint.checkpoint_uid if latest_checkpoint else None,
            "latest_checkpoint_hash": latest_checkpoint.checkpoint_hash if latest_checkpoint else None,
            "latest_checkpoint_chain_hash": latest_checkpoint.final_chain_hash if latest_checkpoint else None,
            "latest_checkpoint_timestamp_utc": (
                normalize_utc_timestamp(latest_checkpoint.created_at_utc)
                if latest_checkpoint
                else None
            ),
            "external_checkpoint_reference": (
                latest_checkpoint.external_reference if latest_checkpoint else None
            ),
            "chain_verification_status": overall_status.value,
            "checkpoint_verification_status": checkpoint_verification_status,
            "report_generated_at_utc": generated_iso,
            "latest_recorded_verification": (
                {
                    "verification_status": latest_verification.verification_status,
                    "verified_at_utc": normalize_utc_timestamp(latest_verification.verified_at_utc),
                    "verified_by": (
                        latest_verification.verifier.email
                        if latest_verification.verifier
                        else latest_verification.verified_by
                    ),
                    "summary": latest_verification.verification_summary,
                }
                if latest_verification
                else None
            ),
            "current_chain_status": overall_status.value,
            "first_failed_evidence_id": first_failed_id,
            "chain_summary": chain_summary,
            "missing_data_notes": missing_data_notes,
            "integrity_limitations": INTEGRITY_LIMITATIONS_NOTE,
            "verification_distinction": (
                "1) Evidence chain verification recalculates SHA-256 content and link digests stored in the database. "
                "2) External checkpoint comparison checks the current chain tip against a separately preserved checkpoint snapshot. "
                "3) Neither hash chaining nor checkpoints alone guarantee source authenticity, legal admissibility, or statutory certification."
            ),
        },
    }


def _to_summary(row: InvestigationReport) -> ReportSummaryResponse:
    exec_sum = (row.report_data or {}).get("executive_summary", {})
    return ReportSummaryResponse(
        id=row.id,
        investigation_id=row.investigation_id,
        case_reference=row.investigation.case_reference if row.investigation else None,
        case_title=row.investigation.case_title if row.investigation else None,
        created_by=row.created_by,
        creator=row.creator,
        title=row.title,
        status=row.status,
        evidence_count=int(exec_sum.get("evidence_records_count", 0)),
        correlations_count=int(exec_sum.get("correlation_relationships_count", 0)),
        integrity_status=str(exec_sum.get("latest_ledger_integrity_status", "UNKNOWN")),
        generated_at_utc=row.generated_at_utc,
        updated_at=row.updated_at,
    )


def generate_investigation_report(
    db: Session,
    current_user: User,
    investigation_id: int,
    payload: ReportCreateRequest,
) -> ReportDetailResponse:
    """Compile and persist a structured 9-section report for an authorized investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)

    now = datetime.now(timezone.utc)
    report_title = (
        payload.title.strip()
        if payload.title and payload.title.strip()
        else f"{investigation.case_reference} Investigation Report"
    )
    clean_notes = payload.analyst_notes.strip()
    encrypted_notes = encrypt_text(clean_notes)
    sections = _compile_report_sections(
        db,
        investigation,
        current_user,
        report_title=report_title,
        report_status=payload.status,
        analyst_notes=encrypted_notes,
        generated_at=now,
    )

    report = InvestigationReport(
        investigation_id=investigation.id,
        created_by=current_user.id,
        title=report_title,
        status=payload.status,
        analyst_notes=encrypted_notes,
        report_data=sections,
        generated_at_utc=now,
    )
    db.add(report)
    db.flush()

    record_audit_event(
        db,
        user_id=current_user.id,
        action="GENERATE_REPORT",
        resource_type="report",
        resource_id=report.id,
        details={
            "investigation_id": investigation.id,
            "status": report.status,
            "evidence_count": sections["executive_summary"]["evidence_records_count"],
        },
    )
    db.commit()
    return get_report_detail(db, current_user, investigation.id, report.id)


def list_investigation_reports(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    page: int = 1,
    page_size: int = 20,
) -> ReportListResponse:
    """List persisted reports for a specific authorized investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    stmt = (
        select(InvestigationReport)
        .options(
            selectinload(InvestigationReport.creator),
            selectinload(InvestigationReport.investigation),
        )
        .where(InvestigationReport.investigation_id == investigation.id)
    )
    total = (
        db.scalar(
            select(func.count()).where(InvestigationReport.investigation_id == investigation.id)
        )
        or 0
    )
    rows = list(
        db.scalars(
            stmt.order_by(InvestigationReport.generated_at_utc.desc(), InvestigationReport.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return ReportListResponse(
        items=[_to_summary(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


def list_accessible_reports(
    db: Session,
    current_user: User,
    *,
    page: int = 1,
    page_size: int = 20,
) -> ReportListResponse:
    """List reports across all investigations the user is authorized to inspect."""
    stmt = select(InvestigationReport).options(
        selectinload(InvestigationReport.creator),
        selectinload(InvestigationReport.investigation),
    )
    if current_user.role != UserRole.ADMIN.value:
        allowed_case_ids = select(Investigation.id).where(
            (Investigation.created_by == current_user.id)
            | (
                Investigation.id.in_(
                    select(InvestigationMember.investigation_id).where(
                        InvestigationMember.user_id == current_user.id
                    )
                )
            )
        )
        stmt = stmt.where(InvestigationReport.investigation_id.in_(allowed_case_ids))

    total = db.scalar(select(func.count()).select_from(stmt.subquery())) or 0
    rows = list(
        db.scalars(
            stmt.order_by(InvestigationReport.generated_at_utc.desc(), InvestigationReport.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return ReportListResponse(
        items=[_to_summary(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


def get_report_detail(
    db: Session,
    current_user: User,
    investigation_id: int,
    report_id: int,
) -> ReportDetailResponse:
    """Retrieve full persisted report detail scoped strictly to the investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    row = db.scalar(
        select(InvestigationReport)
        .options(selectinload(InvestigationReport.creator))
        .where(
            InvestigationReport.id == report_id,
            InvestigationReport.investigation_id == investigation.id,
        )
    )
    if not row:
        raise AppException(
            status_code=404,
            code="REPORT_NOT_FOUND",
            message="Investigation report not found in this case.",
        )

    detail = ReportDetailResponse.model_validate(row)
    decrypted_notes = decrypt_text(row.analyst_notes)
    detail.analyst_notes = decrypted_notes
    if isinstance(detail.report_data, dict):
        data_copy = dict(detail.report_data)
        sec = data_copy.get("analyst_notes_and_conclusion")
        if isinstance(sec, dict):
            data_copy["analyst_notes_and_conclusion"] = {
                **sec,
                "analyst_notes": decrypted_notes,
            }
        detail.report_data = data_copy
    return detail


def update_investigation_report(
    db: Session,
    current_user: User,
    investigation_id: int,
    report_id: int,
    payload: ReportUpdateRequest,
) -> ReportDetailResponse:
    """Allow authorized analysts to update analyst notes, title, or report status."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)

    row = db.scalar(
        select(InvestigationReport).where(
            InvestigationReport.id == report_id,
            InvestigationReport.investigation_id == investigation.id,
        )
    )
    if not row:
        raise AppException(
            status_code=404,
            code="REPORT_NOT_FOUND",
            message="Investigation report not found in this case.",
        )

    updated_data = dict(row.report_data or {})
    if payload.title is not None:
        row.title = payload.title.strip()
        if isinstance(updated_data.get("cover"), dict):
            updated_data["cover"] = {**updated_data["cover"], "report_title": row.title}
    if payload.status is not None:
        row.status = payload.status
        if isinstance(updated_data.get("cover"), dict):
            updated_data["cover"] = {**updated_data["cover"], "report_status": row.status}
    if payload.analyst_notes is not None:
        encrypted_notes = encrypt_text(payload.analyst_notes.strip())
        row.analyst_notes = encrypted_notes
        if isinstance(updated_data.get("analyst_notes_and_conclusion"), dict):
            updated_data["analyst_notes_and_conclusion"] = {
                **updated_data["analyst_notes_and_conclusion"],
                "analyst_notes": encrypted_notes,
            }

    row.report_data = updated_data
    record_audit_event(
        db,
        user_id=current_user.id,
        action="UPDATE_REPORT",
        resource_type="report",
        resource_id=row.id,
        details={
            "investigation_id": investigation.id,
            "status": row.status,
        },
    )
    db.commit()
    return get_report_detail(db, current_user, investigation.id, row.id)
