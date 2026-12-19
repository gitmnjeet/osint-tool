import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.core.exceptions import AppException
from app.models.correlation import (
    CorrelationRelationship,
    CorrelationReviewHistory,
    CorrelationRun,
    CorrelationWarning,
)
from app.models.enums import (
    ConfidenceLevel,
    ConflictStatus,
    CorrelationReviewStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
    UserRole,
)
from app.models.evidence import EvidenceRecord
from app.models.user import User
from app.schemas.correlation import (
    ConflictItemSchema,
    CorrelationConflictsResponse,
    CorrelationDetailResponse,
    CorrelationListResponse,
    CorrelationRelationshipResponse,
    CorrelationReviewHistoryListResponse,
    CorrelationReviewHistoryResponse,
    CorrelationReviewRequest,
    CorrelationRunResponse,
    CorrelationSummaryCounts,
    CorrelationWarningResponse,
    CorrelationWarningsListResponse,
    SourceReliabilityPolicyResponse,
)
from app.schemas.evidence import EvidenceRecordResponse
from app.services.audit_service import record_audit_event
from app.services.correlation.conflict_detector import detect_indicator_conflicts
from app.services.correlation.correlation_rules import (
    SUPPORTED_CORRELATION_TYPES,
    evaluate_correlation_rules,
    extract_features,
)
from app.services.correlation.correlation_scoring import score_relationship
from app.services.correlation.false_link_detector import (
    DetectedWarning,
    _make_warning_key,
    detect_evidence_warnings,
    detect_relationship_warnings,
)
from app.services.correlation.source_reliability import (
    get_source_profile,
    serialize_policy_descriptor,
)
from app.services.evidence_service import _evaluate_chain
from app.services.investigation_service import (
    _ensure_can_edit,
    _ensure_can_view,
    _get_investigation_or_404,
)

MIN_REVIEW_REASON_CHARS = 10


def _validate_review_reason(reason: Optional[str]) -> str:
    """Enforce mandatory written analyst rationale with >= 10 non-whitespace characters."""
    trimmed = (reason or "").strip()
    non_whitespace_count = len(re.sub(r"\s+", "", trimmed))
    if non_whitespace_count < MIN_REVIEW_REASON_CHARS:
        raise AppException(
            status_code=422,
            code="INVALID_REVIEW_REASON",
            message=(
                f"A written analyst reason with at least {MIN_REVIEW_REASON_CHARS} "
                "non-whitespace characters is required."
            ),
        )
    return trimmed


def _compute_effective_confidence(
    *,
    calculated_label: str,
    review_status: str,
    confidence: str,
    conflict_status: str,
    freshness_status: str,
    explanation_lines: List[str],
) -> tuple[str, List[str]]:
    """Compute effective Blueprint v1.2 label without overwriting calculated confidence."""
    lines = list(explanation_lines)
    if review_status == CorrelationReviewStatus.CONFIRMED.value:
        if (
            conflict_status == ConflictStatus.CONFLICT_DETECTED.value
            or freshness_status == FreshnessStatus.STALE.value
            or confidence == ConfidenceLevel.INSUFFICIENT_DATA.value
        ):
            lines.append(
                "Effective classification downgraded to UNVERIFIED_LEAD because active conflicts, stale evidence, or insufficient observations block verification."
            )
            return EvidenceConfidenceLabel.UNVERIFIED_LEAD.value, lines
        lines.append(
            "Analyst confirmed relationship within available evidence (effective classification: VERIFIED)."
        )
        return EvidenceConfidenceLabel.VERIFIED.value, lines

    if review_status in {
        CorrelationReviewStatus.DISMISSED_FALSE_LINK.value,
        CorrelationReviewStatus.NEEDS_CORROBORATION.value,
    }:
        lines.append(
            f"Analyst review status is {review_status}; effective classification remains UNVERIFIED_LEAD."
        )
        return EvidenceConfidenceLabel.UNVERIFIED_LEAD.value, lines

    return calculated_label, lines


def _execute_correlation_pass(
    db: Session,
    *,
    investigation_id: int,
    actor_user_id: int,
    evidence_ids: Optional[List[int]] = None,
    audit_action: str = "RUN_CORRELATION_ANALYSIS",
) -> CorrelationRunResponse:
    """Shared transactional evaluation engine for explicit runs and evidence-driven re-evaluation."""
    eval_now = datetime.now(timezone.utc)

    if evidence_ids is not None:
        unique_requested_ids = sorted(set(evidence_ids))
        records = list(
            db.scalars(
                select(EvidenceRecord)
                .where(
                    EvidenceRecord.investigation_id == investigation_id,
                    EvidenceRecord.id.in_(unique_requested_ids),
                )
                .order_by(EvidenceRecord.id.asc())
            ).all()
        )
        if len(records) != len(unique_requested_ids):
            raise AppException(
                status_code=400,
                code="INVALID_EVIDENCE_REFERENCE",
                message="All evidence references must belong to the requested investigation.",
            )
    else:
        records = list(
            db.scalars(
                select(EvidenceRecord)
                .where(EvidenceRecord.investigation_id == investigation_id)
                .order_by(EvidenceRecord.id.asc())
            ).all()
        )

    eligible_records = [
        r
        for r in records
        if r.evidence_type in SUPPORTED_CORRELATION_TYPES
        and getattr(r, "record_category", "OBSERVATION") != "FAILED_LOOKUP"
        and getattr(r, "lookup_status", "SUCCESS")
        not in {"ERROR", "RATE_LIMITED", "UNAVAILABLE", "TIMEOUT", "INVALID_RESPONSE"}
    ]

    if len(eligible_records) < 2:
        record_audit_event(
            db,
            user_id=actor_user_id,
            action="RUN_CORRELATION_INSUFFICIENT",
            resource_type="correlation_run",
            resource_id=investigation_id,
            details={
                "investigation_id": investigation_id,
                "eligible_evidence_count": len(eligible_records),
            },
        )
        db.commit()
        raise AppException(
            status_code=400,
            code="INSUFFICIENT_EVIDENCE",
            message=(
                "At least 2 technical evidence records (DOMAIN, IP_ADDRESS, URL, FILE_HASH) "
                "are required in this investigation to run correlation analysis."
            ),
        )

    features = [extract_features(rec) for rec in eligible_records]
    features_by_id = {f.record.id: f for f in features}

    evidence_warnings = detect_evidence_warnings(features, now_utc=eval_now)
    indicator_conflicts = detect_indicator_conflicts(features, now_utc=eval_now)

    merged_case_warnings: Dict[str, DetectedWarning] = {}
    for w in [*evidence_warnings, *indicator_conflicts]:
        merged_case_warnings.setdefault(w.warning_key, w)

    evidence_warnings_by_id: Dict[int, List[DetectedWarning]] = {}
    for warn in merged_case_warnings.values():
        for eid in warn.affected_evidence_ids:
            evidence_warnings_by_id.setdefault(eid, []).append(warn)

    candidates = evaluate_correlation_rules(features)

    summary_text = (
        f"Analyzed {len(eligible_records)} technical evidence record(s); "
        f"evaluated {len(candidates)} candidate relationship(s)."
    )
    run = CorrelationRun(
        investigation_id=investigation_id,
        initiated_by=actor_user_id,
        status="COMPLETED",
        evidence_count=len(eligible_records),
        relationships_found=len(candidates),
        warnings_found=0,
        summary=summary_text,
    )
    db.add(run)
    db.flush()

    existing_rels = {
        rel.relationship_key: rel
        for rel in db.scalars(
            select(CorrelationRelationship).where(
                CorrelationRelationship.investigation_id == investigation_id
            )
        ).all()
    }
    existing_warns = {
        w.warning_key: w
        for w in db.scalars(
            select(CorrelationWarning).where(
                CorrelationWarning.investigation_id == investigation_id
            )
        ).all()
    }

    total_warnings_in_run = 0
    for warn in merged_case_warnings.values():
        total_warnings_in_run += 1
        existing_w = existing_warns.get(warn.warning_key)
        if existing_w:
            existing_w.run_id = run.id
            existing_w.reason = warn.reason
            existing_w.severity = warn.severity
            existing_w.recommended_review = warn.recommended_review
        else:
            new_w = CorrelationWarning(
                run_id=run.id,
                investigation_id=investigation_id,
                relationship_id=None,
                warning_key=warn.warning_key,
                warning_type=warn.warning_type,
                severity=warn.severity,
                reason=warn.reason,
                affected_evidence_ids=warn.affected_evidence_ids,
                recommended_review=warn.recommended_review,
            )
            db.add(new_w)
            existing_warns[warn.warning_key] = new_w

    seen_candidate_keys = set()
    for candidate in candidates:
        seen_candidate_keys.add(candidate.relationship_key)
        rel_warnings = detect_relationship_warnings(candidate, features_by_id)
        confidence, score_components = score_relationship(
            candidate,
            features_by_id,
            rel_warnings,
            evidence_warnings_by_id,
            now_utc=eval_now,
        )

        calc_label = score_components["confidence_label"]
        rel_category = score_components["source_reliability_category"]
        fresh_status = score_components["freshness_status"]
        corr_count = score_components["corroboration_count"]
        conf_status = score_components["conflict_status"]
        base_reasons = score_components["confidence_explanation"]

        rel = existing_rels.get(candidate.relationship_key)
        if rel:
            eff_label, final_reasons = _compute_effective_confidence(
                calculated_label=calc_label,
                review_status=rel.review_status,
                confidence=confidence.value,
                conflict_status=conf_status,
                freshness_status=fresh_status,
                explanation_lines=base_reasons,
            )
            score_components["confidence_explanation"] = final_reasons
            score_components["effective_confidence_label"] = eff_label

            rel.run_id = run.id
            rel.source_evidence_ids = candidate.source_evidence_ids
            rel.target_evidence_ids = candidate.target_evidence_ids
            rel.matching_attributes = candidate.matching_attributes
            rel.source_references = candidate.source_references
            rel.collection_timestamps = candidate.collection_timestamps
            rel.confidence = confidence.value
            rel.confidence_label = calc_label
            rel.effective_confidence_label = eff_label
            rel.confidence_explanation = final_reasons
            rel.source_reliability_category = rel_category
            rel.freshness_status = fresh_status
            rel.corroboration_count = corr_count
            rel.conflict_status = conf_status
            rel.evaluated_at_utc = eval_now
            rel.score_components = score_components
            rel.explanation = candidate.explanation
            rel.limitations = candidate.limitations
        else:
            score_components["effective_confidence_label"] = calc_label
            rel = CorrelationRelationship(
                run_id=run.id,
                investigation_id=investigation_id,
                relationship_key=candidate.relationship_key,
                rule_id=candidate.rule_id,
                rule_name=candidate.rule_name,
                source_evidence_ids=candidate.source_evidence_ids,
                target_evidence_ids=candidate.target_evidence_ids,
                source_indicator=candidate.source_indicator,
                target_indicator=candidate.target_indicator,
                matching_attributes=candidate.matching_attributes,
                source_references=candidate.source_references,
                collection_timestamps=candidate.collection_timestamps,
                confidence=confidence.value,
                confidence_label=calc_label,
                effective_confidence_label=calc_label,
                confidence_explanation=base_reasons,
                source_reliability_category=rel_category,
                freshness_status=fresh_status,
                corroboration_count=corr_count,
                conflict_status=conf_status,
                evaluated_at_utc=eval_now,
                score_components=score_components,
                explanation=candidate.explanation,
                limitations=candidate.limitations,
                review_status=CorrelationReviewStatus.PENDING_REVIEW.value,
            )
            db.add(rel)
            db.flush()
            existing_rels[candidate.relationship_key] = rel

        for warn in rel_warnings:
            total_warnings_in_run += 1
            existing_w = existing_warns.get(warn.warning_key)
            if existing_w:
                existing_w.run_id = run.id
                existing_w.relationship_id = rel.id
                existing_w.reason = warn.reason
                existing_w.severity = warn.severity
                existing_w.recommended_review = warn.recommended_review
            else:
                new_w = CorrelationWarning(
                    run_id=run.id,
                    investigation_id=investigation_id,
                    relationship_id=rel.id,
                    warning_key=warn.warning_key,
                    warning_type=warn.warning_type,
                    severity=warn.severity,
                    reason=warn.reason,
                    affected_evidence_ids=warn.affected_evidence_ids,
                    recommended_review=warn.recommended_review,
                )
                db.add(new_w)
                existing_warns[warn.warning_key] = new_w

    # Full-case runs: preserve previously observed relationships that are no longer supported,
    # flagging a conflict warning instead of silently deleting them.
    if evidence_ids is None:
        for rel_key, rel in existing_rels.items():
            if rel_key in seen_candidate_keys:
                continue
            involved_ids = sorted(
                set((rel.source_evidence_ids or []) + (rel.target_evidence_ids or []))
            )
            w_key = _make_warning_key(
                "RELATIONSHIP_NO_LONGER_SUPPORTED", involved_ids, rel_key
            )
            warn_reason = (
                f"Previously observed relationship ({rel.source_indicator} <-> "
                f"{rel.target_indicator}) is no longer supported by the current full-case evidence set."
            )
            total_warnings_in_run += 1
            existing_w = existing_warns.get(w_key)
            if existing_w:
                existing_w.run_id = run.id
                existing_w.relationship_id = rel.id
                existing_w.reason = warn_reason
            else:
                db.add(
                    CorrelationWarning(
                        run_id=run.id,
                        investigation_id=investigation_id,
                        relationship_id=rel.id,
                        warning_key=w_key,
                        warning_type="RELATIONSHIP_NO_LONGER_SUPPORTED",
                        severity="HIGH",
                        reason=warn_reason,
                        affected_evidence_ids=involved_ids,
                        recommended_review="Inspect superseded or missing evidence records; relationship preserved for audit.",
                    )
                )

            rel.run_id = run.id
            rel.confidence = ConfidenceLevel.LOW.value
            rel.confidence_label = EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
            rel.effective_confidence_label = EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
            rel.conflict_status = ConflictStatus.CONFLICT_DETECTED.value
            rel.evaluated_at_utc = eval_now
            rel.confidence_explanation = [
                warn_reason,
                "Retained in database for auditability; downgraded to UNVERIFIED_LEAD.",
            ]

    run.warnings_found = total_warnings_in_run
    run.summary = (
        f"Analyzed {len(eligible_records)} technical evidence record(s); "
        f"found {len(candidates)} relationship(s) and {total_warnings_in_run} warning(s)."
    )

    record_audit_event(
        db,
        user_id=actor_user_id,
        action=audit_action,
        resource_type="correlation_run",
        resource_id=run.id,
        details={
            "investigation_id": investigation_id,
            "evidence_count": len(eligible_records),
            "relationships_found": len(candidates),
            "warnings_found": total_warnings_in_run,
        },
    )
    db.commit()

    saved_run = db.scalar(
        select(CorrelationRun)
        .options(selectinload(CorrelationRun.initiator))
        .where(CorrelationRun.id == run.id)
    )
    return CorrelationRunResponse.model_validate(saved_run)


def run_investigation_correlation(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    evidence_ids: Optional[List[int]] = None,
) -> CorrelationRunResponse:
    """Run explainable correlation, confidence, reliability, and conflict analysis."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)
    return _execute_correlation_pass(
        db,
        investigation_id=investigation.id,
        actor_user_id=current_user.id,
        evidence_ids=evidence_ids,
        audit_action="RUN_CORRELATION_ANALYSIS",
    )


def re_evaluate_investigation_confidence(
    db: Session,
    current_user: User,
    investigation_id: int,
) -> CorrelationRunResponse:
    """Explicitly re-evaluate persisted confidence labels, freshness, and conflicts."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)
    return _execute_correlation_pass(
        db,
        investigation_id=investigation.id,
        actor_user_id=current_user.id,
        evidence_ids=None,
        audit_action="RE_EVALUATE_CORRELATION_CONFIDENCE",
    )


def re_evaluate_existing_relationships_if_present(
    db: Session,
    investigation_id: int,
    *,
    actor_user_id: int,
) -> None:
    """Automatically re-evaluate confidence when new evidence arrives if relationships exist."""
    existing_count = db.scalar(
        select(func.count(CorrelationRelationship.id)).where(
            CorrelationRelationship.investigation_id == investigation_id
        )
    )
    if not existing_count:
        return
    eligible_count = db.scalar(
        select(func.count(EvidenceRecord.id)).where(
            EvidenceRecord.investigation_id == investigation_id,
            EvidenceRecord.evidence_type.in_(sorted(SUPPORTED_CORRELATION_TYPES)),
        )
    )
    if (eligible_count or 0) < 2:
        return
    _execute_correlation_pass(
        db,
        investigation_id=investigation_id,
        actor_user_id=actor_user_id,
        evidence_ids=None,
        audit_action="AUTO_RE_EVALUATE_ON_NEW_EVIDENCE",
    )


def list_investigation_correlations(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    page: int = 1,
    page_size: int = 20,
    confidence: Optional[ConfidenceLevel] = None,
    confidence_label: Optional[EvidenceConfidenceLabel] = None,
    freshness_status: Optional[FreshnessStatus] = None,
    conflict_status: Optional[ConflictStatus] = None,
    rule_id: Optional[str] = None,
    review_status: Optional[CorrelationReviewStatus] = None,
    search: Optional[str] = None,
) -> CorrelationListResponse:
    """List paginated correlation relationships with aggregate summary counts."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    base_stmt = (
        select(CorrelationRelationship)
        .options(
            selectinload(CorrelationRelationship.warnings),
            selectinload(CorrelationRelationship.reviewer),
        )
        .where(CorrelationRelationship.investigation_id == investigation.id)
    )

    if confidence is not None:
        base_stmt = base_stmt.where(CorrelationRelationship.confidence == confidence.value)
    if confidence_label is not None:
        base_stmt = base_stmt.where(
            CorrelationRelationship.effective_confidence_label == confidence_label.value
        )
    if freshness_status is not None:
        base_stmt = base_stmt.where(
            CorrelationRelationship.freshness_status == freshness_status.value
        )
    if conflict_status is not None:
        base_stmt = base_stmt.where(
            CorrelationRelationship.conflict_status == conflict_status.value
        )
    if rule_id and rule_id.strip() and rule_id.upper() != "ALL":
        base_stmt = base_stmt.where(CorrelationRelationship.rule_id == rule_id.strip())
    if review_status is not None:
        base_stmt = base_stmt.where(
            CorrelationRelationship.review_status == review_status.value
        )
    if search and search.strip():
        pattern = f"%{search.strip().lower()}%"
        base_stmt = base_stmt.where(
            or_(
                func.lower(CorrelationRelationship.source_indicator).like(pattern),
                func.lower(CorrelationRelationship.target_indicator).like(pattern),
                func.lower(CorrelationRelationship.rule_name).like(pattern),
                func.lower(CorrelationRelationship.explanation).like(pattern),
            )
        )

    total = db.scalar(select(func.count()).select_from(base_stmt.subquery())) or 0
    rows = list(
        db.scalars(
            base_stmt.order_by(CorrelationRelationship.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        )
        .unique()
        .all()
    )

    metric_rows = db.execute(
        select(
            CorrelationRelationship.confidence,
            CorrelationRelationship.effective_confidence_label,
            CorrelationRelationship.conflict_status,
            CorrelationRelationship.freshness_status,
        ).where(CorrelationRelationship.investigation_id == investigation.id)
    ).all()
    total_warnings = (
        db.scalar(
            select(func.count(CorrelationWarning.id)).where(
                CorrelationWarning.investigation_id == investigation.id
            )
        )
        or 0
    )

    summary = CorrelationSummaryCounts(
        total_relationships=len(metric_rows),
        high_confidence=sum(1 for c, *_ in metric_rows if c == ConfidenceLevel.HIGH.value),
        medium_confidence=sum(1 for c, *_ in metric_rows if c == ConfidenceLevel.MEDIUM.value),
        low_confidence=sum(1 for c, *_ in metric_rows if c == ConfidenceLevel.LOW.value),
        insufficient_data=sum(
            1 for c, *_ in metric_rows if c == ConfidenceLevel.INSUFFICIENT_DATA.value
        ),
        verified_count=sum(
            1 for _, eff, *_ in metric_rows if eff == EvidenceConfidenceLabel.VERIFIED.value
        ),
        matching_indicator_count=sum(
            1
            for _, eff, *_ in metric_rows
            if eff == EvidenceConfidenceLabel.MATCHING_INDICATOR.value
        ),
        unverified_lead_count=sum(
            1
            for _, eff, *_ in metric_rows
            if eff == EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
        ),
        conflict_count=sum(
            1 for _, _, conf_st, _ in metric_rows if conf_st == ConflictStatus.CONFLICT_DETECTED.value
        ),
        stale_count=sum(
            1 for _, _, _, fresh in metric_rows if fresh == FreshnessStatus.STALE.value
        ),
        total_warnings=total_warnings,
    )

    latest_run = db.scalar(
        select(CorrelationRun)
        .options(selectinload(CorrelationRun.initiator))
        .where(CorrelationRun.investigation_id == investigation.id)
        .order_by(CorrelationRun.created_at.desc(), CorrelationRun.id.desc())
        .limit(1)
    )

    return CorrelationListResponse(
        items=[CorrelationRelationshipResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        summary=summary,
        latest_run=CorrelationRunResponse.model_validate(latest_run) if latest_run else None,
    )


def get_correlation_detail(
    db: Session,
    current_user: User,
    investigation_id: int,
    correlation_id: int,
) -> CorrelationDetailResponse:
    """Retrieve full correlation detail hydrated with evidence, conflicts, and review history."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    rel = db.scalar(
        select(CorrelationRelationship)
        .options(
            selectinload(CorrelationRelationship.warnings),
            selectinload(CorrelationRelationship.reviewer),
            selectinload(CorrelationRelationship.review_history).selectinload(
                CorrelationReviewHistory.reviewer
            ),
        )
        .where(
            CorrelationRelationship.id == correlation_id,
            CorrelationRelationship.investigation_id == investigation.id,
        )
    )
    if not rel:
        raise AppException(
            status_code=404,
            code="CORRELATION_NOT_FOUND",
            message="Correlation relationship not found.",
        )

    evidence_ids = sorted(
        set((rel.source_evidence_ids or []) + (rel.target_evidence_ids or []))
    )
    supporting_rows: List[EvidenceRecord] = []
    if evidence_ids:
        supporting_rows = list(
            db.scalars(
                select(EvidenceRecord)
                .options(selectinload(EvidenceRecord.collector))
                .where(
                    EvidenceRecord.investigation_id == investigation.id,
                    EvidenceRecord.id.in_(evidence_ids),
                )
                .order_by(EvidenceRecord.id.asc())
            ).all()
        )

    _, _, _, per_record_status, _ = _evaluate_chain(db, investigation.id)
    hydrated_evidence: List[EvidenceRecordResponse] = []
    for row in supporting_rows:
        ev_resp = EvidenceRecordResponse.model_validate(row)
        ev_resp.integrity_status = per_record_status.get(row.id, ev_resp.integrity_status)
        hydrated_evidence.append(ev_resp)

    sc = rel.score_components if isinstance(rel.score_components, dict) else {}
    raw_conflicts = sc.get("conflicts") or []
    conflicts = [ConflictItemSchema(**c) for c in raw_conflicts if isinstance(c, dict)]

    base = CorrelationRelationshipResponse.model_validate(rel)
    history = [
        CorrelationReviewHistoryResponse.model_validate(h)
        for h in (rel.review_history or [])
    ]
    return CorrelationDetailResponse(
        **base.model_dump(),
        supporting_evidence=hydrated_evidence,
        review_history=history,
        conflicts=conflicts,
        source_reliability_details=list(sc.get("source_reliability_details") or []),
        freshness_details=list(sc.get("freshness_details") or []),
    )


def list_investigation_warnings(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    severity: Optional[str] = None,
    warning_type: Optional[str] = None,
) -> CorrelationWarningsListResponse:
    """List false-link and data-quality warnings for an authorized investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    stmt = select(CorrelationWarning).where(
        CorrelationWarning.investigation_id == investigation.id
    )
    if severity and severity.strip() and severity.upper() != "ALL":
        stmt = stmt.where(CorrelationWarning.severity == severity.strip().upper())
    if warning_type and warning_type.strip() and warning_type.upper() != "ALL":
        stmt = stmt.where(CorrelationWarning.warning_type == warning_type.strip().upper())

    rows = list(
        db.scalars(
            stmt.order_by(CorrelationWarning.created_at.desc(), CorrelationWarning.id.desc())
        ).all()
    )
    return CorrelationWarningsListResponse(
        items=[CorrelationWarningResponse.model_validate(w) for w in rows],
        total=len(rows),
    )


def get_correlation_conflicts(
    db: Session,
    current_user: User,
    investigation_id: int,
    correlation_id: int,
) -> CorrelationConflictsResponse:
    """Return detected conflicts affecting a specific relationship."""
    detail = get_correlation_detail(db, current_user, investigation_id, correlation_id)
    return CorrelationConflictsResponse(
        relationship_id=detail.id,
        investigation_id=detail.investigation_id,
        conflict_status=detail.conflict_status,
        items=detail.conflicts,
        total=len(detail.conflicts),
    )


def list_correlation_review_history(
    db: Session,
    current_user: User,
    investigation_id: int,
    correlation_id: int,
) -> CorrelationReviewHistoryListResponse:
    """Return immutable analyst review history for a relationship."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    rel_exists = db.scalar(
        select(CorrelationRelationship.id).where(
            CorrelationRelationship.id == correlation_id,
            CorrelationRelationship.investigation_id == investigation.id,
        )
    )
    if not rel_exists:
        raise AppException(
            status_code=404,
            code="CORRELATION_NOT_FOUND",
            message="Correlation relationship not found.",
        )

    rows = list(
        db.scalars(
            select(CorrelationReviewHistory)
            .options(selectinload(CorrelationReviewHistory.reviewer))
            .where(
                CorrelationReviewHistory.relationship_id == correlation_id,
                CorrelationReviewHistory.investigation_id == investigation.id,
            )
            .order_by(
                CorrelationReviewHistory.reviewed_at_utc.desc(),
                CorrelationReviewHistory.id.desc(),
            )
        ).all()
    )
    return CorrelationReviewHistoryListResponse(
        relationship_id=correlation_id,
        investigation_id=investigation.id,
        items=[CorrelationReviewHistoryResponse.model_validate(r) for r in rows],
        total=len(rows),
    )


def get_source_reliability_policy(
    db: Session,
    current_user: User,
    investigation_id: int,
) -> SourceReliabilityPolicyResponse:
    """Return configurable source reliability/freshness policies and sources seen in the case."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    observed_names = sorted(
        {
            name
            for name in db.scalars(
                select(EvidenceRecord.source_name).where(
                    EvidenceRecord.investigation_id == investigation.id
                )
            ).all()
            if name
        }
    )
    observed_sources = [
        {
            "source_name": name,
            "underlying_provider": get_source_profile(name).underlying_provider,
            "display_name": get_source_profile(name).display_name,
            "reliability_category": get_source_profile(name).reliability_category.value,
            "is_primary_source": get_source_profile(name).is_primary_source,
            "reliability_weight": get_source_profile(name).reliability_weight,
        }
        for name in observed_names
    ]
    descriptor = serialize_policy_descriptor()
    return SourceReliabilityPolicyResponse(
        investigation_id=investigation.id,
        observed_sources=observed_sources,
        sources=descriptor["sources"],
        freshness_policies=descriptor["freshness_policies"],
    )


def review_correlation_relationship(
    db: Session,
    current_user: User,
    investigation_id: int,
    correlation_id: int,
    payload: CorrelationReviewRequest,
) -> CorrelationRelationshipResponse:
    """Enforce mandatory analyst review governance, preserve immutable history, and audit decisions."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)

    reason_text = _validate_review_reason(payload.review_notes)

    rel = db.scalar(
        select(CorrelationRelationship)
        .options(
            selectinload(CorrelationRelationship.warnings),
            selectinload(CorrelationRelationship.reviewer),
        )
        .where(
            CorrelationRelationship.id == correlation_id,
            CorrelationRelationship.investigation_id == investigation.id,
        )
    )
    if not rel:
        raise AppException(
            status_code=404,
            code="CORRELATION_NOT_FOUND",
            message="Correlation relationship not found.",
        )

    evidence_ids = sorted(
        set((rel.source_evidence_ids or []) + (rel.target_evidence_ids or []))
    )
    supporting_rows = list(
        db.scalars(
            select(EvidenceRecord).where(
                EvidenceRecord.investigation_id == investigation.id,
                EvidenceRecord.id.in_(evidence_ids),
            )
        ).all()
    )
    if not evidence_ids or len(supporting_rows) != len(evidence_ids):
        raise AppException(
            status_code=400,
            code="MISSING_SUPPORTING_EVIDENCE",
            message="Cannot finalize review because supporting evidence records are missing or out of scope.",
        )

    # Prevent duplicate identical review submission
    new_status = payload.review_status.value
    if rel.review_status == new_status and (rel.review_notes or "").strip() == reason_text:
        raise AppException(
            status_code=409,
            code="DUPLICATE_REVIEW_SUBMISSION",
            message="An identical review status and reason is already recorded for this relationship.",
        )

    # Confirmation to VERIFIED requires positive supporting evidence (at least one non-failed technical record)
    if new_status == CorrelationReviewStatus.CONFIRMED.value:
        has_positive_supporting = any(
            isinstance(rec.normalized_data, dict)
            and str(rec.normalized_data.get("lookup_status") or "").upper()
            not in {"NO_MATCH", "UNAVAILABLE", "ERROR", "RATE_LIMITED"}
            and bool(rec.normalized_data.get("data"))
            for rec in supporting_rows
        )
        if not has_positive_supporting:
            raise AppException(
                status_code=422,
                code="INSUFFICIENT_PRIMARY_EVIDENCE",
                message="Cannot confirm relationship as VERIFIED without positive supporting technical evidence.",
            )

    previous_status = rel.review_status
    previous_effective_label = (
        rel.effective_confidence_label or EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    )
    calculated_label = (
        rel.confidence_label or EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    )

    if new_status == CorrelationReviewStatus.CONFIRMED.value:
        new_effective_label = EvidenceConfidenceLabel.VERIFIED.value
    elif new_status in {
        CorrelationReviewStatus.DISMISSED_FALSE_LINK.value,
        CorrelationReviewStatus.NEEDS_CORROBORATION.value,
    }:
        new_effective_label = EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    else:
        new_effective_label = calculated_label

    now_utc = datetime.now(timezone.utc)

    history_entry = CorrelationReviewHistory(
        relationship_id=rel.id,
        investigation_id=investigation.id,
        reviewer_id=current_user.id,
        previous_review_status=previous_status,
        new_review_status=new_status,
        previous_confidence_label=previous_effective_label,
        new_confidence_label=new_effective_label,
        calculated_confidence_label=calculated_label,
        reason=reason_text,
        supporting_evidence_ids=evidence_ids,
        reviewed_at_utc=now_utc,
    )
    db.add(history_entry)

    rel.review_status = new_status
    rel.review_notes = reason_text
    rel.reviewed_by = current_user.id
    rel.reviewed_at = now_utc
    rel.effective_confidence_label = new_effective_label

    record_audit_event(
        db,
        user_id=current_user.id,
        action="REVIEW_CORRELATION_RELATIONSHIP",
        resource_type="correlation_relationship",
        resource_id=rel.id,
        details={
            "investigation_id": investigation.id,
            "previous_status": previous_status,
            "new_status": new_status,
            "previous_confidence_label": previous_effective_label,
            "new_confidence_label": new_effective_label,
            "calculated_confidence_label": calculated_label,
            "reason": reason_text,
            "supporting_evidence_ids": evidence_ids,
            "reviewed_at_utc": now_utc.isoformat(),
        },
    )
    db.commit()

    refreshed = db.scalar(
        select(CorrelationRelationship)
        .options(
            selectinload(CorrelationRelationship.warnings),
            selectinload(CorrelationRelationship.reviewer),
        )
        .where(CorrelationRelationship.id == rel.id)
    )
    return CorrelationRelationshipResponse.model_validate(refreshed)
