from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import AppException
from app.models.apk_analysis import APKAnalysis
from app.models.audit_log import AuditLog
from app.models.correlation import (
    CorrelationRelationship,
    CorrelationReviewHistory,
    CorrelationRun,
)
from app.models.evidence import (
    EvidenceCheckpoint,
    EvidenceRecord,
    IntegrityVerificationRecord,
)
from app.models.investigation import Investigation
from app.models.osint_lookup import OsintLookup, OsintLookupResult, OsintRawResponse
from app.models.report import InvestigationReport
from app.models.user import User
from app.schemas.timeline import (
    TimelineActorOption,
    TimelineEventDetailResponse,
    TimelineEventItem,
    TimelineInvestigationBrief,
    TimelineListResponse,
    TimelineNavigationTarget,
    TimelineSummaryResponse,
)
from app.services.investigation_service import _ensure_can_view, _get_investigation_or_404

ALL_TIMELINE_CATEGORIES = [
    "INVESTIGATION",
    "EVIDENCE",
    "OSINT",
    "CORRELATION",
    "ANALYST_ACTIVITY",
]

_INVESTIGATION_AUDIT_ACTIONS = {
    "CREATE_INVESTIGATION",
    "UPDATE_INVESTIGATION",
    "ARCHIVE_INVESTIGATION",
    "ASSIGN_INVESTIGATION_MEMBER",
    "REMOVE_INVESTIGATION_MEMBER",
    "ADD_INVESTIGATION_IDENTIFIER",
    "REMOVE_INVESTIGATION_IDENTIFIER",
}

_CHECKPOINT_AUDIT_ACTIONS = {
    "ACKNOWLEDGE_EXTERNAL_CHECKPOINT",
    "VERIFY_EXTERNAL_CHECKPOINT",
}

_CORRELATION_AUDIT_ACTIONS = {
    "RE_EVALUATE_CORRELATION_CONFIDENCE",
    "AUTO_RE_EVALUATE_ON_NEW_EVIDENCE",
}

_ANALYST_AUDIT_ACTIONS = {
    "EXPORT_GRAPHML",
    "EXPORT_EVIDENCE_LEDGER",
    "EXPORT_REPORT",
    "EXPORT_CROSS_CASE_INTELLIGENCE",
    "EXPORT_EVIDENCE_CHECKPOINT",
    "COPILOT_CHAT",
    "COPILOT_SUMMARY",
    "UPDATE_REPORT",
}

_RELEVANT_AUDIT_ACTIONS = (
    _INVESTIGATION_AUDIT_ACTIONS
    | _CHECKPOINT_AUDIT_ACTIONS
    | _CORRELATION_AUDIT_ACTIONS
    | _ANALYST_AUDIT_ACTIONS
)

_SENSITIVE_KEY_TOKENS = (
    "password",
    "secret",
    "token",
    "api_key",
    "apikey",
    "authorization",
    "cookie",
    "private_key",
)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _sanitize_value(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "[truncated]"
    if isinstance(value, dict):
        cleaned: Dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if any(tok in key_str.lower() for tok in _SENSITIVE_KEY_TOKENS):
                cleaned[key_str] = "[REDACTED]"
            else:
                cleaned[key_str] = _sanitize_value(v, depth + 1)
        return cleaned
    if isinstance(value, list):
        return [_sanitize_value(item, depth + 1) for item in value[:25]]
    if isinstance(value, str) and len(value) > 400:
        return value[:400] + "..."
    return value


def _audit_belongs_to_investigation(
    log: AuditLog,
    investigation_id: int,
    checkpoint_ids: Set[int],
    report_ids: Set[int],
) -> bool:
    details = log.details if isinstance(log.details, dict) else {}
    detail_inv = details.get("investigation_id")
    if detail_inv is not None:
        try:
            return int(detail_inv) == investigation_id
        except (TypeError, ValueError):
            pass

    if log.resource_type in {"investigation", "evidence_export", "graph_export", "copilot_session"}:
        try:
            return log.resource_id is not None and int(log.resource_id) == investigation_id
        except (TypeError, ValueError):
            return False

    if log.resource_type == "evidence_checkpoint":
        try:
            rid = int(log.resource_id) if log.resource_id is not None else None
        except (TypeError, ValueError):
            rid = None
        return rid in checkpoint_ids or rid == investigation_id

    if log.resource_type == "report":
        try:
            rid = int(log.resource_id) if log.resource_id is not None else None
        except (TypeError, ValueError):
            rid = None
        return rid in report_ids

    return False


def _collect_investigation_events(
    db: Session, investigation: Investigation
) -> List[TimelineEventItem]:
    inv_id = investigation.id

    evidences = list(
        db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.investigation_id == inv_id)
            .order_by(EvidenceRecord.id.asc())
        ).all()
    )
    verifications = list(
        db.scalars(
            select(IntegrityVerificationRecord)
            .where(IntegrityVerificationRecord.investigation_id == inv_id)
            .order_by(IntegrityVerificationRecord.id.asc())
        ).all()
    )
    checkpoints = list(
        db.scalars(
            select(EvidenceCheckpoint)
            .where(EvidenceCheckpoint.investigation_id == inv_id)
            .order_by(EvidenceCheckpoint.id.asc())
        ).all()
    )
    lookups = list(
        db.scalars(
            select(OsintLookup)
            .where(OsintLookup.investigation_id == inv_id)
            .order_by(OsintLookup.id.asc())
        ).all()
    )
    lookup_results = list(
        db.scalars(
            select(OsintLookupResult)
            .where(OsintLookupResult.investigation_id == inv_id)
            .order_by(OsintLookupResult.id.asc())
        ).all()
    )
    raw_responses = list(
        db.scalars(
            select(OsintRawResponse)
            .where(OsintRawResponse.investigation_id == inv_id)
            .order_by(OsintRawResponse.id.asc())
        ).all()
    )
    corr_runs = list(
        db.scalars(
            select(CorrelationRun)
            .where(CorrelationRun.investigation_id == inv_id)
            .order_by(CorrelationRun.id.asc())
        ).all()
    )
    corr_rels = list(
        db.scalars(
            select(CorrelationRelationship)
            .where(CorrelationRelationship.investigation_id == inv_id)
            .order_by(CorrelationRelationship.id.asc())
        ).all()
    )
    corr_reviews = list(
        db.scalars(
            select(CorrelationReviewHistory)
            .where(CorrelationReviewHistory.investigation_id == inv_id)
            .order_by(CorrelationReviewHistory.id.asc())
        ).all()
    )
    reports = list(
        db.scalars(
            select(InvestigationReport)
            .where(InvestigationReport.investigation_id == inv_id)
            .order_by(InvestigationReport.id.asc())
        ).all()
    )
    apk_analyses = list(
        db.scalars(
            select(APKAnalysis)
            .where(APKAnalysis.investigation_id == inv_id)
            .order_by(APKAnalysis.id.asc())
        ).all()
    )
    audit_logs = list(
        db.scalars(
            select(AuditLog)
            .where(AuditLog.action.in_(_RELEVANT_AUDIT_ACTIONS))
            .order_by(AuditLog.id.asc())
        ).all()
    )

    valid_evidence_ids = {ev.id for ev in evidences}
    valid_rel_map = {rel.id: rel for rel in corr_rels}
    valid_report_ids = {rpt.id for rpt in reports}
    checkpoint_ids = {cp.id for cp in checkpoints}
    lookup_actor_map = {lk.id: lk.initiated_by for lk in lookups}
    lookup_type_map = {lk.id: lk.identifier_type for lk in lookups}
    result_indicator_map = {res.id: res.indicator for res in lookup_results}

    inv_audits = [
        log
        for log in audit_logs
        if _audit_belongs_to_investigation(log, inv_id, checkpoint_ids, valid_report_ids)
    ]

    # Preload all referenced users in a single batch query to avoid N+1 queries
    actor_ids: Set[int] = {investigation.created_by}
    for row in evidences:
        actor_ids.add(row.created_by)
    for row in verifications:
        actor_ids.add(row.verified_by)
    for row in checkpoints:
        actor_ids.add(row.created_by)
    for row in lookups:
        actor_ids.add(row.initiated_by)
    for row in corr_runs:
        actor_ids.add(row.initiated_by)
    for row in corr_rels:
        if row.reviewed_by:
            actor_ids.add(row.reviewed_by)
    for row in corr_reviews:
        actor_ids.add(row.reviewer_id)
    for row in reports:
        actor_ids.add(row.created_by)
    for row in apk_analyses:
        actor_ids.add(row.uploaded_by)
    for row in inv_audits:
        if row.user_id:
            actor_ids.add(row.user_id)

    users_map: Dict[int, User] = {}
    if actor_ids:
        for u in db.scalars(select(User).where(User.id.in_(actor_ids))).all():
            users_map[u.id] = u

    def _actor_name(uid: Optional[int]) -> Optional[str]:
        if uid is None:
            return None
        user_obj = users_map.get(uid)
        if not user_obj:
            return f"User #{uid}"
        return user_obj.full_name

    raw_events: List[Tuple[datetime, int, TimelineEventItem]] = []
    has_create_audit = False
    has_checkpoint_verify_audit = False

    # 1. Audit log events (investigation lifecycle, checkpoint verify/ack, exports, re-eval)
    for log in inv_audits:
        details = _sanitize_value(log.details or {})
        ts = _as_utc(log.timestamp)
        actor_id = log.user_id
        actor_name = _actor_name(actor_id)
        act = log.action

        if act == "CREATE_INVESTIGATION":
            has_create_audit = True
            raw_events.append((
                ts,
                10,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="INVESTIGATION_CREATED",
                    category="INVESTIGATION",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="Investigation Created",
                    description=f"Case {investigation.case_reference} initialized: {investigation.case_title}.",
                    status=investigation.status,
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=investigation.case_reference,
                    navigation=TimelineNavigationTarget(
                        route=f"/investigations/{inv_id}",
                        label="Open Case Overview",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "UPDATE_INVESTIGATION":
            changed = details.get("changed_fields") or []
            if "status" in changed:
                etype = "INVESTIGATION_STATUS_CHANGED"
                title = "Investigation Status Changed"
                desc = f"Updated fields: {', '.join(changed)}. Current status: {details.get('status', investigation.status)}."
            else:
                etype = "INVESTIGATION_UPDATED"
                title = "Investigation Metadata Updated"
                desc = (
                    f"Updated case fields: {', '.join(changed)}."
                    if changed
                    else "Investigation record updated."
                )
            raw_events.append((
                ts,
                15,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type=etype,
                    category="INVESTIGATION",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title=title,
                    description=desc,
                    status=str(details.get("status") or investigation.status),
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=investigation.case_reference,
                    navigation=TimelineNavigationTarget(
                        route=f"/investigations/{inv_id}",
                        label="Open Case Overview",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "ARCHIVE_INVESTIGATION":
            raw_events.append((
                ts,
                16,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="INVESTIGATION_STATUS_CHANGED",
                    category="INVESTIGATION",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="Investigation Archived",
                    description=f"Status transitioned from {details.get('previous_status', 'UNKNOWN')} to {details.get('new_status', 'ARCHIVED')}.",
                    status=str(details.get("new_status") or "ARCHIVED"),
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=investigation.case_reference,
                    navigation=TimelineNavigationTarget(
                        route=f"/investigations/{inv_id}",
                        label="Open Case Overview",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "ASSIGN_INVESTIGATION_MEMBER":
            target_uid = details.get("target_user_id")
            perm = details.get("permission", "VIEWER")
            raw_events.append((
                ts,
                18,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="MEMBER_ASSIGNED",
                    category="INVESTIGATION",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="Investigation Member Assigned",
                    description=f"Assigned user #{target_uid} with {perm} permission.",
                    status=str(perm),
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=f"User #{target_uid}",
                    navigation=TimelineNavigationTarget(
                        route=f"/investigations/{inv_id}",
                        label="Manage Case Members",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "REMOVE_INVESTIGATION_MEMBER":
            target_uid = details.get("target_user_id")
            raw_events.append((
                ts,
                19,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="MEMBER_REMOVED",
                    category="INVESTIGATION",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="Investigation Member Removed",
                    description=f"Removed user #{target_uid} from investigation access list.",
                    status="REMOVED",
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=f"User #{target_uid}",
                    navigation=TimelineNavigationTarget(
                        route=f"/investigations/{inv_id}",
                        label="Manage Case Members",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "ADD_INVESTIGATION_IDENTIFIER":
            raw_events.append((
                ts,
                20,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="INVESTIGATION_METADATA_UPDATED",
                    category="INVESTIGATION",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="Case Identifier Linked",
                    description=f"Added {details.get('identifier_type', 'IDENTIFIER')} ({details.get('validation_status', 'VALID')}) to case.",
                    status=str(details.get("validation_status") or "VALID"),
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=str(details.get("identifier_type") or "IDENTIFIER"),
                    navigation=TimelineNavigationTarget(
                        route=f"/analyzer?investigationId={inv_id}",
                        label="Open Identifier Analyzer",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "REMOVE_INVESTIGATION_IDENTIFIER":
            raw_events.append((
                ts,
                21,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="INVESTIGATION_METADATA_UPDATED",
                    category="INVESTIGATION",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="Case Identifier Removed",
                    description=f"Removed {details.get('identifier_type', 'IDENTIFIER')} from case scope.",
                    status="REMOVED",
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=str(details.get("identifier_type") or "IDENTIFIER"),
                    navigation=TimelineNavigationTarget(
                        route=f"/analyzer?investigationId={inv_id}",
                        label="Open Identifier Analyzer",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "ACKNOWLEDGE_EXTERNAL_CHECKPOINT":
            cp_uid = details.get("checkpoint_uid", f"CP-{log.resource_id}")
            raw_events.append((
                ts,
                38,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="CHECKPOINT_ACKNOWLEDGED",
                    category="EVIDENCE",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="External Checkpoint Recorded",
                    description=f"Recorded external checkpoint reference for {cp_uid}.",
                    status="ACKNOWLEDGED",
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=str(cp_uid),
                    navigation=TimelineNavigationTarget(
                        route=f"/evidence?investigationId={inv_id}",
                        label="Open Evidence Integrity",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "VERIFY_EXTERNAL_CHECKPOINT":
            has_checkpoint_verify_audit = True
            cmp_status = str(details.get("comparison_status") or "CANNOT_VERIFY")
            raw_events.append((
                ts,
                39,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="CHECKPOINT_VERIFIED",
                    category="EVIDENCE",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="External Checkpoint Verified",
                    description=f"Imported checkpoint comparison status: {cmp_status}.",
                    status=cmp_status,
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=str(details.get("imported_checkpoint_hash") or "")[:12] or None,
                    navigation=TimelineNavigationTarget(
                        route=f"/evidence?investigationId={inv_id}",
                        label="Open Evidence Integrity",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act in {"RE_EVALUATE_CORRELATION_CONFIDENCE", "AUTO_RE_EVALUATE_ON_NEW_EVIDENCE"}:
            raw_events.append((
                ts,
                55,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="CORRELATION_RE_EVALUATED",
                    category="CORRELATION",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="Correlation Confidence Re-evaluated",
                    description=(
                        f"Re-evaluated {details.get('updated_count', 0)} relationship(s)."
                        if act == "RE_EVALUATE_CORRELATION_CONFIDENCE"
                        else f"Automatically re-evaluated {details.get('re_evaluated_relationships', 0)} relationship(s) after new evidence arrived."
                    ),
                    status="RE_EVALUATED",
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=investigation.case_reference,
                    navigation=TimelineNavigationTarget(
                        route=f"/correlations?investigationId={inv_id}",
                        label="Open Correlation Workspace",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "EXPORT_GRAPHML":
            raw_events.append((
                ts,
                72,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="GRAPHML_EXPORTED",
                    category="ANALYST_ACTIVITY",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="GraphML Exported",
                    description=f"Exported GraphML ({details.get('node_count', 0)} nodes, {details.get('edge_count', 0)} edges).",
                    status="EXPORTED",
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label="GraphML",
                    navigation=TimelineNavigationTarget(
                        route=f"/graph?investigationId={inv_id}",
                        label="Open Investigation Graph",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "EXPORT_EVIDENCE_LEDGER":
            fmt = str(details.get("format") or "json").upper()
            raw_events.append((
                ts,
                73,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="EVIDENCE_EXPORTED",
                    category="ANALYST_ACTIVITY",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title=f"Evidence Ledger Exported ({fmt})",
                    description=f"Exported {details.get('record_count', 0)} evidence record(s) in {fmt} format (integrity: {details.get('integrity_status', 'UNKNOWN')}).",
                    status=str(details.get("integrity_status") or "EXPORTED"),
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=f"Evidence {fmt}",
                    navigation=TimelineNavigationTarget(
                        route=f"/evidence?investigationId={inv_id}",
                        label="Open Evidence Ledger",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "EXPORT_REPORT":
            rid = int(log.resource_id) if log.resource_id and str(log.resource_id).isdigit() else None
            fmt = str(details.get("format") or "pdf").upper()
            can_nav = rid is not None and rid in valid_report_ids
            raw_events.append((
                ts,
                74,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="REPORT_EXPORTED",
                    category="ANALYST_ACTIVITY",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title=f"Investigation Report Exported ({fmt})",
                    description=f"Exported report #{rid or '?'} as {fmt}.",
                    status="EXPORTED",
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=f"RPT-{rid}" if rid else "Report Export",
                    related_report_id=rid,
                    navigation=TimelineNavigationTarget(
                        route=f"/investigations/{inv_id}/reports/{rid}" if can_nav else f"/reports?investigationId={inv_id}",
                        label="Open Report Preview" if can_nav else "Open Reports",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "EXPORT_CROSS_CASE_INTELLIGENCE":
            raw_events.append((
                ts,
                75,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="CROSS_CASE_EXPORTED",
                    category="ANALYST_ACTIVITY",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="Cross-Case Intelligence Exported",
                    description=f"Exported {details.get('exported_indicator_count', 0)} scoped cross-case indicator match(es).",
                    status="EXPORTED",
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label="Cross-Case JSON",
                    navigation=TimelineNavigationTarget(
                        route=f"/cross-case?investigationId={inv_id}",
                        label="Open Cross-Case Intelligence",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "EXPORT_EVIDENCE_CHECKPOINT":
            raw_events.append((
                ts,
                76,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="CHECKPOINT_EXPORTED",
                    category="ANALYST_ACTIVITY",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="Evidence Checkpoint Exported",
                    description=f"Exported offline checkpoint snapshot {details.get('checkpoint_uid', '')}.",
                    status="EXPORTED",
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=str(details.get("checkpoint_uid") or "Checkpoint"),
                    navigation=TimelineNavigationTarget(
                        route=f"/evidence?investigationId={inv_id}",
                        label="Open Evidence Integrity",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act in {"COPILOT_CHAT", "COPILOT_SUMMARY"}:
            raw_events.append((
                ts,
                78,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="COPILOT_ANALYST_QUERY",
                    category="ANALYST_ACTIVITY",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="AI Copilot Case Inquiry" if act == "COPILOT_CHAT" else "AI Copilot Summary Drafted",
                    description=f"Evidence-backed copilot response (provider: {details.get('provider', 'deterministic')}).",
                    status="COMPLETED",
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label="AI Copilot",
                    navigation=TimelineNavigationTarget(
                        route=f"/copilot?investigationId={inv_id}",
                        label="Open AI Copilot",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))
        elif act == "UPDATE_REPORT":
            rid = int(log.resource_id) if log.resource_id and str(log.resource_id).isdigit() else None
            can_nav = rid is not None and rid in valid_report_ids
            raw_events.append((
                ts,
                79,
                TimelineEventItem(
                    event_id=f"audit-{log.id}",
                    event_type="REPORT_UPDATED",
                    category="ANALYST_ACTIVITY",
                    investigation_id=inv_id,
                    timestamp_utc=ts,
                    actor_id=actor_id,
                    actor_name=actor_name,
                    title="Investigation Report Updated",
                    description=f"Updated report #{rid or '?'} status/notes ({details.get('status', 'DRAFT')}).",
                    status=str(details.get("status") or "UPDATED"),
                    source_table="audit_logs",
                    original_record_id=str(log.id),
                    reference_label=f"RPT-{rid}" if rid else "Report",
                    related_report_id=rid,
                    navigation=TimelineNavigationTarget(
                        route=f"/investigations/{inv_id}/reports/{rid}" if can_nav else f"/reports?investigationId={inv_id}",
                        label="Open Report Preview" if can_nav else "Open Reports",
                        available=True,
                    ),
                    metadata=details,
                ),
            ))

    # Fallback investigation created event if row was seeded without audit log
    if not has_create_audit:
        ts = _as_utc(investigation.created_at)
        raw_events.append((
            ts,
            10,
            TimelineEventItem(
                event_id=f"investigation-{investigation.id}-created",
                event_type="INVESTIGATION_CREATED",
                category="INVESTIGATION",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=investigation.created_by,
                actor_name=_actor_name(investigation.created_by),
                title="Investigation Created",
                description=f"Case {investigation.case_reference} initialized: {investigation.case_title}.",
                status=investigation.status,
                source_table="investigations",
                original_record_id=str(investigation.id),
                reference_label=investigation.case_reference,
                navigation=TimelineNavigationTarget(
                    route=f"/investigations/{inv_id}",
                    label="Open Case Overview",
                    available=True,
                ),
                metadata={
                    "case_reference": investigation.case_reference,
                    "status": investigation.status,
                },
            ),
        ))

    # 2. Evidence Ledger events
    for ev in evidences:
        ts = _as_utc(ev.created_at)
        ev_label = f"EV-{ev.id:04d}"
        is_failed = ev.record_category == "FAILED_LOOKUP"
        raw_events.append((
            ts,
            30,
            TimelineEventItem(
                event_id=f"evidence-{ev.id}",
                event_type="EVIDENCE_CREATED",
                category="EVIDENCE",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=ev.created_by,
                actor_name=_actor_name(ev.created_by),
                title=(
                    f"Failed Lookup Preserved ({ev.source_name})"
                    if is_failed
                    else f"Evidence Preserved ({ev.source_name})"
                ),
                description=f"{ev_label} [{ev.evidence_type}] for {ev.original_indicator} · category {ev.record_category} ({ev.lookup_status}).",
                status=ev.lookup_status,
                source_table="evidence_records",
                original_record_id=str(ev.id),
                reference_label=ev_label,
                related_evidence_ids=[ev.id],
                source_references=[ev.source_reference] if ev.source_reference else [],
                navigation=TimelineNavigationTarget(
                    route=f"/evidence?investigationId={inv_id}&evidenceId={ev.id}",
                    label="Open Evidence Record",
                    available=True,
                ),
                metadata={
                    "evidence_type": ev.evidence_type,
                    "source_name": ev.source_name,
                    "original_indicator": ev.original_indicator,
                    "record_category": ev.record_category,
                    "lookup_status": ev.lookup_status,
                    "collected_at_utc": _as_utc(ev.collected_at_utc).isoformat(),
                    "content_hash": ev.content_hash,
                    "previous_chain_hash": ev.previous_chain_hash,
                    "chain_hash": ev.chain_hash,
                },
            ),
        ))

    for vr in verifications:
        ts = _as_utc(vr.verified_at_utc)
        failed = vr.verification_status != "INTACT"
        raw_events.append((
            ts,
            35,
            TimelineEventItem(
                event_id=f"verification-{vr.id}",
                event_type="EVIDENCE_VERIFICATION_FAILED" if failed else "EVIDENCE_VERIFIED",
                category="EVIDENCE",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=vr.verified_by,
                actor_name=_actor_name(vr.verified_by),
                title=(
                    "Evidence Integrity Verification Failed"
                    if failed
                    else "Evidence Ledger Verified Intact"
                ),
                description=vr.verification_summary,
                status=vr.verification_status,
                source_table="integrity_verification_records",
                original_record_id=str(vr.id),
                reference_label=f"VERIFY-{vr.id:04d}",
                related_evidence_ids=(
                    [vr.first_failed_evidence_id]
                    if vr.first_failed_evidence_id and vr.first_failed_evidence_id in valid_evidence_ids
                    else []
                ),
                navigation=TimelineNavigationTarget(
                    route=f"/evidence?investigationId={inv_id}",
                    label="Open Evidence Integrity",
                    available=True,
                ),
                metadata={
                    "verification_status": vr.verification_status,
                    "first_failed_evidence_id": vr.first_failed_evidence_id,
                },
            ),
        ))

    for cp in checkpoints:
        ts = _as_utc(cp.created_at_utc)
        raw_events.append((
            ts,
            36,
            TimelineEventItem(
                event_id=f"checkpoint-{cp.id}",
                event_type="CHECKPOINT_CREATED",
                category="EVIDENCE",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=cp.created_by,
                actor_name=_actor_name(cp.created_by),
                title="Evidence Integrity Checkpoint Created",
                description=f"Snapshot {cp.checkpoint_uid} anchored {cp.evidence_count} evidence record(s) at chain hash {cp.final_chain_hash[:16]}...",
                status=cp.last_compared_status or "CREATED",
                source_table="evidence_checkpoints",
                original_record_id=str(cp.id),
                reference_label=cp.checkpoint_uid,
                related_evidence_ids=(
                    [cp.chain_tip_evidence_id]
                    if cp.chain_tip_evidence_id and cp.chain_tip_evidence_id in valid_evidence_ids
                    else []
                ),
                navigation=TimelineNavigationTarget(
                    route=f"/evidence?investigationId={inv_id}",
                    label="Open Evidence Integrity",
                    available=True,
                ),
                metadata={
                    "checkpoint_uid": cp.checkpoint_uid,
                    "evidence_count": cp.evidence_count,
                    "final_chain_hash": cp.final_chain_hash,
                    "checkpoint_hash": cp.checkpoint_hash,
                    "external_reference": cp.external_reference,
                },
            ),
        ))
        if cp.last_compared_at_utc and not has_checkpoint_verify_audit:
            cmp_ts = _as_utc(cp.last_compared_at_utc)
            raw_events.append((
                cmp_ts,
                39,
                TimelineEventItem(
                    event_id=f"checkpoint-verify-{cp.id}",
                    event_type="CHECKPOINT_VERIFIED",
                    category="EVIDENCE",
                    investigation_id=inv_id,
                    timestamp_utc=cmp_ts,
                    actor_id=cp.created_by,
                    actor_name=_actor_name(cp.created_by),
                    title="External Checkpoint Verified",
                    description=f"Checkpoint {cp.checkpoint_uid} comparison status: {cp.last_compared_status}.",
                    status=cp.last_compared_status,
                    source_table="evidence_checkpoints",
                    original_record_id=str(cp.id),
                    reference_label=cp.checkpoint_uid,
                    navigation=TimelineNavigationTarget(
                        route=f"/evidence?investigationId={inv_id}",
                        label="Open Evidence Integrity",
                        available=True,
                    ),
                    metadata={"checkpoint_uid": cp.checkpoint_uid},
                ),
            ))

    # 3. OSINT events
    for lk in lookups:
        ts = _as_utc(lk.created_at)
        sources_list = lk.requested_sources if isinstance(lk.requested_sources, list) else []
        raw_events.append((
            ts,
            40,
            TimelineEventItem(
                event_id=f"osint-lookup-{lk.id}",
                event_type="OSINT_LOOKUP_INITIATED",
                category="OSINT",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=lk.initiated_by,
                actor_name=_actor_name(lk.initiated_by),
                title="OSINT Lookup Initiated",
                description=f"Passive lookup for {lk.identifier_type} {lk.normalized_value} across {len(sources_list)} source(s): {', '.join(sources_list)}.",
                status="INITIATED",
                source_table="osint_lookups",
                original_record_id=str(lk.id),
                reference_label=lk.normalized_value,
                navigation=TimelineNavigationTarget(
                    route=f"/osint?investigationId={inv_id}",
                    label="Open OSINT Lookup",
                    available=True,
                ),
                metadata={
                    "identifier_type": lk.identifier_type,
                    "original_value": lk.original_value,
                    "normalized_value": lk.normalized_value,
                    "requested_sources": sources_list,
                },
            ),
        ))

    for res in lookup_results:
        ts = _as_utc(res.collected_at_utc)
        uid = lookup_actor_map.get(res.lookup_id)
        status = res.lookup_status
        if status == "SUCCESS":
            etype = "OSINT_LOOKUP_COMPLETED"
            title = f"OSINT Result ({res.source_name})"
        elif status == "NO_MATCH":
            etype = "OSINT_LOOKUP_NO_MATCH"
            title = f"OSINT No Match ({res.source_name})"
        elif status == "RATE_LIMITED":
            etype = "OSINT_LOOKUP_RATE_LIMITED"
            title = f"OSINT Rate Limited ({res.source_name})"
        elif status == "TIMEOUT":
            etype = "OSINT_LOOKUP_TIMEOUT"
            title = f"OSINT Lookup Timed Out ({res.source_name})"
        else:
            etype = "OSINT_LOOKUP_FAILED"
            title = f"OSINT Lookup Failed ({res.source_name})"

        desc = f"{res.source_name} returned {status} for {res.indicator}."
        if res.error_message:
            desc += f" Detail: {_sanitize_value(res.error_message)}"

        raw_events.append((
            ts,
            42,
            TimelineEventItem(
                event_id=f"osint-result-{res.id}",
                event_type=etype,
                category="OSINT",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=uid,
                actor_name=_actor_name(uid),
                title=title,
                description=desc,
                status=status,
                source_table="osint_lookup_results",
                original_record_id=str(res.id),
                reference_label=f"{res.source_name} · {status}",
                source_references=[res.source_reference] if res.source_reference else [],
                navigation=TimelineNavigationTarget(
                    route=f"/osint?investigationId={inv_id}",
                    label="Open OSINT Workspace",
                    available=True,
                ),
                metadata={
                    "lookup_id": res.lookup_id,
                    "identifier_type": lookup_type_map.get(res.lookup_id),
                    "source_name": res.source_name,
                    "indicator": res.indicator,
                    "lookup_status": status,
                    "source_reference": res.source_reference,
                    "error_message": _sanitize_value(res.error_message),
                },
            ),
        ))

    for rr in raw_responses:
        ts = _as_utc(rr.lookup_timestamp_utc)
        uid = lookup_actor_map.get(rr.lookup_id)
        indicator_val = result_indicator_map.get(rr.osint_result_id, "")
        raw_events.append((
            ts,
            45,
            TimelineEventItem(
                event_id=f"raw-response-{rr.id}",
                event_type="RAW_RESPONSE_PRESERVED",
                category="OSINT",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=uid,
                actor_name=_actor_name(uid),
                title=f"Raw OSINT Response Preserved ({rr.provider_name})",
                description=f"Captured {rr.response_format} payload ({rr.stored_byte_size} bytes) for {indicator_val or rr.lookup_type} with SHA-256 {rr.response_sha256[:16]}...",
                status=rr.lookup_status,
                source_table="osint_raw_responses",
                original_record_id=str(rr.id),
                reference_label=f"RAW-{rr.id}",
                navigation=TimelineNavigationTarget(
                    route=f"/osint?investigationId={inv_id}",
                    label="Open OSINT History",
                    available=True,
                ),
                metadata={
                    "provider_name": rr.provider_name,
                    "connector_name": rr.connector_name,
                    "response_format": rr.response_format,
                    "content_type": rr.content_type,
                    "http_status_code": rr.http_status_code,
                    "response_sha256": rr.response_sha256,
                    "stored_byte_size": rr.stored_byte_size,
                    "is_truncated": rr.is_truncated,
                },
            ),
        ))

    # 4. Correlation & Review events
    run_actor_map = {run.id: run.initiated_by for run in corr_runs}
    for run in corr_runs:
        ts = _as_utc(run.created_at)
        raw_events.append((
            ts,
            50,
            TimelineEventItem(
                event_id=f"corr-run-{run.id}",
                event_type="CORRELATION_RUN_EXECUTED",
                category="CORRELATION",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=run.initiated_by,
                actor_name=_actor_name(run.initiated_by),
                title="Correlation Analysis Run",
                description=run.summary,
                status=run.status,
                source_table="correlation_runs",
                original_record_id=str(run.id),
                reference_label=f"RUN-{run.id}",
                navigation=TimelineNavigationTarget(
                    route=f"/correlations?investigationId={inv_id}",
                    label="Open Correlation Workspace",
                    available=True,
                ),
                metadata={
                    "status": run.status,
                    "evidence_count": run.evidence_count,
                    "relationships_found": run.relationships_found,
                    "warnings_found": run.warnings_found,
                },
            ),
        ))

    for rel in corr_rels:
        ts = _as_utc(rel.created_at)
        uid = run_actor_map.get(rel.run_id)
        ev_refs = sorted({
            eid
            for eid in list(rel.source_evidence_ids or []) + list(rel.target_evidence_ids or [])
            if eid in valid_evidence_ids
        })
        raw_events.append((
            ts,
            52,
            TimelineEventItem(
                event_id=f"corr-rel-{rel.id}",
                event_type="CORRELATION_CREATED",
                category="CORRELATION",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=uid,
                actor_name=_actor_name(uid),
                title=f"Relationship Detected ({rel.rule_name})",
                description=f"{rel.source_indicator} <-> {rel.target_indicator} classified as {rel.confidence_label}.",
                status=rel.review_status,
                source_table="correlation_relationships",
                original_record_id=str(rel.id),
                reference_label=f"CORR-{rel.id}",
                related_evidence_ids=ev_refs,
                related_correlation_id=rel.id,
                confidence_label=rel.effective_confidence_label,
                source_references=list(rel.source_references or []),
                navigation=TimelineNavigationTarget(
                    route=f"/correlations?investigationId={inv_id}&relationshipId={rel.id}",
                    label="Open Relationship Detail",
                    available=True,
                ),
                metadata={
                    "rule_id": rel.rule_id,
                    "rule_name": rel.rule_name,
                    "source_indicator": rel.source_indicator,
                    "target_indicator": rel.target_indicator,
                    "calculated_confidence_label": rel.confidence_label,
                    "effective_confidence_label": rel.effective_confidence_label,
                    "review_status": rel.review_status,
                    "freshness_status": rel.freshness_status,
                    "conflict_status": rel.conflict_status,
                },
            ),
        ))

    for rev in corr_reviews:
        ts = _as_utc(rev.reviewed_at_utc)
        rel = valid_rel_map.get(rev.relationship_id)
        if rev.new_review_status == "CONFIRMED":
            etype = "RELATIONSHIP_CONFIRMED"
            title = "Relationship Confirmed by Analyst"
        elif rev.new_review_status == "DISMISSED_FALSE_LINK":
            etype = "RELATIONSHIP_REJECTED"
            title = "Relationship Rejected as False Link"
        else:
            etype = "RELATIONSHIP_REVIEW_UPDATED"
            title = "Relationship Review Updated"

        pair_text = (
            f"{rel.source_indicator} <-> {rel.target_indicator}"
            if rel
            else f"Relationship #{rev.relationship_id}"
        )
        conf_note = (
            f" Confidence: {rev.previous_confidence_label} -> {rev.new_confidence_label}."
            if rev.previous_confidence_label != rev.new_confidence_label
            else f" Confidence: {rev.new_confidence_label}."
        )
        ev_refs = [eid for eid in (rev.supporting_evidence_ids or []) if eid in valid_evidence_ids]
        raw_events.append((
            ts,
            58,
            TimelineEventItem(
                event_id=f"corr-review-{rev.id}",
                event_type=etype,
                category="CORRELATION",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=rev.reviewer_id,
                actor_name=_actor_name(rev.reviewer_id),
                title=title,
                description=f"{pair_text}: {rev.previous_review_status} -> {rev.new_review_status}.{conf_note} Reason: {rev.reason}",
                status=rev.new_review_status,
                source_table="correlation_review_history",
                original_record_id=str(rev.id),
                reference_label=f"CORR-{rev.relationship_id}",
                related_evidence_ids=ev_refs,
                related_correlation_id=rev.relationship_id if rel else None,
                confidence_label=rev.new_confidence_label,
                source_references=list(rel.source_references or []) if rel else [],
                navigation=TimelineNavigationTarget(
                    route=f"/correlations?investigationId={inv_id}&relationshipId={rev.relationship_id}",
                    label="Inspect Review History",
                    available=rel is not None,
                ),
                metadata={
                    "relationship_id": rev.relationship_id,
                    "previous_review_status": rev.previous_review_status,
                    "new_review_status": rev.new_review_status,
                    "previous_confidence_label": rev.previous_confidence_label,
                    "new_confidence_label": rev.new_confidence_label,
                    "calculated_confidence_label": rev.calculated_confidence_label,
                    "reason": rev.reason,
                },
            ),
        ))

    # 5. Analyst Activity events (reports & APK analyses)
    for rpt in reports:
        ts = _as_utc(rpt.generated_at_utc)
        raw_events.append((
            ts,
            70,
            TimelineEventItem(
                event_id=f"report-{rpt.id}",
                event_type="REPORT_GENERATED",
                category="ANALYST_ACTIVITY",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=rpt.created_by,
                actor_name=_actor_name(rpt.created_by),
                title="Investigation Report Generated",
                description=f"Compiled report '{rpt.title}' (status: {rpt.status}).",
                status=rpt.status,
                source_table="investigation_reports",
                original_record_id=str(rpt.id),
                reference_label=f"RPT-{rpt.id}",
                related_report_id=rpt.id,
                navigation=TimelineNavigationTarget(
                    route=f"/investigations/{inv_id}/reports/{rpt.id}",
                    label="Open Report Preview",
                    available=True,
                ),
                metadata={
                    "title": rpt.title,
                    "status": rpt.status,
                },
            ),
        ))

    for apk in apk_analyses:
        ts = _as_utc(apk.created_at)
        raw_events.append((
            ts,
            71,
            TimelineEventItem(
                event_id=f"apk-{apk.id}",
                event_type="APK_ANALYZED",
                category="ANALYST_ACTIVITY",
                investigation_id=inv_id,
                timestamp_utc=ts,
                actor_id=apk.uploaded_by,
                actor_name=_actor_name(apk.uploaded_by),
                title="Static APK Analysis Completed",
                description=f"Static analysis of {apk.original_filename} ({apk.package_name or 'unknown package'}, SHA-256 {apk.sha256_hash[:16]}...).",
                status=apk.validation_status,
                source_table="apk_analyses",
                original_record_id=str(apk.id),
                reference_label=f"APK-{apk.id}",
                related_evidence_ids=(
                    [apk.evidence_record_id]
                    if apk.evidence_record_id and apk.evidence_record_id in valid_evidence_ids
                    else []
                ),
                navigation=TimelineNavigationTarget(
                    route=f"/apk-analysis?investigationId={inv_id}",
                    label="Open APK Analysis",
                    available=True,
                ),
                metadata={
                    "original_filename": apk.original_filename,
                    "package_name": apk.package_name,
                    "sha256_hash": apk.sha256_hash,
                    "validation_status": apk.validation_status,
                },
            ),
        ))

    # Stable chronological sort (ascending by default): timestamp -> category priority -> event_id
    raw_events.sort(key=lambda tup: (tup[0], tup[1], tup[2].event_id))
    return [item for _, _, item in raw_events]


def _build_summary(events: List[TimelineEventItem]) -> TimelineSummaryResponse:
    by_cat: Dict[str, int] = {cat: 0 for cat in ALL_TIMELINE_CATEGORIES}
    actors_seen: Dict[int, str] = {}
    event_types_seen: Set[str] = set()

    for ev in events:
        by_cat[ev.category] = by_cat.get(ev.category, 0) + 1
        event_types_seen.add(ev.event_type)
        if ev.actor_id is not None and ev.actor_name:
            actors_seen[ev.actor_id] = ev.actor_name

    available_actors = [
        TimelineActorOption(user_id=uid, display_name=name)
        for uid, name in sorted(actors_seen.items(), key=lambda x: x[1].lower())
    ]

    return TimelineSummaryResponse(
        total_events=len(events),
        events_by_category=by_cat,
        first_event_at_utc=events[0].timestamp_utc if events else None,
        latest_event_at_utc=events[-1].timestamp_utc if events else None,
        available_categories=[cat for cat in ALL_TIMELINE_CATEGORIES if by_cat.get(cat, 0) > 0],
        available_event_types=sorted(event_types_seen),
        available_actors=available_actors,
    )


def get_investigation_timeline(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    event_type: Optional[str] = None,
    category: Optional[str] = None,
    start_date: Optional[datetime] = None,
    end_date: Optional[datetime] = None,
    actor_id: Optional[int] = None,
    sort_order: str = "desc",
    page: int = 1,
    page_size: int = 25,
) -> TimelineListResponse:
    """Retrieve normalized, chronologically sorted, RBAC-scoped timeline events."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(db, investigation, current_user)

    normalized_sort = (sort_order or "desc").strip().lower()
    if normalized_sort not in {"asc", "desc"}:
        raise AppException(
            status_code=400,
            code="INVALID_SORT_ORDER",
            message="sort_order must be 'asc' or 'desc'.",
        )

    if category and category.upper() not in ALL_TIMELINE_CATEGORIES:
        raise AppException(
            status_code=400,
            code="INVALID_TIMELINE_CATEGORY",
            message=f"Unsupported timeline category '{category}'.",
        )

    if start_date and end_date and _as_utc(start_date) > _as_utc(end_date):
        raise AppException(
            status_code=400,
            code="INVALID_DATE_RANGE",
            message="start_date must be earlier than or equal to end_date.",
        )

    all_events_asc = _collect_investigation_events(db, investigation)
    summary = _build_summary(all_events_asc)

    filtered = list(all_events_asc)
    if category:
        cat_upper = category.strip().upper()
        filtered = [ev for ev in filtered if ev.category == cat_upper]
    if event_type:
        et_upper = event_type.strip().upper()
        filtered = [ev for ev in filtered if ev.event_type == et_upper]
    if actor_id is not None:
        filtered = [ev for ev in filtered if ev.actor_id == actor_id]
    if start_date:
        start_utc = _as_utc(start_date)
        filtered = [ev for ev in filtered if ev.timestamp_utc >= start_utc]
    if end_date:
        end_utc = _as_utc(end_date)
        filtered = [ev for ev in filtered if ev.timestamp_utc <= end_utc]

    if normalized_sort == "desc":
        filtered.reverse()

    total = len(filtered)
    offset = (page - 1) * page_size
    page_items = filtered[offset : offset + page_size]

    return TimelineListResponse(
        investigation=TimelineInvestigationBrief(
            id=investigation.id,
            case_reference=investigation.case_reference,
            case_title=investigation.case_title,
            status=investigation.status,
            created_at=_as_utc(investigation.created_at),
            updated_at=_as_utc(investigation.updated_at),
        ),
        summary=summary,
        items=page_items,
        total=total,
        page=page,
        page_size=page_size,
    )


def get_timeline_event_detail(
    db: Session,
    current_user: User,
    investigation_id: int,
    event_id: str,
) -> TimelineEventDetailResponse:
    """Return full authorized metadata for a specific timeline event inside an investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(db, investigation, current_user)

    all_events = _collect_investigation_events(db, investigation)
    target = next((ev for ev in all_events if ev.event_id == event_id), None)
    if target is None:
        raise AppException(
            status_code=404,
            code="TIMELINE_EVENT_NOT_FOUND",
            message="Timeline event not found in this investigation.",
        )

    return TimelineEventDetailResponse(
        investigation=TimelineInvestigationBrief(
            id=investigation.id,
            case_reference=investigation.case_reference,
            case_title=investigation.case_title,
            status=investigation.status,
            created_at=_as_utc(investigation.created_at),
            updated_at=_as_utc(investigation.updated_at),
        ),
        event=target,
    )
