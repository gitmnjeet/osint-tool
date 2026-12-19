from datetime import datetime, timedelta, timezone
from typing import Dict, List

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from app.models.apk_analysis import APKAnalysis
from app.models.correlation import CorrelationRelationship, CorrelationRun
from app.models.enums import (
    ConfidenceLevel,
    EvidenceConfidenceLabel,
    InvestigationStatus,
    UserRole,
)
from app.models.evidence import EvidenceRecord
from app.models.investigation import Investigation
from app.models.investigation_identifier import InvestigationIdentifier
from app.models.investigation_member import InvestigationMember
from app.models.report import InvestigationReport
from app.models.user import User
from app.schemas.dashboard import (
    DashboardActivityPointSchema,
    DashboardBreakdownItemSchema,
    DashboardOverviewResponse,
    DashboardRecentActivitySchema,
    DashboardRecentInvestigationSchema,
    DashboardSummarySchema,
)


def _permitted_investigation_ids_subquery(current_user: User):
    """Return a SQLAlchemy selectable yielding investigation IDs visible to the user."""
    if current_user.role == UserRole.ADMIN.value:
        return select(Investigation.id)

    member_subq = select(InvestigationMember.investigation_id).where(
        InvestigationMember.user_id == current_user.id
    )
    return select(Investigation.id).where(
        or_(
            Investigation.created_by == current_user.id,
            Investigation.id.in_(member_subq),
        )
    )


def _date_key(value) -> str:
    return str(value)[:10]


def get_dashboard_overview(
    db: Session,
    current_user: User,
    *,
    days: int = 7,
) -> DashboardOverviewResponse:
    """Compute live, case-scoped dashboard KPIs, distributions, recent cases, and activity."""
    now_utc = datetime.now(timezone.utc)
    permitted_ids = _permitted_investigation_ids_subquery(current_user)

    # 1. Investigation status counts (single grouped SQL query)
    status_rows = db.execute(
        select(Investigation.status, func.count(Investigation.id))
        .where(Investigation.id.in_(permitted_ids))
        .group_by(Investigation.status)
    ).all()
    status_counts: Dict[str, int] = {status_val: int(cnt) for status_val, cnt in status_rows}

    total_investigations = sum(status_counts.values())
    active_investigations = status_counts.get(InvestigationStatus.ACTIVE.value, 0)
    in_review_investigations = status_counts.get(InvestigationStatus.IN_REVIEW.value, 0)
    completed_investigations = status_counts.get(InvestigationStatus.COMPLETED.value, 0)
    archived_investigations = status_counts.get(InvestigationStatus.ARCHIVED.value, 0)

    # 2. Aggregate entity counts scoped strictly to permitted investigations
    total_evidence_records = int(
        db.scalar(
            select(func.count(EvidenceRecord.id)).where(
                EvidenceRecord.investigation_id.in_(permitted_ids)
            )
        )
        or 0
    )
    total_identifiers_analyzed = int(
        db.scalar(
            select(func.count(InvestigationIdentifier.id)).where(
                InvestigationIdentifier.investigation_id.in_(permitted_ids)
            )
        )
        or 0
    )
    total_correlations = int(
        db.scalar(
            select(func.count(CorrelationRelationship.id)).where(
                CorrelationRelationship.investigation_id.in_(permitted_ids)
            )
        )
        or 0
    )
    total_reports = int(
        db.scalar(
            select(func.count(InvestigationReport.id)).where(
                InvestigationReport.investigation_id.in_(permitted_ids)
            )
        )
        or 0
    )

    summary = DashboardSummarySchema(
        total_investigations=total_investigations,
        active_investigations=active_investigations,
        in_review_investigations=in_review_investigations,
        completed_investigations=completed_investigations,
        archived_investigations=archived_investigations,
        total_evidence_records=total_evidence_records,
        total_identifiers_analyzed=total_identifiers_analyzed,
        total_correlations=total_correlations,
        total_reports=total_reports,
    )

    # 3. Daily UTC activity buckets (real DB counts, 0 when empty)
    window_start = (now_utc - timedelta(days=days - 1)).replace(
        hour=0, minute=0, second=0, microsecond=0
    )
    inv_daily_rows = db.execute(
        select(func.date(Investigation.created_at), func.count(Investigation.id))
        .where(
            Investigation.id.in_(permitted_ids),
            Investigation.created_at >= window_start,
        )
        .group_by(func.date(Investigation.created_at))
    ).all()
    ev_daily_rows = db.execute(
        select(func.date(EvidenceRecord.created_at), func.count(EvidenceRecord.id))
        .where(
            EvidenceRecord.investigation_id.in_(permitted_ids),
            EvidenceRecord.created_at >= window_start,
        )
        .group_by(func.date(EvidenceRecord.created_at))
    ).all()
    corr_daily_rows = db.execute(
        select(
            func.date(CorrelationRelationship.created_at),
            func.count(CorrelationRelationship.id),
        )
        .where(
            CorrelationRelationship.investigation_id.in_(permitted_ids),
            CorrelationRelationship.created_at >= window_start,
        )
        .group_by(func.date(CorrelationRelationship.created_at))
    ).all()

    inv_daily = {_date_key(d): int(c) for d, c in inv_daily_rows if d is not None}
    ev_daily = {_date_key(d): int(c) for d, c in ev_daily_rows if d is not None}
    corr_daily = {_date_key(d): int(c) for d, c in corr_daily_rows if d is not None}

    activity_series: List[DashboardActivityPointSchema] = []
    for offset in range(days):
        day_dt = window_start + timedelta(days=offset)
        key = day_dt.strftime("%Y-%m-%d")
        activity_series.append(
            DashboardActivityPointSchema(
                date_utc=key,
                label=day_dt.strftime("%b %d"),
                investigations_opened=inv_daily.get(key, 0),
                evidence_added=ev_daily.get(key, 0),
                correlations_found=corr_daily.get(key, 0),
            )
        )

    # 4. Real correlation confidence breakdown
    conf_rows = db.execute(
        select(CorrelationRelationship.confidence, func.count(CorrelationRelationship.id))
        .where(CorrelationRelationship.investigation_id.in_(permitted_ids))
        .group_by(CorrelationRelationship.confidence)
    ).all()
    conf_counts = {conf_val: int(cnt) for conf_val, cnt in conf_rows}

    confidence_distribution = [
        DashboardBreakdownItemSchema(
            key=ConfidenceLevel.HIGH.value,
            name="High Support",
            value=conf_counts.get(ConfidenceLevel.HIGH.value, 0),
            color="#22C55E",
        ),
        DashboardBreakdownItemSchema(
            key=ConfidenceLevel.MEDIUM.value,
            name="Medium Support",
            value=conf_counts.get(ConfidenceLevel.MEDIUM.value, 0),
            color="#8B5CF6",
        ),
        DashboardBreakdownItemSchema(
            key=ConfidenceLevel.LOW.value,
            name="Low Support",
            value=conf_counts.get(ConfidenceLevel.LOW.value, 0),
            color="#F5B942",
        ),
        DashboardBreakdownItemSchema(
            key=ConfidenceLevel.INSUFFICIENT_DATA.value,
            name="Insufficient Data",
            value=conf_counts.get(ConfidenceLevel.INSUFFICIENT_DATA.value, 0),
            color="#96919F",
        ),
    ]

    label_rows = db.execute(
        select(
            CorrelationRelationship.effective_confidence_label,
            func.count(CorrelationRelationship.id),
        )
        .where(CorrelationRelationship.investigation_id.in_(permitted_ids))
        .group_by(CorrelationRelationship.effective_confidence_label)
    ).all()
    label_counts = {lbl: int(cnt) for lbl, cnt in label_rows}
    confidence_label_distribution = [
        DashboardBreakdownItemSchema(
            key=EvidenceConfidenceLabel.VERIFIED.value,
            name="Verified",
            value=label_counts.get(EvidenceConfidenceLabel.VERIFIED.value, 0),
            color="#22C55E",
        ),
        DashboardBreakdownItemSchema(
            key=EvidenceConfidenceLabel.MATCHING_INDICATOR.value,
            name="Matching Indicator",
            value=label_counts.get(EvidenceConfidenceLabel.MATCHING_INDICATOR.value, 0),
            color="#8B5CF6",
        ),
        DashboardBreakdownItemSchema(
            key=EvidenceConfidenceLabel.UNVERIFIED_LEAD.value,
            name="Unverified Lead",
            value=label_counts.get(EvidenceConfidenceLabel.UNVERIFIED_LEAD.value, 0),
            color="#F5B942",
        ),
    ]

    status_distribution = [
        DashboardBreakdownItemSchema(
            key=InvestigationStatus.ACTIVE.value,
            name="Active",
            value=active_investigations,
            color="#8B5CF6",
        ),
        DashboardBreakdownItemSchema(
            key=InvestigationStatus.IN_REVIEW.value,
            name="In Review",
            value=in_review_investigations,
            color="#EC4899",
        ),
        DashboardBreakdownItemSchema(
            key=InvestigationStatus.COMPLETED.value,
            name="Completed",
            value=completed_investigations,
            color="#22C55E",
        ),
        DashboardBreakdownItemSchema(
            key=InvestigationStatus.ARCHIVED.value,
            name="Archived",
            value=archived_investigations,
            color="#96919F",
        ),
    ]

    # 5. Recent investigations with grouped per-case counts
    recent_inv_rows = list(
        db.scalars(
            select(Investigation)
            .where(Investigation.id.in_(permitted_ids))
            .order_by(Investigation.updated_at.desc(), Investigation.id.desc())
            .limit(5)
        ).all()
    )
    recent_ids = [inv.id for inv in recent_inv_rows]

    ev_by_case: Dict[int, int] = {}
    id_by_case: Dict[int, int] = {}
    corr_by_case: Dict[int, int] = {}
    if recent_ids:
        ev_by_case = {
            cid: int(cnt)
            for cid, cnt in db.execute(
                select(EvidenceRecord.investigation_id, func.count(EvidenceRecord.id))
                .where(EvidenceRecord.investigation_id.in_(recent_ids))
                .group_by(EvidenceRecord.investigation_id)
            ).all()
        }
        id_by_case = {
            cid: int(cnt)
            for cid, cnt in db.execute(
                select(
                    InvestigationIdentifier.investigation_id,
                    func.count(InvestigationIdentifier.id),
                )
                .where(InvestigationIdentifier.investigation_id.in_(recent_ids))
                .group_by(InvestigationIdentifier.investigation_id)
            ).all()
        }
        corr_by_case = {
            cid: int(cnt)
            for cid, cnt in db.execute(
                select(
                    CorrelationRelationship.investigation_id,
                    func.count(CorrelationRelationship.id),
                )
                .where(CorrelationRelationship.investigation_id.in_(recent_ids))
                .group_by(CorrelationRelationship.investigation_id)
            ).all()
        }

    recent_investigations = [
        DashboardRecentInvestigationSchema(
            id=inv.id,
            case_reference=inv.case_reference,
            case_title=inv.case_title,
            status=inv.status,
            updated_at=inv.updated_at,
            created_at=inv.created_at,
            evidence_count=ev_by_case.get(inv.id, 0),
            identifier_count=id_by_case.get(inv.id, 0),
            correlation_count=corr_by_case.get(inv.id, 0),
        )
        for inv in recent_inv_rows
    ]

    # 6. Recent investigation activity feed strictly across permitted cases
    activity_items: List[DashboardRecentActivitySchema] = []

    for inv in db.scalars(
        select(Investigation)
        .where(Investigation.id.in_(permitted_ids))
        .order_by(Investigation.created_at.desc(), Investigation.id.desc())
        .limit(5)
    ).all():
        activity_items.append(
            DashboardRecentActivitySchema(
                event_type="INVESTIGATION_CREATED",
                title=f"Investigation created: {inv.case_title}",
                investigation_id=inv.id,
                case_reference=inv.case_reference,
                timestamp_utc=inv.created_at,
            )
        )

    for ev, case_ref in db.execute(
        select(EvidenceRecord, Investigation.case_reference)
        .join(Investigation, Investigation.id == EvidenceRecord.investigation_id)
        .where(EvidenceRecord.investigation_id.in_(permitted_ids))
        .order_by(EvidenceRecord.created_at.desc(), EvidenceRecord.id.desc())
        .limit(5)
    ).all():
        activity_items.append(
            DashboardRecentActivitySchema(
                event_type="EVIDENCE_ADDED",
                title=f"Evidence EV-{ev.id:04d} ({ev.source_name}) preserved for {ev.original_indicator}",
                investigation_id=ev.investigation_id,
                case_reference=case_ref,
                timestamp_utc=ev.created_at,
            )
        )

    for run, case_ref in db.execute(
        select(CorrelationRun, Investigation.case_reference)
        .join(Investigation, Investigation.id == CorrelationRun.investigation_id)
        .where(CorrelationRun.investigation_id.in_(permitted_ids))
        .order_by(CorrelationRun.created_at.desc(), CorrelationRun.id.desc())
        .limit(5)
    ).all():
        activity_items.append(
            DashboardRecentActivitySchema(
                event_type="CORRELATION_RUN",
                title=f"Correlation run #{run.id}: {run.relationships_found} link(s), {run.warnings_found} warning(s)",
                investigation_id=run.investigation_id,
                case_reference=case_ref,
                timestamp_utc=run.created_at,
            )
        )

    for rep, case_ref in db.execute(
        select(InvestigationReport, Investigation.case_reference)
        .join(Investigation, Investigation.id == InvestigationReport.investigation_id)
        .where(InvestigationReport.investigation_id.in_(permitted_ids))
        .order_by(InvestigationReport.generated_at_utc.desc(), InvestigationReport.id.desc())
        .limit(5)
    ).all():
        activity_items.append(
            DashboardRecentActivitySchema(
                event_type="REPORT_GENERATED",
                title=f"Report compiled: {rep.title} ({rep.status})",
                investigation_id=rep.investigation_id,
                case_reference=case_ref,
                timestamp_utc=rep.generated_at_utc,
            )
        )

    for apk, case_ref in db.execute(
        select(APKAnalysis, Investigation.case_reference)
        .join(Investigation, Investigation.id == APKAnalysis.investigation_id)
        .where(APKAnalysis.investigation_id.in_(permitted_ids))
        .order_by(APKAnalysis.created_at.desc(), APKAnalysis.id.desc())
        .limit(5)
    ).all():
        activity_items.append(
            DashboardRecentActivitySchema(
                event_type="APK_ANALYZED",
                title=f"Static APK analyzed: {apk.package_name or apk.original_filename}",
                investigation_id=apk.investigation_id,
                case_reference=case_ref,
                timestamp_utc=apk.created_at,
            )
        )

    def _sort_ts(item: DashboardRecentActivitySchema) -> datetime:
        ts = item.timestamp_utc
        return ts if ts.tzinfo is not None else ts.replace(tzinfo=timezone.utc)

    activity_items.sort(key=_sort_ts, reverse=True)

    return DashboardOverviewResponse(
        user_role=current_user.role,
        generated_at_utc=now_utc,
        summary=summary,
        activity_series=activity_series,
        confidence_distribution=confidence_distribution,
        confidence_label_distribution=confidence_label_distribution,
        status_distribution=status_distribution,
        recent_investigations=recent_investigations,
        recent_activity=activity_items[:8],
    )
