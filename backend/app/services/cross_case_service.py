import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import AppException
from app.models.correlation import CorrelationRelationship
from app.models.enums import (
    ConflictStatus,
    CorrelationReviewStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
    IdentifierType,
    SourceReliabilityCategory,
)
from app.models.evidence import EvidenceRecord
from app.models.investigation import Investigation
from app.models.investigation_identifier import InvestigationIdentifier
from app.models.user import User
from app.schemas.cross_case import (
    CrossCaseEvidenceRefSchema,
    CrossCaseGraphEdgeSchema,
    CrossCaseGraphNodeSchema,
    CrossCaseGraphResponse,
    CrossCaseIndicatorDetailResponse,
    CrossCaseInvestigationBriefSchema,
    CrossCaseReviewDecisionSchema,
    CrossCaseSharedIndicatorItem,
    CrossCaseSharedIndicatorListResponse,
    CrossCaseSummaryResponse,
    CrossCaseWarningSchema,
)
from app.services.audit_service import record_audit_event
from app.services.correlation.conflict_detector import detect_indicator_conflicts
from app.services.correlation.correlation_rules import ExtractedEvidenceFeatures, extract_features
from app.services.correlation.false_link_detector import (
    CDN_AND_SHARED_HOSTING_KEYWORDS,
    PUBLIC_DNS_OR_MAIL_PROVIDERS,
    SHARED_CDN_IP_PREFIXES,
)
from app.services.correlation.source_reliability import evaluate_sources_and_freshness
from app.services.dashboard_service import _permitted_investigation_ids_subquery
from app.services.evidence_hash import normalize_utc_timestamp
from app.services.identifier_normalizer import validate_and_normalize_identifier
from app.services.investigation_service import _ensure_can_view, _get_investigation_or_404

SUPPORTED_CROSS_CASE_TYPES = {
    IdentifierType.DOMAIN.value,
    IdentifierType.IP_ADDRESS.value,
    IdentifierType.URL.value,
    IdentifierType.FILE_HASH.value,
    IdentifierType.EMAIL.value,
    IdentifierType.USERNAME.value,
}

_FAILED_LOOKUP_STATUSES = {
    "ERROR",
    "RATE_LIMITED",
    "UNAVAILABLE",
    "TIMEOUT",
    "INVALID_RESPONSE",
}

ETHICAL_LIMITATION_NOTE = (
    "Cross-case technical indicator overlap indicates shared or recurring technical attributes across "
    "authorized cases only. It never proves common ownership, threat-actor attribution, identity of "
    "a private person, or malicious intent, and requires independent analyst verification."
)


def _as_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _normalize_value(indicator_type: str, raw_value: str) -> str:
    raw = (raw_value or "").strip()
    if not raw:
        return ""
    try:
        res = validate_and_normalize_identifier(raw, IdentifierType(indicator_type))
        if res.normalized_value:
            return res.normalized_value
    except Exception:
        pass
    if indicator_type in {IdentifierType.URL.value, IdentifierType.USERNAME.value}:
        return raw
    return raw.lower().rstrip(".")


def _make_match_key(indicator_type: str, normalized_value: str) -> str:
    return hashlib.sha256(f"{indicator_type}|{normalized_value}".encode("utf-8")).hexdigest()[:24]


@dataclass
class _CandidateBucket:
    indicator_type: str
    normalized_value: str
    display_value: str
    match_key: str
    investigations: Dict[int, Investigation] = field(default_factory=dict)
    case_link_origins: Dict[int, Set[str]] = field(default_factory=dict)
    case_timestamps: Dict[int, List[datetime]] = field(default_factory=dict)
    case_evidence_ids: Dict[int, Set[int]] = field(default_factory=dict)
    case_identifier_ids: Dict[int, Set[int]] = field(default_factory=dict)
    evidence_records: Dict[int, Tuple[EvidenceRecord, str]] = field(default_factory=dict)
    identifier_records: Dict[int, InvestigationIdentifier] = field(default_factory=dict)


@dataclass
class _EvaluatedMatch:
    bucket: _CandidateBucket
    item: CrossCaseSharedIndicatorItem
    source_reliability_details: List[Dict[str, Any]]
    freshness_details: List[Dict[str, Any]]
    conflicts: List[Dict[str, Any]]
    warnings: List[CrossCaseWarningSchema]
    supporting_evidence: List[CrossCaseEvidenceRefSchema]
    analyst_review_decisions: List[CrossCaseReviewDecisionSchema]


def _add_to_bucket(
    buckets: Dict[Tuple[str, str], _CandidateBucket],
    *,
    indicator_type: str,
    raw_value: str,
    investigation: Investigation,
    link_origin: str,
    timestamp: datetime,
    evidence_record: Optional[EvidenceRecord] = None,
    identifier_record: Optional[InvestigationIdentifier] = None,
) -> None:
    if indicator_type not in SUPPORTED_CROSS_CASE_TYPES:
        return
    norm = _normalize_value(indicator_type, raw_value)
    if not norm:
        return

    key = (indicator_type, norm)
    bucket = buckets.get(key)
    if bucket is None:
        bucket = _CandidateBucket(
            indicator_type=indicator_type,
            normalized_value=norm,
            display_value=norm,
            match_key=_make_match_key(indicator_type, norm),
        )
        buckets[key] = bucket

    inv_id = investigation.id
    bucket.investigations[inv_id] = investigation
    bucket.case_link_origins.setdefault(inv_id, set()).add(link_origin)
    bucket.case_timestamps.setdefault(inv_id, []).append(_as_utc(timestamp))

    if evidence_record is not None:
        bucket.case_evidence_ids.setdefault(inv_id, set()).add(evidence_record.id)
        existing = bucket.evidence_records.get(evidence_record.id)
        # Prefer DIRECT_EVIDENCE label if same evidence also extracted this value
        if existing is None or link_origin == "DIRECT_EVIDENCE":
            bucket.evidence_records[evidence_record.id] = (evidence_record, link_origin)

    if identifier_record is not None:
        bucket.case_identifier_ids.setdefault(inv_id, set()).add(identifier_record.id)
        bucket.identifier_records[identifier_record.id] = identifier_record


def _detect_cross_case_warnings(
    bucket: _CandidateBucket,
    feats: List[ExtractedEvidenceFeatures],
    source_eval: Dict[str, Any],
    conflicts: List[Dict[str, Any]],
) -> List[CrossCaseWarningSchema]:
    warnings: List[CrossCaseWarningSchema] = []
    seen_types: Set[str] = set()

    def add_warn(w_type: str, severity: str, reason: str, rec: str) -> None:
        if w_type in seen_types:
            return
        seen_types.add(w_type)
        warnings.append(
            CrossCaseWarningSchema(
                warning_type=w_type,
                severity=severity,
                reason=reason,
                recommended_review=rec,
            )
        )

    norm_lower = bucket.normalized_value.lower()
    infra_pool = " ".join(
        blob
        for feat in feats
        for blob in [*feat.infra_text_blobs, *feat.ns_records, *feat.cert_issuers]
    ).lower()

    if bucket.indicator_type == IdentifierType.IP_ADDRESS.value:
        if any(norm_lower.startswith(prefix) for prefix in SHARED_CDN_IP_PREFIXES) or any(
            kw in infra_pool for kw in CDN_AND_SHARED_HOSTING_KEYWORDS
        ):
            add_warn(
                "SHARED_HOSTING_OR_CDN",
                "HIGH",
                (
                    f"IP {bucket.normalized_value} matches known CDN or shared hosting infrastructure. "
                    "Unrelated investigations frequently reference shared edge nodes."
                ),
                "Verify whether dedicated origin infrastructure exists before treating this IP overlap as significant.",
            )

    if bucket.indicator_type == IdentifierType.DOMAIN.value:
        if any(prov in norm_lower for prov in PUBLIC_DNS_OR_MAIL_PROVIDERS) or any(
            kw in norm_lower for kw in CDN_AND_SHARED_HOSTING_KEYWORDS
        ):
            add_warn(
                "PUBLIC_DNS_OR_SHARED_PLATFORM",
                "HIGH",
                (
                    f"Domain '{bucket.normalized_value}' belongs to a common public DNS, mail, or cloud platform."
                ),
                "Treat platform/provider domain overlaps as non-exclusive unless corroborated by unique artifacts.",
            )

    if bucket.indicator_type in {IdentifierType.USERNAME.value, IdentifierType.EMAIL.value}:
        add_warn(
            "NON_ATTRIBUTION_TECHNICAL_IDENTIFIER",
            "MEDIUM",
            (
                f"{bucket.indicator_type} overlap '{bucket.normalized_value}' is a technical string match only "
                "and must not be used to infer personal identity or common account ownership."
            ),
            "Keep analysis scoped to technical indicators; do not attribute private-person identity.",
        )

    if source_eval.get("freshness_status") == FreshnessStatus.STALE.value:
        stale_ids = source_eval.get("stale_evidence_ids") or []
        add_warn(
            "STALE_EVIDENCE",
            "MEDIUM",
            (
                f"Evidence record(s) {stale_ids} exceed the configured freshness policy for "
                f"{bucket.indicator_type}; historical state may have rotated."
            ),
            "Refresh passive OSINT observations before relying on historical cross-case overlaps.",
        )

    if source_eval.get("has_duplicate_provider_only"):
        add_warn(
            "SINGLE_UNDERLYING_PROVIDER",
            "LOW",
            (
                "Multiple evidence records trace back to a single underlying provider and do not "
                "constitute independent corroboration."
            ),
            "Corroborate with at least one additional independent technical source.",
        )

    if conflicts:
        add_warn(
            "CONFLICTING_OBSERVATIONS",
            "HIGH",
            (
                f"Detected {len(conflicts)} conflicting technical observation(s) across supporting evidence."
            ),
            "Inspect conflicting records in the detail drawer before confirming any cross-case link.",
        )

    if len(feats) < 2:
        add_warn(
            "LIMITED_EVIDENCE_SUPPORT",
            "LOW",
            "Overlap currently rests mainly on saved case identifiers or fewer than 2 evidence records.",
            "Collect and preserve passive technical evidence in each investigation to corroborate.",
        )

    return warnings


def _aggregate_accessible_matches(
    db: Session,
    current_user: User,
) -> Tuple[int, List[_EvaluatedMatch]]:
    """Aggregate cross-case indicator overlaps strictly inside current_user's authorized scope."""
    permitted_subq = _permitted_investigation_ids_subquery(current_user)
    investigations = list(
        db.scalars(
            select(Investigation)
            .where(Investigation.id.in_(permitted_subq))
            .order_by(Investigation.id.asc())
        ).all()
    )
    accessible_count = len(investigations)
    inv_map: Dict[int, Investigation] = {inv.id: inv for inv in investigations}
    if accessible_count < 2:
        return accessible_count, []

    accessible_ids = list(inv_map.keys())

    identifier_rows = list(
        db.scalars(
            select(InvestigationIdentifier)
            .where(
                InvestigationIdentifier.investigation_id.in_(accessible_ids),
                InvestigationIdentifier.identifier_type.in_(sorted(SUPPORTED_CROSS_CASE_TYPES)),
            )
            .order_by(InvestigationIdentifier.id.asc())
        ).all()
    )

    evidence_rows = list(
        db.scalars(
            select(EvidenceRecord)
            .where(
                EvidenceRecord.investigation_id.in_(accessible_ids),
                EvidenceRecord.record_category != "FAILED_LOOKUP",
                EvidenceRecord.lookup_status.notin_(sorted(_FAILED_LOOKUP_STATUSES)),
            )
            .order_by(EvidenceRecord.id.asc())
        ).all()
    )

    correlation_rows = list(
        db.scalars(
            select(CorrelationRelationship)
            .where(CorrelationRelationship.investigation_id.in_(accessible_ids))
            .order_by(CorrelationRelationship.id.asc())
        ).all()
    )

    buckets: Dict[Tuple[str, str], _CandidateBucket] = {}

    for ident in identifier_rows:
        inv = inv_map.get(ident.investigation_id)
        if inv is None:
            continue
        _add_to_bucket(
            buckets,
            indicator_type=ident.identifier_type,
            raw_value=ident.normalized_value or ident.original_value,
            investigation=inv,
            link_origin="DIRECT_IDENTIFIER",
            timestamp=ident.created_at,
            identifier_record=ident,
        )

    feats_by_ev_id: Dict[int, ExtractedEvidenceFeatures] = {}
    for ev in evidence_rows:
        inv = inv_map.get(ev.investigation_id)
        if inv is None:
            continue
        feat = extract_features(ev)
        feats_by_ev_id[ev.id] = feat

        if ev.evidence_type in SUPPORTED_CROSS_CASE_TYPES:
            _add_to_bucket(
                buckets,
                indicator_type=ev.evidence_type,
                raw_value=ev.original_indicator,
                investigation=inv,
                link_origin="DIRECT_EVIDENCE",
                timestamp=ev.collected_at_utc,
                evidence_record=ev,
            )

        # Also extract technical infrastructure IPs / hashes observed inside telemetry
        for ip_val in feat.ips:
            if ev.evidence_type == IdentifierType.IP_ADDRESS.value and _normalize_value(
                IdentifierType.IP_ADDRESS.value, ev.original_indicator
            ) == _normalize_value(IdentifierType.IP_ADDRESS.value, ip_val):
                continue
            _add_to_bucket(
                buckets,
                indicator_type=IdentifierType.IP_ADDRESS.value,
                raw_value=ip_val,
                investigation=inv,
                link_origin="EXTRACTED_TELEMETRY",
                timestamp=ev.collected_at_utc,
                evidence_record=ev,
            )

        for hash_val in feat.file_hashes:
            if ev.evidence_type == IdentifierType.FILE_HASH.value and _normalize_value(
                IdentifierType.FILE_HASH.value, ev.original_indicator
            ) == _normalize_value(IdentifierType.FILE_HASH.value, hash_val):
                continue
            _add_to_bucket(
                buckets,
                indicator_type=IdentifierType.FILE_HASH.value,
                raw_value=hash_val,
                investigation=inv,
                link_origin="EXTRACTED_TELEMETRY",
                timestamp=ev.collected_at_utc,
                evidence_record=ev,
            )

    evaluated: List[_EvaluatedMatch] = []
    for bucket in buckets.values():
        if len(bucket.investigations) < 2:
            continue

        feats = [
            feats_by_ev_id[eid]
            for eid in sorted(bucket.evidence_records.keys())
            if eid in feats_by_ev_id
        ]
        source_eval = evaluate_sources_and_freshness(feats)
        raw_conflicts = detect_indicator_conflicts(feats) if len(feats) >= 2 else []
        conflict_items: List[Dict[str, Any]] = [
            {
                "conflict_type": w.warning_type,
                "severity": w.severity,
                "reason": w.reason,
                "affected_evidence_ids": w.affected_evidence_ids,
                "recommended_review": w.recommended_review,
            }
            for w in raw_conflicts
        ]
        conflict_status = (
            ConflictStatus.CONFLICT_DETECTED
            if conflict_items
            else (
                ConflictStatus.NO_CONFLICT
                if len(feats) >= 2
                else ConflictStatus.INCOMPLETE_DATA
            )
        )

        warnings = _detect_cross_case_warnings(
            bucket, feats, source_eval, conflict_items
        )
        has_false_link_warn = any(
            w.warning_type
            in {
                "SHARED_HOSTING_OR_CDN",
                "PUBLIC_DNS_OR_SHARED_PLATFORM",
                "NON_ATTRIBUTION_TECHNICAL_IDENTIFIER",
            }
            for w in warnings
        )

        corroboration_count = int(source_eval.get("corroboration_count") or 0)
        freshness_status = FreshnessStatus(
            source_eval.get("freshness_status") or FreshnessStatus.UNKNOWN.value
        )
        reliability_category = SourceReliabilityCategory(
            source_eval.get("source_reliability_category")
            or SourceReliabilityCategory.UNCLASSIFIED.value
        )
        underlying_providers: List[str] = list(
            source_eval.get("underlying_providers") or []
        )

        # Match accessible analyst correlation review decisions citing this indicator or evidence
        ev_id_set = set(bucket.evidence_records.keys())
        decisions: List[CrossCaseReviewDecisionSchema] = []
        for corr in correlation_rows:
            if corr.investigation_id not in bucket.investigations:
                continue
            cited = set(corr.source_evidence_ids or []) | set(
                corr.target_evidence_ids or []
            )
            matches_indicator = _normalize_value(
                bucket.indicator_type, corr.source_indicator
            ) == bucket.normalized_value or _normalize_value(
                bucket.indicator_type, corr.target_indicator
            ) == bucket.normalized_value
            if not (cited & ev_id_set) and not matches_indicator:
                continue
            inv_obj = bucket.investigations[corr.investigation_id]
            decisions.append(
                CrossCaseReviewDecisionSchema(
                    correlation_id=corr.id,
                    investigation_id=corr.investigation_id,
                    case_reference=inv_obj.case_reference,
                    rule_name=corr.rule_name,
                    review_status=CorrelationReviewStatus(corr.review_status),
                    effective_confidence_label=EvidenceConfidenceLabel(
                        getattr(
                            corr,
                            "effective_confidence_label",
                            EvidenceConfidenceLabel.UNVERIFIED_LEAD.value,
                        )
                    ),
                    review_notes=corr.review_notes,
                    reviewed_at=corr.reviewed_at,
                )
            )

        decision_statuses = {d.review_status for d in decisions}
        if CorrelationReviewStatus.DISMISSED_FALSE_LINK in decision_statuses:
            agg_review_status = CorrelationReviewStatus.DISMISSED_FALSE_LINK
        elif CorrelationReviewStatus.NEEDS_CORROBORATION in decision_statuses:
            agg_review_status = CorrelationReviewStatus.NEEDS_CORROBORATION
        elif CorrelationReviewStatus.CONFIRMED in decision_statuses:
            agg_review_status = CorrelationReviewStatus.CONFIRMED
        else:
            agg_review_status = CorrelationReviewStatus.PENDING_REVIEW

        # Phase B confidence classification (never auto-upgrades on duplicate provider or conflicts)
        explanation: List[str] = [
            f"Normalized {bucket.indicator_type} '{bucket.normalized_value}' observed across {len(bucket.investigations)} authorized investigation(s).",
            f"Backed by {len(bucket.evidence_records)} evidence record(s) from {corroboration_count} independent underlying provider(s).",
            f"Source reliability tier: {reliability_category.value}; freshness: {freshness_status.value}.",
        ]

        if (
            bucket.indicator_type
            in {
                IdentifierType.DOMAIN.value,
                IdentifierType.IP_ADDRESS.value,
                IdentifierType.URL.value,
                IdentifierType.FILE_HASH.value,
            }
            and len(bucket.evidence_records) >= 2
            and corroboration_count >= 2
            and conflict_status == ConflictStatus.NO_CONFLICT
            and freshness_status != FreshnessStatus.STALE
            and not has_false_link_warn
        ):
            confidence_label = EvidenceConfidenceLabel.MATCHING_INDICATOR
            explanation.append(
                "Classified as MATCHING_INDICATOR: supported by >= 2 independent technical providers without conflicts, staleness, or shared-infrastructure flags."
            )
        else:
            confidence_label = EvidenceConfidenceLabel.UNVERIFIED_LEAD
            explanation.append(
                "Classified as UNVERIFIED_LEAD: requires independent multi-provider corroboration, conflict resolution, or non-shared infrastructure confirmation."
            )

        if agg_review_status == CorrelationReviewStatus.CONFIRMED and not conflict_items and freshness_status != FreshnessStatus.STALE and not has_false_link_warn and confidence_label == EvidenceConfidenceLabel.MATCHING_INDICATOR:
            explanation.append(
                "Supporting relationship(s) hold analyst confirmation within accessible cases."
            )
        if conflict_items:
            explanation.append(
                f"Blocked from promotion due to {len(conflict_items)} conflicting technical observation(s)."
            )
        if warnings:
            explanation.append(
                f"Flagged {len(warnings)} review warning(s): {', '.join(w.warning_type for w in warnings)}."
            )

        all_ts: List[datetime] = []
        inv_briefs: List[CrossCaseInvestigationBriefSchema] = []
        for inv_id in sorted(bucket.investigations.keys()):
            inv_obj = bucket.investigations[inv_id]
            ts_list = bucket.case_timestamps[inv_id]
            all_ts.extend(ts_list)
            inv_briefs.append(
                CrossCaseInvestigationBriefSchema(
                    investigation_id=inv_obj.id,
                    case_reference=inv_obj.case_reference,
                    case_title=inv_obj.case_title,
                    status=inv_obj.status,
                    link_origins=sorted(bucket.case_link_origins.get(inv_id, set())),
                    evidence_count=len(bucket.case_evidence_ids.get(inv_id, set())),
                    identifier_count=len(bucket.case_identifier_ids.get(inv_id, set())),
                    first_seen_utc=min(ts_list),
                    last_seen_utc=max(ts_list),
                )
            )

        supporting_refs: List[CrossCaseEvidenceRefSchema] = []
        for ev_id in sorted(bucket.evidence_records.keys()):
            ev, origin = bucket.evidence_records[ev_id]
            inv_obj = bucket.investigations[ev.investigation_id]
            supporting_refs.append(
                CrossCaseEvidenceRefSchema(
                    record_kind="EVIDENCE",
                    record_id=ev.id,
                    investigation_id=inv_obj.id,
                    case_reference=inv_obj.case_reference,
                    case_title=inv_obj.case_title,
                    link_origin=origin,
                    source_name=ev.source_name,
                    source_reference=ev.source_reference,
                    lookup_status=getattr(ev, "lookup_status", "SUCCESS"),
                    collected_at_utc=_as_utc(ev.collected_at_utc),
                    content_hash=ev.content_hash,
                    chain_hash=ev.chain_hash,
                )
            )
        for ident_id in sorted(bucket.identifier_records.keys()):
            ident = bucket.identifier_records[ident_id]
            inv_obj = bucket.investigations[ident.investigation_id]
            supporting_refs.append(
                CrossCaseEvidenceRefSchema(
                    record_kind="IDENTIFIER",
                    record_id=ident.id,
                    investigation_id=inv_obj.id,
                    case_reference=inv_obj.case_reference,
                    case_title=inv_obj.case_title,
                    link_origin="DIRECT_IDENTIFIER",
                    source_name="identifier_analyzer",
                    source_reference=None,
                    lookup_status=ident.validation_status,
                    collected_at_utc=_as_utc(ident.created_at),
                )
            )

        first_seen = min(all_ts)
        last_seen = max(all_ts)
        item = CrossCaseSharedIndicatorItem(
            match_key=bucket.match_key,
            indicator_type=bucket.indicator_type,
            normalized_value=bucket.normalized_value,
            display_value=bucket.display_value,
            investigation_count=len(bucket.investigations),
            investigations=inv_briefs,
            confidence_label=confidence_label,
            supporting_evidence_count=len(bucket.evidence_records),
            independent_provider_count=corroboration_count,
            underlying_providers=underlying_providers,
            source_reliability_category=reliability_category,
            freshness_status=freshness_status,
            conflict_status=conflict_status,
            review_status=agg_review_status,
            warning_count=len(warnings),
            has_false_link_warning=has_false_link_warn,
            first_seen_utc=first_seen,
            last_seen_utc=last_seen,
            confidence_explanation=explanation,
        )

        evaluated.append(
            _EvaluatedMatch(
                bucket=bucket,
                item=item,
                source_reliability_details=list(source_eval.get("source_details") or []),
                freshness_details=list(source_eval.get("freshness_details") or []),
                conflicts=conflict_items,
                warnings=warnings,
                supporting_evidence=supporting_refs,
                analyst_review_decisions=decisions,
            )
        )

    evaluated.sort(
        key=lambda m: (
            -m.item.investigation_count,
            -m.item.supporting_evidence_count,
            -m.item.last_seen_utc.timestamp(),
            m.item.indicator_type,
            m.item.normalized_value,
        )
    )
    return accessible_count, evaluated


def _build_summary(
    accessible_count: int, matches: List[_EvaluatedMatch]
) -> CrossCaseSummaryResponse:
    by_type: Dict[str, int] = {}
    by_conf: Dict[str, int] = {}
    total_links = 0
    needs_review = 0
    for m in matches:
        it = m.item
        by_type[it.indicator_type] = by_type.get(it.indicator_type, 0) + 1
        by_conf[it.confidence_label.value] = by_conf.get(it.confidence_label.value, 0) + 1
        total_links += it.investigation_count
        if it.review_status in {
            CorrelationReviewStatus.PENDING_REVIEW,
            CorrelationReviewStatus.NEEDS_CORROBORATION,
        }:
            needs_review += 1

    return CrossCaseSummaryResponse(
        accessible_investigations_count=accessible_count,
        shared_indicators_count=len(matches),
        cross_case_relationships_count=total_links,
        needs_review_count=needs_review,
        by_indicator_type=by_type,
        by_confidence_label=by_conf,
    )


def _filter_matches(
    db: Session,
    current_user: User,
    matches: List[_EvaluatedMatch],
    *,
    indicator_type: Optional[str] = None,
    confidence_label: Optional[EvidenceConfidenceLabel] = None,
    investigation_id: Optional[int] = None,
    review_status: Optional[CorrelationReviewStatus] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    search: Optional[str] = None,
) -> List[_EvaluatedMatch]:
    if investigation_id is not None:
        inv = _get_investigation_or_404(db, investigation_id)
        _ensure_can_view(inv, current_user)

    out = matches
    if indicator_type and indicator_type.strip() and indicator_type.upper() != "ALL":
        norm_type = indicator_type.strip().upper()
        out = [m for m in out if m.item.indicator_type == norm_type]

    if confidence_label is not None:
        out = [m for m in out if m.item.confidence_label == confidence_label]

    if investigation_id is not None:
        out = [m for m in out if investigation_id in m.bucket.investigations]

    if review_status is not None:
        out = [m for m in out if m.item.review_status == review_status]

    if date_from is not None:
        df = _as_utc(date_from)
        out = [m for m in out if m.item.last_seen_utc >= df]

    if date_to is not None:
        dt = _as_utc(date_to)
        out = [m for m in out if m.item.first_seen_utc <= dt]

    if search and search.strip():
        needle = search.strip().lower()
        out = [
            m
            for m in out
            if needle in m.item.normalized_value.lower()
            or needle in m.item.indicator_type.lower()
            or any(
                needle in inv.case_reference.lower() or needle in inv.case_title.lower()
                for inv in m.item.investigations
            )
        ]

    return out


def get_cross_case_summary(
    db: Session,
    current_user: User,
) -> CrossCaseSummaryResponse:
    """Return RBAC-scoped cross-case KPI summary."""
    accessible_count, matches = _aggregate_accessible_matches(db, current_user)
    return _build_summary(accessible_count, matches)


def list_cross_case_indicators(
    db: Session,
    current_user: User,
    *,
    page: int = 1,
    page_size: int = 20,
    indicator_type: Optional[str] = None,
    confidence_label: Optional[EvidenceConfidenceLabel] = None,
    investigation_id: Optional[int] = None,
    review_status: Optional[CorrelationReviewStatus] = None,
    date_from: Optional[datetime] = None,
    date_to: Optional[datetime] = None,
    search: Optional[str] = None,
) -> CrossCaseSharedIndicatorListResponse:
    """Return paginated, filtered cross-case indicator overlaps within accessible cases."""
    accessible_count, all_matches = _aggregate_accessible_matches(db, current_user)
    summary = _build_summary(accessible_count, all_matches)
    filtered = _filter_matches(
        db,
        current_user,
        all_matches,
        indicator_type=indicator_type,
        confidence_label=confidence_label,
        investigation_id=investigation_id,
        review_status=review_status,
        date_from=date_from,
        date_to=date_to,
        search=search,
    )
    total = len(filtered)
    offset = (page - 1) * page_size
    page_items = [m.item for m in filtered[offset : offset + page_size]]
    return CrossCaseSharedIndicatorListResponse(
        items=page_items,
        total=total,
        page=page,
        page_size=page_size,
        summary=summary,
    )


def list_investigation_shared_indicators(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    page: int = 1,
    page_size: int = 20,
) -> CrossCaseSharedIndicatorListResponse:
    """List cross-case indicators involving a specific authorized investigation."""
    return list_cross_case_indicators(
        db,
        current_user,
        investigation_id=investigation_id,
        page=page,
        page_size=page_size,
    )


def get_cross_case_indicator_detail(
    db: Session,
    current_user: User,
    *,
    indicator_type: str,
    normalized_value: str,
) -> CrossCaseIndicatorDetailResponse:
    """Return full cross-case details for an indicator strictly from user's permitted investigations."""
    norm_type = (indicator_type or "").strip().upper()
    norm_val = _normalize_value(norm_type, normalized_value)
    _, all_matches = _aggregate_accessible_matches(db, current_user)

    match = next(
        (
            m
            for m in all_matches
            if m.item.indicator_type == norm_type and m.item.normalized_value == norm_val
        ),
        None,
    )
    if match is None:
        raise AppException(
            status_code=404,
            code="CROSS_CASE_MATCH_NOT_FOUND",
            message="No cross-case indicator match found in your authorized investigations.",
        )

    it = match.item
    return CrossCaseIndicatorDetailResponse(
        match_key=it.match_key,
        indicator_type=it.indicator_type,
        normalized_value=it.normalized_value,
        display_value=it.display_value,
        investigation_count=it.investigation_count,
        confidence_label=it.confidence_label,
        supporting_evidence_count=it.supporting_evidence_count,
        independent_provider_count=it.independent_provider_count,
        underlying_providers=it.underlying_providers,
        source_reliability_category=it.source_reliability_category,
        source_reliability_details=match.source_reliability_details,
        freshness_status=it.freshness_status,
        freshness_details=match.freshness_details,
        conflict_status=it.conflict_status,
        conflicts=match.conflicts,
        warnings=match.warnings,
        confidence_explanation=it.confidence_explanation,
        investigations=it.investigations,
        supporting_evidence=match.supporting_evidence,
        analyst_review_decisions=match.analyst_review_decisions,
        review_status=it.review_status,
        first_seen_utc=it.first_seen_utc,
        last_seen_utc=it.last_seen_utc,
        ethical_limitation_note=ETHICAL_LIMITATION_NOTE,
    )


def get_cross_case_graph(
    db: Session,
    current_user: User,
    *,
    indicator_type: Optional[str] = None,
    confidence_label: Optional[EvidenceConfidenceLabel] = None,
    investigation_id: Optional[int] = None,
    review_status: Optional[CorrelationReviewStatus] = None,
    search: Optional[str] = None,
    limit: int = 40,
) -> CrossCaseGraphResponse:
    """Build bipartite React Flow nodes & deduplicated edges connecting investigations via shared indicators."""
    accessible_count, all_matches = _aggregate_accessible_matches(db, current_user)
    summary = _build_summary(accessible_count, all_matches)
    filtered = _filter_matches(
        db,
        current_user,
        all_matches,
        indicator_type=indicator_type,
        confidence_label=confidence_label,
        investigation_id=investigation_id,
        review_status=review_status,
        search=search,
    )[:limit]

    nodes: List[CrossCaseGraphNodeSchema] = []
    edges: List[CrossCaseGraphEdgeSchema] = []

    inv_seen: Dict[int, Investigation] = {}
    for m in filtered:
        for inv_id, inv_obj in m.bucket.investigations.items():
            inv_seen[inv_id] = inv_obj

    for idx, inv_id in enumerate(sorted(inv_seen.keys())):
        inv_obj = inv_seen[inv_id]
        nodes.append(
            CrossCaseGraphNodeSchema(
                id=f"case-{inv_obj.id}",
                node_kind="INVESTIGATION",
                label=inv_obj.case_reference,
                subtitle=inv_obj.case_title,
                investigation_id=inv_obj.id,
                case_reference=inv_obj.case_reference,
                position_x=60.0,
                position_y=float(idx * 150),
            )
        )

    seen_edges: Set[str] = set()
    for m_idx, m in enumerate(filtered):
        it = m.item
        ind_node_id = f"ind-{it.match_key}"
        nodes.append(
            CrossCaseGraphNodeSchema(
                id=ind_node_id,
                node_kind="INDICATOR",
                label=it.display_value,
                subtitle=it.indicator_type,
                indicator_type=it.indicator_type,
                normalized_value=it.normalized_value,
                confidence_label=it.confidence_label,
                warning_count=it.warning_count,
                investigation_count=it.investigation_count,
                supporting_evidence_count=it.supporting_evidence_count,
                position_x=520.0,
                position_y=float(m_idx * 155),
            )
        )

        for inv_brief in it.investigations:
            edge_id = f"cc-edge-{inv_brief.investigation_id}-{it.match_key}"
            if edge_id in seen_edges:
                continue
            seen_edges.add(edge_id)

            origins = inv_brief.link_origins
            if "DIRECT_EVIDENCE" in origins:
                link_kind = "DIRECT_EVIDENCE"
                link_label = "Direct Evidence"
            elif "DIRECT_IDENTIFIER" in origins:
                link_kind = "DIRECT_IDENTIFIER"
                link_label = "Case Identifier"
            else:
                link_kind = "EXTRACTED_TELEMETRY"
                link_label = "Derived Telemetry"

            edges.append(
                CrossCaseGraphEdgeSchema(
                    id=edge_id,
                    source=f"case-{inv_brief.investigation_id}",
                    target=ind_node_id,
                    investigation_id=inv_brief.investigation_id,
                    case_reference=inv_brief.case_reference,
                    indicator_type=it.indicator_type,
                    normalized_value=it.normalized_value,
                    link_kind=link_kind,
                    link_label=link_label,
                    confidence_label=it.confidence_label,
                    review_status=it.review_status,
                    supporting_evidence_count=inv_brief.evidence_count,
                    has_warning=it.warning_count > 0,
                    warning_count=it.warning_count,
                )
            )

    return CrossCaseGraphResponse(nodes=nodes, edges=edges, summary=summary)


def export_cross_case_json(
    db: Session,
    current_user: User,
    *,
    indicator_type: Optional[str] = None,
    confidence_label: Optional[EvidenceConfidenceLabel] = None,
    investigation_id: Optional[int] = None,
    review_status: Optional[CorrelationReviewStatus] = None,
    search: Optional[str] = None,
) -> Tuple[bytes, str, str]:
    """Export RBAC-filtered cross-case overlaps as JSON with audit logging."""
    accessible_count, all_matches = _aggregate_accessible_matches(db, current_user)
    filtered = _filter_matches(
        db,
        current_user,
        all_matches,
        indicator_type=indicator_type,
        confidence_label=confidence_label,
        investigation_id=investigation_id,
        review_status=review_status,
        search=search,
    )
    summary = _build_summary(accessible_count, filtered)

    record_audit_event(
        db,
        user_id=current_user.id,
        action="EXPORT_CROSS_CASE_INTELLIGENCE",
        resource_type="cross_case_export",
        resource_id=investigation_id or 0,
        details={
            "accessible_investigations_count": accessible_count,
            "exported_indicator_count": len(filtered),
            "investigation_id": investigation_id,
        },
    )
    db.commit()

    payload = {
        "exported_at_utc": normalize_utc_timestamp(datetime.now(timezone.utc)),
        "exported_by": current_user.email,
        "ethical_limitation_note": ETHICAL_LIMITATION_NOTE,
        "summary": summary.model_dump(),
        "shared_indicators": [m.item.model_dump(mode="json") for m in filtered],
    }
    return (
        json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8"),
        "application/json",
        "tracesutra-cross-case-intelligence.json",
    )
