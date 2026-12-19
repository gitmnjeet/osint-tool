from datetime import datetime, timedelta, timezone
from itertools import combinations
from typing import Any, Dict, List, Optional

from app.models.enums import ConflictStatus
from app.services.correlation.correlation_rules import (
    CandidateRelationship,
    ExtractedEvidenceFeatures,
)
from app.services.correlation.false_link_detector import (
    CONFLICTING_TIMESTAMP_DAYS,
    DetectedWarning,
    _as_utc,
    _make_warning_key,
)


def _extract_verdict_flag(feat: ExtractedEvidenceFeatures) -> Optional[bool]:
    outer = feat.record.normalized_data if isinstance(feat.record.normalized_data, dict) else {}
    inner = outer.get("data") if isinstance(outer.get("data"), dict) else {}
    if feat.lookup_status == "NO_MATCH":
        return False
    if "matched" in inner and isinstance(inner.get("matched"), bool):
        return bool(inner["matched"])
    if "match_count" in inner and isinstance(inner.get("match_count"), int):
        return inner["match_count"] > 0
    return None


def detect_indicator_conflicts(
    features: List[ExtractedEvidenceFeatures],
    *,
    now_utc: Optional[datetime] = None,
) -> List[DetectedWarning]:
    """Detect conflicting observations across evidence records for the same indicator."""
    conflicts: List[DetectedWarning] = []
    ref_now = now_utc or datetime.now(timezone.utc)

    # Check future-dated timestamp anomalies
    for feat in features:
        collected = _as_utc(feat.record.collected_at_utc)
        if collected > ref_now + timedelta(days=1):
            conflicts.append(
                DetectedWarning(
                    warning_key=_make_warning_key(
                        "INCONSISTENT_TIMESTAMPS", [feat.record.id]
                    ),
                    warning_type="INCONSISTENT_TIMESTAMPS",
                    severity="MEDIUM",
                    reason=(
                        f"Evidence #{feat.record.id} ({feat.indicator}) carries a future timestamp "
                        f"({feat.collected_at_iso}) relative to evaluation time."
                    ),
                    affected_evidence_ids=[feat.record.id],
                    recommended_review="Verify clock synchronization and original source collection UTC timestamp.",
                )
            )

    by_indicator: Dict[str, List[ExtractedEvidenceFeatures]] = {}
    for feat in features:
        by_indicator.setdefault(feat.indicator, []).append(feat)

    for indicator, group in by_indicator.items():
        if len(group) < 2:
            continue

        for left, right in combinations(sorted(group, key=lambda f: f.record.id), 2):
            ids = sorted([left.record.id, right.record.id])
            ts_left = _as_utc(left.record.collected_at_utc)
            ts_right = _as_utc(right.record.collected_at_utc)
            age_gap_days = abs((ts_left - ts_right).days)

            # 1. Conflicting IP resolutions for same domain/indicator
            if left.ips and right.ips and left.ips != right.ips and not (left.ips & right.ips):
                if age_gap_days > CONFLICTING_TIMESTAMP_DAYS:
                    conflicts.append(
                        DetectedWarning(
                            warning_key=_make_warning_key("HISTORICAL_DNS_CONFLICT", ids),
                            warning_type="HISTORICAL_DNS_CONFLICT",
                            severity="MEDIUM",
                            reason=(
                                f"Historical vs. newer DNS/IP data conflict for '{indicator}': "
                                f"Evidence #{left.record.id} ({sorted(left.ips)}) vs. "
                                f"Evidence #{right.record.id} ({sorted(right.ips)}) collected {age_gap_days} days apart."
                            ),
                            affected_evidence_ids=ids,
                            recommended_review="Retain historical record for audit and re-verify current DNS resolution.",
                        )
                    )
                else:
                    conflicts.append(
                        DetectedWarning(
                            warning_key=_make_warning_key("CONFLICTING_TECHNICAL_VALUES", ids),
                            warning_type="CONFLICTING_TECHNICAL_VALUES",
                            severity="HIGH",
                            reason=(
                                f"Sources disagree on IP values for '{indicator}': "
                                f"Evidence #{left.record.id} ({left.source_name}: {sorted(left.ips)}) vs. "
                                f"Evidence #{right.record.id} ({right.source_name}: {sorted(right.ips)})."
                            ),
                            affected_evidence_ids=ids,
                            recommended_review="Investigate multi-A/CDN rotation or conflicting source caches before confirming links.",
                        )
                    )

            # 2. Conflicting NS sets on same domain
            if (
                left.ns_records
                and right.ns_records
                and left.ns_records != right.ns_records
                and not (left.ns_records & right.ns_records)
            ):
                ctype = (
                    "HISTORICAL_DNS_CONFLICT"
                    if age_gap_days > CONFLICTING_TIMESTAMP_DAYS
                    else "CONFLICTING_TECHNICAL_VALUES"
                )
                conflicts.append(
                    DetectedWarning(
                        warning_key=_make_warning_key(ctype, ids),
                        warning_type=ctype,
                        severity="MEDIUM" if ctype == "HISTORICAL_DNS_CONFLICT" else "HIGH",
                        reason=(
                            f"Nameserver mismatch on '{indicator}': "
                            f"Evidence #{left.record.id} ({sorted(left.ns_records)}) vs. "
                            f"Evidence #{right.record.id} ({sorted(right.ns_records)})."
                        ),
                        affected_evidence_ids=ids,
                        recommended_review="Confirm authoritative NS delegation history before relying on DNS relationships.",
                    )
                )

            # 3. Conflicting threat feed verdicts (match vs no-match) on same indicator
            v_left = _extract_verdict_flag(left)
            v_right = _extract_verdict_flag(right)
            if v_left is not None and v_right is not None and v_left != v_right:
                conflicts.append(
                    DetectedWarning(
                        warning_key=_make_warning_key("CONFLICTING_VERDICT_SIGNALS", ids),
                        warning_type="CONFLICTING_VERDICT_SIGNALS",
                        severity="MEDIUM",
                        reason=(
                            f"Sources disagree on indicator presence for '{indicator}': "
                            f"Evidence #{left.record.id} ({left.source_name}) vs. "
                            f"Evidence #{right.record.id} ({right.source_name})."
                        ),
                        affected_evidence_ids=ids,
                        recommended_review="Do not escalate based on a single third-party list when another feed reports no match.",
                    )
                )

    return conflicts


def summarize_relationship_conflicts(
    candidate: Optional[CandidateRelationship],
    involved_feats: List[ExtractedEvidenceFeatures],
    relationship_warnings: List[DetectedWarning],
    evidence_warnings_by_id: Dict[int, List[DetectedWarning]],
) -> Dict[str, Any]:
    """Aggregate conflict status and structured conflict objects for a relationship."""
    involved_ids = {f.record.id for f in involved_feats}
    conflict_types = {
        "CONFLICTING_TECHNICAL_VALUES",
        "HISTORICAL_DNS_CONFLICT",
        "CONFLICTING_VERDICT_SIGNALS",
        "CONFLICTING_TIMESTAMPS",
        "INCONSISTENT_TIMESTAMPS",
        "RELATIONSHIP_NO_LONGER_SUPPORTED",
    }
    incomplete_types = {"LOW_QUALITY_SOURCE", "MISSING_SOURCE_REFERENCE"}

    unique_warnings: Dict[str, DetectedWarning] = {}
    for w in relationship_warnings:
        unique_warnings[w.warning_type] = w
    for eid in involved_ids:
        for ew in evidence_warnings_by_id.get(eid, []):
            unique_warnings.setdefault(ew.warning_type, ew)

    detected_conflicts: List[Dict[str, Any]] = []
    has_conflict = False
    has_incomplete = False

    for w in unique_warnings.values():
        if w.warning_type in conflict_types:
            has_conflict = True
            detected_conflicts.append(
                {
                    "conflict_type": w.warning_type,
                    "severity": w.severity,
                    "reason": w.reason,
                    "affected_evidence_ids": w.affected_evidence_ids,
                    "recommended_review": w.recommended_review,
                }
            )
        elif w.warning_type in incomplete_types:
            has_incomplete = True
            detected_conflicts.append(
                {
                    "conflict_type": w.warning_type,
                    "severity": w.severity,
                    "reason": w.reason,
                    "affected_evidence_ids": w.affected_evidence_ids,
                    "recommended_review": w.recommended_review,
                }
            )

    if has_conflict:
        status = ConflictStatus.CONFLICT_DETECTED.value
    elif has_incomplete:
        status = ConflictStatus.INCOMPLETE_DATA.value
    else:
        status = ConflictStatus.NO_CONFLICT.value

    return {
        "conflict_status": status,
        "conflicts": detected_conflicts,
    }
