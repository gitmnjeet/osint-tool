from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from app.models.enums import (
    ConfidenceLevel,
    ConflictStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
)
from app.services.correlation.conflict_detector import summarize_relationship_conflicts
from app.services.correlation.correlation_rules import (
    CandidateRelationship,
    ExtractedEvidenceFeatures,
)
from app.services.correlation.false_link_detector import DetectedWarning
from app.services.correlation.source_reliability import evaluate_sources_and_freshness


def score_relationship(
    candidate: CandidateRelationship,
    features_by_id: Dict[int, ExtractedEvidenceFeatures],
    relationship_warnings: List[DetectedWarning],
    evidence_warnings_by_id: Dict[int, List[DetectedWarning]],
    *,
    now_utc: Optional[datetime] = None,
) -> Tuple[ConfidenceLevel, Dict[str, Any]]:
    """Compute transparent Phase 7/Phase B evidence confidence without implying guilt or identity."""
    eval_now = now_utc or datetime.now(timezone.utc)
    involved_ids = sorted(set(candidate.source_evidence_ids + candidate.target_evidence_ids))
    involved_feats = [features_by_id[eid] for eid in involved_ids if eid in features_by_id]

    source_eval = evaluate_sources_and_freshness(involved_feats, now_utc=eval_now)
    conflict_eval = summarize_relationship_conflicts(
        candidate, involved_feats, relationship_warnings, evidence_warnings_by_id
    )

    distinct_providers: List[str] = source_eval["underlying_providers"]
    corroboration_count: int = source_eval["corroboration_count"]
    attr_count = sum(
        len(v) if isinstance(v, list) else 1
        for v in candidate.matching_attributes.values()
    )

    # Check if all involved records are empty/failed/no-match -> INSUFFICIENT_DATA / UNVERIFIED_LEAD
    if not involved_feats or all(
        f.lookup_status
        in {"NO_MATCH", "UNAVAILABLE", "ERROR", "RATE_LIMITED", "TIMEOUT", "INVALID_RESPONSE"}
        for f in involved_feats
    ):
        reasons = [
            "Supporting records lack positive structured OSINT observations (failed, unavailable, or no-match).",
            f"Source reliability tier: {source_eval['source_reliability_category']}.",
            f"Evidence freshness: {source_eval['freshness_status']}.",
        ]
        return (
            ConfidenceLevel.INSUFFICIENT_DATA,
            {
                "independent_source_count": corroboration_count,
                "independent_sources": distinct_providers,
                "raw_source_names": source_eval["raw_source_names"],
                "matching_attribute_count": attr_count,
                "rule_strength": candidate.rule_strength,
                "support_points": 0,
                "penalty_points": 0,
                "net_support_score": 0,
                "warning_types": [w.warning_type for w in relationship_warnings],
                "rationale": reasons[0],
                "confidence_label": EvidenceConfidenceLabel.UNVERIFIED_LEAD.value,
                "confidence_explanation": reasons,
                "source_reliability_category": source_eval["source_reliability_category"],
                "freshness_status": source_eval["freshness_status"],
                "corroboration_count": corroboration_count,
                "conflict_status": ConflictStatus.INCOMPLETE_DATA.value,
                "conflicts": conflict_eval["conflicts"],
                "source_reliability_details": source_eval["source_details"],
                "freshness_details": source_eval["freshness_details"],
                "evaluated_at_utc": eval_now.isoformat().replace("+00:00", "Z"),
            },
        )

    support_points = 2 if candidate.rule_strength == "strong" else 1
    if corroboration_count >= 2:
        support_points += 2
    if attr_count >= 2:
        support_points += 1

    # Gather unique warnings affecting either the relationship or its evidence
    combined_warnings: Dict[str, DetectedWarning] = {
        w.warning_type: w for w in relationship_warnings
    }
    for eid in involved_ids:
        for ew in evidence_warnings_by_id.get(eid, []):
            combined_warnings.setdefault(ew.warning_type, ew)

    penalty_points = 0
    for w in combined_warnings.values():
        if w.severity == "HIGH":
            penalty_points += 3
        else:
            penalty_points += 1

    net_score = support_points - penalty_points

    high_noise_types = {
        "SHARED_HOSTING_OR_CDN",
        "PUBLIC_DNS_PROVIDER",
        "GENERIC_CA_OVERLAP",
        "MISSING_SOURCE_REFERENCE",
        "CONFLICTING_TECHNICAL_VALUES",
    }
    has_high_noise = any(wt in high_noise_types for wt in combined_warnings)
    has_conflict = conflict_eval["conflict_status"] == ConflictStatus.CONFLICT_DETECTED.value
    is_stale = source_eval["freshness_status"] == FreshnessStatus.STALE.value

    if has_high_noise or net_score <= 1:
        confidence = ConfidenceLevel.LOW
        rationale = (
            "Downgraded to LOW due to false-link/conflict warnings or single-attribute/single-provider support."
        )
    elif corroboration_count >= 2 and net_score >= 4 and not combined_warnings:
        confidence = ConfidenceLevel.HIGH
        rationale = (
            "Supported by multiple independent underlying providers without detected false-link or conflict warnings."
        )
    else:
        confidence = ConfidenceLevel.MEDIUM
        rationale = (
            "Supported by a technical rule match; review reliability, freshness, or warnings before relying on this link."
        )

    # Blueprint v1.2 automatic classification:
    # Auto-evaluation yields MATCHING_INDICATOR or UNVERIFIED_LEAD (VERIFIED requires analyst confirmation).
    is_matching_indicator = (
        corroboration_count >= 2
        and not has_high_noise
        and not has_conflict
        and not is_stale
        and "WEAK_SINGLE_FIELD_MATCH" not in combined_warnings
        and "DUPLICATE_EVIDENCE" not in combined_warnings
        and "LOW_QUALITY_SOURCE" not in combined_warnings
    )
    confidence_label = (
        EvidenceConfidenceLabel.MATCHING_INDICATOR.value
        if is_matching_indicator
        else EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
    )

    reasons: List[str] = []
    if corroboration_count >= 2:
        reasons.append(
            f"Supported by {corroboration_count} independent underlying provider(s): {', '.join(distinct_providers)}."
        )
    else:
        if source_eval["has_duplicate_provider_only"]:
            reasons.append(
                "Supporting records originate from the same underlying provider; repeated outputs count as a single source."
            )
        else:
            reasons.append(
                "Only 1 active underlying provider supports this technical relationship so far."
            )

    reasons.append(
        f"Source reliability classification: {source_eval['source_reliability_category']}."
    )

    if is_stale:
        reasons.append(
            f"Evidence is STALE (oldest record age: {source_eval['max_age_days']} days); historical observations are retained but require re-verification."
        )
    elif source_eval["freshness_status"] == FreshnessStatus.AGING.value:
        reasons.append(
            f"Evidence freshness is AGING (oldest record age: {source_eval['max_age_days']} days within policy retention window)."
        )
    else:
        reasons.append("Evidence timestamps fall within the configured freshness policy.")

    if has_conflict:
        conflict_names = sorted({c["conflict_type"] for c in conflict_eval["conflicts"]})
        reasons.append(
            f"Conflict(s) detected ({', '.join(conflict_names)}); automatic promotion is blocked pending analyst review."
        )
    elif conflict_eval["conflict_status"] == ConflictStatus.INCOMPLETE_DATA.value:
        reasons.append("Incomplete or missing source metadata prevents stronger automatic classification.")
    else:
        reasons.append("No conflicting observations were detected across supporting records.")

    if combined_warnings:
        reasons.append(
            f"Active false-link/quality warnings: {', '.join(sorted(combined_warnings.keys()))}."
        )

    components: Dict[str, Any] = {
        "independent_source_count": corroboration_count,
        "independent_sources": distinct_providers,
        "raw_source_names": source_eval["raw_source_names"],
        "matching_attribute_count": attr_count,
        "rule_strength": candidate.rule_strength,
        "support_points": support_points,
        "penalty_points": penalty_points,
        "net_support_score": net_score,
        "warning_types": sorted(combined_warnings.keys()),
        "rationale": rationale,
        "confidence_label": confidence_label,
        "confidence_explanation": reasons,
        "source_reliability_category": source_eval["source_reliability_category"],
        "freshness_status": source_eval["freshness_status"],
        "corroboration_count": corroboration_count,
        "conflict_status": conflict_eval["conflict_status"],
        "conflicts": conflict_eval["conflicts"],
        "source_reliability_details": source_eval["source_details"],
        "freshness_details": source_eval["freshness_details"],
        "evaluated_at_utc": eval_now.isoformat().replace("+00:00", "Z"),
    }
    return confidence, components
