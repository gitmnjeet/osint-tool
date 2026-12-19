from typing import Dict, List, Optional, Set, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.correlation import CorrelationRelationship, CorrelationWarning
from app.models.enums import (
    ConfidenceLevel,
    ConflictStatus,
    CorrelationReviewStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
)
from app.models.evidence import EvidenceRecord
from app.models.user import User
from app.schemas.correlation import CorrelationWarningResponse
from app.schemas.graph import (
    GraphEdgeSchema,
    GraphNodeSchema,
    GraphPositionSchema,
    GraphSummarySchema,
    InvestigationGraphResponse,
)
from app.services.investigation_service import _ensure_can_view, _get_investigation_or_404

RULE_TO_EDGE_META: Dict[str, Tuple[str, str]] = {
    "RULE_SHARED_IP": ("SHARED_IP", "Shared IP"),
    "RULE_DNS_MATCH": ("DNS_MATCH", "DNS Match"),
    "RULE_CERT_OVERLAP": ("CERTIFICATE_OVERLAP", "Certificate Overlap"),
    "RULE_URL_DOMAIN_LINK": ("URL_DOMAIN_LINK", "URL-Domain Link"),
    "RULE_FILE_HASH_MATCH": ("FILE_HASH_MATCH", "File Hash Match"),
}

CONFIDENCE_RANK: Dict[ConfidenceLevel, int] = {
    ConfidenceLevel.HIGH: 3,
    ConfidenceLevel.MEDIUM: 2,
    ConfidenceLevel.LOW: 1,
    ConfidenceLevel.INSUFFICIENT_DATA: 0,
}

SEVERITY_RANK: Dict[str, int] = {
    "HIGH": 3,
    "MEDIUM": 2,
    "LOW": 1,
}

NODE_TYPE_COLUMN: Dict[str, int] = {
    "URL": 0,
    "DOMAIN": 1,
    "IP_ADDRESS": 2,
    "DNS_RECORD": 2,
    "CERTIFICATE": 2,
    "FILE_HASH": 3,
    "EVIDENCE_RECORD": 4,
}


def _classify_node_type(record: EvidenceRecord) -> str:
    ev_type = (record.evidence_type or "").upper()
    if ev_type in {
        "IP_ADDRESS",
        "DOMAIN",
        "URL",
        "FILE_HASH",
        "DNS_RECORD",
        "CERTIFICATE",
        "EVIDENCE_RECORD",
    }:
        return ev_type
    return "EVIDENCE_RECORD"


def _normalize_indicator_value(record: EvidenceRecord, node_type: str) -> str:
    raw = (record.original_indicator or "").strip()
    if node_type == "URL":
        return raw
    return raw.lower()


def _max_severity(severities: List[str]) -> Optional[str]:
    if not severities:
        return None
    return max(severities, key=lambda s: SEVERITY_RANK.get(s.upper(), 0)).upper()


def _highest_confidence(values: List[ConfidenceLevel]) -> Optional[ConfidenceLevel]:
    if not values:
        return None
    return max(values, key=lambda c: CONFIDENCE_RANK.get(c, 0))


def _assign_deterministic_positions(nodes: List[GraphNodeSchema]) -> None:
    """Arrange nodes cleanly in O(N) typed columns without overlapping coordinates."""
    lane_counts: Dict[int, int] = {}
    for node in nodes:
        col = NODE_TYPE_COLUMN.get(node.node_type, 4)
        row = lane_counts.get(col, 0)
        lane_counts[col] = row + 1
        node.position = GraphPositionSchema(
            x=float(col * 310),
            y=float(row * 165),
        )


def get_investigation_graph(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    confidence: Optional[ConfidenceLevel] = None,
    edge_type: Optional[str] = None,
    rule_id: Optional[str] = None,
    indicator_type: Optional[str] = None,
    review_status: Optional[CorrelationReviewStatus] = None,
    warning_severity: Optional[str] = None,
    search: Optional[str] = None,
    include_warnings: bool = True,
    page: int = 1,
    page_size: int = 200,
) -> InvestigationGraphResponse:
    """Build an explainable, RBAC-protected investigation graph from stored evidence & correlations."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    evidence_rows = list(
        db.scalars(
            select(EvidenceRecord)
            .where(
                EvidenceRecord.investigation_id == investigation.id,
                EvidenceRecord.record_category != "FAILED_LOOKUP",
            )
            .order_by(EvidenceRecord.id.asc())
        ).all()
    )
    correlation_rows = list(
        db.scalars(
            select(CorrelationRelationship)
            .options(selectinload(CorrelationRelationship.warnings))
            .where(CorrelationRelationship.investigation_id == investigation.id)
            .order_by(CorrelationRelationship.id.asc())
        ).all()
    )
    warning_rows = list(
        db.scalars(
            select(CorrelationWarning)
            .where(CorrelationWarning.investigation_id == investigation.id)
            .order_by(CorrelationWarning.id.asc())
        ).all()
    )

    evidence_by_id: Dict[int, EvidenceRecord] = {row.id: row for row in evidence_rows}
    evidence_to_node_id: Dict[int, str] = {}

    # Track per-evidence warnings for node badges
    warnings_by_evidence_id: Dict[int, List[CorrelationWarning]] = {}
    for w in warning_rows:
        for eid in w.affected_evidence_ids or []:
            if eid in evidence_by_id:
                warnings_by_evidence_id.setdefault(eid, []).append(w)

    # 1. Build primary nodes strictly from in-investigation EvidenceRecord rows
    node_buckets: Dict[str, dict] = {}
    for rec in evidence_rows:
        node_type = _classify_node_type(rec)
        normalized = _normalize_indicator_value(rec, node_type)
        # Non-indicator fallback records stay distinct per evidence row unless identical value
        node_id = (
            f"{node_type}:{rec.id}"
            if node_type == "EVIDENCE_RECORD"
            else f"{node_type}:{normalized}"
        )
        evidence_to_node_id[rec.id] = node_id

        bucket = node_buckets.get(node_id)
        if bucket is None:
            bucket = {
                "id": node_id,
                "node_type": node_type,
                "indicator_value": rec.original_indicator,
                "normalized_value": normalized,
                "evidence_ids": [],
                "source_names": [],
                "confidences": [],
                "warnings": {},
                "related_node_ids": set(),
            }
            node_buckets[node_id] = bucket

        bucket["evidence_ids"].append(rec.id)
        if rec.source_name and rec.source_name not in bucket["source_names"]:
            bucket["source_names"].append(rec.source_name)
        for w in warnings_by_evidence_id.get(rec.id, []):
            bucket["warnings"][w.id] = w

    # 2. Build edges strictly from persisted Phase 7 CorrelationRelationship records
    all_edges: List[GraphEdgeSchema] = []
    missing_evidence_references = 0

    for rel in correlation_rows:
        raw_src_ids = list(rel.source_evidence_ids or [])
        raw_tgt_ids = list(rel.target_evidence_ids or [])
        valid_src_ids = [eid for eid in raw_src_ids if eid in evidence_by_id]
        valid_tgt_ids = [eid for eid in raw_tgt_ids if eid in evidence_by_id]

        missing_count = (len(raw_src_ids) - len(valid_src_ids)) + (
            len(raw_tgt_ids) - len(valid_tgt_ids)
        )
        if missing_count > 0:
            missing_evidence_references += missing_count

        # Traceability guard: do not emit edges lacking valid in-investigation evidence endpoints
        if not valid_src_ids or not valid_tgt_ids:
            continue

        src_node_ids = sorted({evidence_to_node_id[eid] for eid in valid_src_ids})
        tgt_node_ids = sorted({evidence_to_node_id[eid] for eid in valid_tgt_ids})

        # Select primary endpoint pair for this relationship; avoid dropping same-node hash pairs
        source_node_id = src_node_ids[0]
        target_node_id = tgt_node_ids[0]
        if source_node_id == target_node_id and len(tgt_node_ids) > 1:
            target_node_id = tgt_node_ids[1]

        supporting_ids = sorted(set(valid_src_ids + valid_tgt_ids))
        edge_type_code, edge_label = RULE_TO_EDGE_META.get(
            rel.rule_id, (rel.rule_id, rel.rule_name)
        )
        conf_enum = ConfidenceLevel(rel.confidence)
        review_enum = CorrelationReviewStatus(rel.review_status)

        rel_warnings = list(rel.warnings or [])
        warn_responses = (
            [CorrelationWarningResponse.model_validate(w) for w in rel_warnings]
            if include_warnings
            else []
        )
        warn_severities = [w.severity for w in rel_warnings]
        max_warn_sev = _max_severity(warn_severities)

        # Attach confidence & neighbor links back onto involved nodes
        for nid in {source_node_id, target_node_id}:
            if nid in node_buckets:
                node_buckets[nid]["confidences"].append(conf_enum)
                for w in rel_warnings:
                    node_buckets[nid]["warnings"][w.id] = w

        if source_node_id in node_buckets and target_node_id in node_buckets:
            if source_node_id != target_node_id:
                node_buckets[source_node_id]["related_node_ids"].add(target_node_id)
                node_buckets[target_node_id]["related_node_ids"].add(source_node_id)

        all_edges.append(
            GraphEdgeSchema(
                id=f"corr-{rel.id}",
                correlation_id=rel.id,
                source=source_node_id,
                target=target_node_id,
                rule_id=rel.rule_id,
                rule_name=rel.rule_name,
                edge_type=edge_type_code,
                edge_label=edge_label,
                confidence=conf_enum,
                confidence_label=EvidenceConfidenceLabel(
                    rel.confidence_label or EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
                ),
                effective_confidence_label=EvidenceConfidenceLabel(
                    rel.effective_confidence_label
                    or EvidenceConfidenceLabel.UNVERIFIED_LEAD.value
                ),
                confidence_explanation=list(rel.confidence_explanation or []),
                source_reliability_category=rel.source_reliability_category,
                freshness_status=FreshnessStatus(
                    rel.freshness_status or FreshnessStatus.UNKNOWN.value
                ),
                corroboration_count=rel.corroboration_count or 0,
                conflict_status=ConflictStatus(
                    rel.conflict_status or ConflictStatus.NO_CONFLICT.value
                ),
                supporting_evidence_ids=supporting_ids,
                supporting_evidence_count=len(supporting_ids),
                review_status=review_enum,
                review_notes=rel.review_notes,
                reviewed_at=rel.reviewed_at,
                has_warning=len(rel_warnings) > 0 if include_warnings else False,
                warning_count=len(rel_warnings) if include_warnings else 0,
                max_warning_severity=max_warn_sev if include_warnings else None,
                warnings=warn_responses,
                limitations=rel.limitations,
            )
        )

    # Materialize all nodes before filtering
    all_nodes: Dict[str, GraphNodeSchema] = {}
    for node_id, bucket in node_buckets.items():
        node_warnings = list(bucket["warnings"].values())
        warn_severities = [w.severity for w in node_warnings]
        warn_types = sorted({w.warning_type for w in node_warnings})
        all_nodes[node_id] = GraphNodeSchema(
            id=node_id,
            node_type=bucket["node_type"],
            indicator_value=bucket["indicator_value"],
            normalized_value=bucket["normalized_value"],
            confidence=_highest_confidence(bucket["confidences"]),
            evidence_count=len(bucket["evidence_ids"]),
            evidence_ids=bucket["evidence_ids"],
            primary_evidence_id=bucket["evidence_ids"][0] if bucket["evidence_ids"] else None,
            source_names=bucket["source_names"],
            warning_count=len(node_warnings) if include_warnings else 0,
            max_warning_severity=_max_severity(warn_severities) if include_warnings else None,
            warning_types=warn_types if include_warnings else [],
            related_node_ids=sorted(bucket["related_node_ids"]),
            position=GraphPositionSchema(x=0.0, y=0.0),
        )

    # 3. Apply filters cleanly without mutating stored records
    normalized_edge_filter = edge_type.strip().upper() if edge_type and edge_type.upper() != "ALL" else None
    normalized_rule_filter = rule_id.strip().upper() if rule_id and rule_id.upper() != "ALL" else None
    normalized_ind_filter = (
        indicator_type.strip().upper()
        if indicator_type and indicator_type.upper() != "ALL"
        else None
    )
    normalized_warn_filter = (
        warning_severity.strip().upper()
        if warning_severity and warning_severity.upper() != "ALL"
        else None
    )
    search_term = search.strip().lower() if search and search.strip() else None

    def _edge_matches(edge: GraphEdgeSchema) -> bool:
        if confidence is not None and edge.confidence != confidence:
            return False
        if normalized_edge_filter and edge.edge_type != normalized_edge_filter:
            return False
        if normalized_rule_filter and edge.rule_id.upper() != normalized_rule_filter:
            return False
        if review_status is not None and edge.review_status != review_status:
            return False
        if normalized_warn_filter:
            if normalized_warn_filter == "ANY_WARNING" and not edge.warnings and edge.warning_count == 0:
                return False
            elif normalized_warn_filter == "NO_WARNING" and edge.warning_count > 0:
                return False
            elif normalized_warn_filter in {"HIGH", "MEDIUM", "LOW"}:
                if (edge.max_warning_severity or "").upper() != normalized_warn_filter:
                    return False
        src_node = all_nodes.get(edge.source)
        tgt_node = all_nodes.get(edge.target)
        if normalized_ind_filter:
            src_ok = src_node is not None and src_node.node_type == normalized_ind_filter
            tgt_ok = tgt_node is not None and tgt_node.node_type == normalized_ind_filter
            if not (src_ok or tgt_ok):
                return False
        if search_term:
            haystack = " ".join(
                [
                    edge.edge_label,
                    edge.rule_name,
                    src_node.indicator_value if src_node else "",
                    tgt_node.indicator_value if tgt_node else "",
                ]
            ).lower()
            if search_term not in haystack:
                return False
        return True

    filtered_edges_all = [e for e in all_edges if _edge_matches(e)]

    # Paginate edges safely for large-graph performance
    offset = (page - 1) * page_size
    paginated_edges = filtered_edges_all[offset : offset + page_size]
    truncated = len(filtered_edges_all) > (offset + len(paginated_edges))

    edge_filters_active = any(
        [
            confidence is not None,
            normalized_edge_filter is not None,
            normalized_rule_filter is not None,
            review_status is not None,
            normalized_warn_filter is not None,
        ]
    )

    connected_node_ids: Set[str] = set()
    for edge in paginated_edges:
        connected_node_ids.add(edge.source)
        connected_node_ids.add(edge.target)

    filtered_nodes: List[GraphNodeSchema] = []
    for node in all_nodes.values():
        if edge_filters_active:
            if node.id not in connected_node_ids:
                continue
        else:
            if normalized_ind_filter and node.node_type != normalized_ind_filter:
                continue
            if search_term:
                in_connected = node.id in connected_node_ids
                in_self = search_term in node.indicator_value.lower() or search_term in node.node_type.lower()
                if not (in_connected or in_self):
                    continue
        filtered_nodes.append(node)

    _assign_deterministic_positions(filtered_nodes)

    node_type_counts: Dict[str, int] = {}
    for n in filtered_nodes:
        node_type_counts[n.node_type] = node_type_counts.get(n.node_type, 0) + 1

    confidence_counts: Dict[str, int] = {c.value: 0 for c in ConfidenceLevel}
    edge_type_counts: Dict[str, int] = {}
    for e in filtered_edges_all:
        confidence_counts[e.confidence.value] = confidence_counts.get(e.confidence.value, 0) + 1
        edge_type_counts[e.edge_type] = edge_type_counts.get(e.edge_type, 0) + 1

    warning_responses = (
        [CorrelationWarningResponse.model_validate(w) for w in warning_rows]
        if include_warnings
        else []
    )

    summary = GraphSummarySchema(
        total_nodes=len(all_nodes),
        filtered_nodes=len(filtered_nodes),
        total_edges=len(all_edges),
        filtered_edges=len(filtered_edges_all),
        warning_count=len(warning_rows) if include_warnings else 0,
        missing_evidence_references=missing_evidence_references,
        node_type_counts=node_type_counts,
        confidence_counts=confidence_counts,
        edge_type_counts=edge_type_counts,
    )

    return InvestigationGraphResponse(
        investigation_id=investigation.id,
        nodes=filtered_nodes,
        edges=paginated_edges,
        warnings=warning_responses,
        summary=summary,
        page=page,
        page_size=page_size,
        total_edges_unfiltered=len(all_edges),
        truncated=truncated,
    )
