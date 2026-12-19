import json
import re
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from typing import Optional, Tuple

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.correlation import CorrelationRelationship
from app.models.enums import ConfidenceLevel, CorrelationReviewStatus
from app.models.user import User
from app.services import graph_service
from app.services.audit_service import record_audit_event
from app.services.evidence_hash import normalize_utc_timestamp
from app.services.evidence_service import _sanitize_evidence_data
from app.services.investigation_service import _ensure_can_view, _get_investigation_or_404

GRAPHML_NS = "http://graphml.graphdrawing.org/xmlns"
XSI_NS = "http://www.w3.org/2001/XMLSchema-instance"
SCHEMA_LOC = (
    "http://graphml.graphdrawing.org/xmlns "
    "http://graphml.graphdrawing.org/xmlns/1.0/graphml.xsd"
)

# XML 1.0 prohibits ASCII control characters other than \t (0x09), \n (0x0A), \r (0x0D).
_INVALID_XML_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _xml_safe_text(value: object) -> str:
    text = "" if value is None else str(value)
    return _INVALID_XML_CHARS_RE.sub("", text)


def _add_data(parent: ET.Element, key_id: str, value: object) -> None:
    if value is None:
        return
    el = ET.SubElement(parent, f"{{{GRAPHML_NS}}}data", {"key": key_id})
    el.text = _xml_safe_text(value)


def export_investigation_graphml(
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
) -> Tuple[bytes, str, str]:
    """Serialize an authorized investigation graph as a valid, XML-escaped GraphML document."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    graph_payload = graph_service.get_investigation_graph(
        db=db,
        current_user=current_user,
        investigation_id=investigation.id,
        confidence=confidence,
        edge_type=edge_type,
        rule_id=rule_id,
        indicator_type=indicator_type,
        review_status=review_status,
        warning_severity=warning_severity,
        search=search,
        include_warnings=include_warnings,
        page=1,
        page_size=5000,
    )

    corr_rows = list(
        db.scalars(
            select(CorrelationRelationship).where(
                CorrelationRelationship.investigation_id == investigation.id
            )
        ).all()
    )
    corr_by_id = {row.id: row for row in corr_rows}

    exported_utc = normalize_utc_timestamp(datetime.now(timezone.utc))

    ET.register_namespace("", GRAPHML_NS)
    ET.register_namespace("xsi", XSI_NS)

    root = ET.Element(
        f"{{{GRAPHML_NS}}}graphml",
        {f"{{{XSI_NS}}}schemaLocation": SCHEMA_LOC},
    )

    key_defs = [
        # Graph-level attributes
        ("g_investigation_id", "graph", "investigation_id", "int"),
        ("g_case_reference", "graph", "case_reference", "string"),
        ("g_exported_at_utc", "graph", "exported_at_utc", "string"),
        # Node attributes
        ("n_node_type", "node", "node_type", "string"),
        ("n_indicator_value", "node", "indicator_value", "string"),
        ("n_normalized_value", "node", "normalized_value", "string"),
        ("n_confidence", "node", "confidence", "string"),
        ("n_evidence_count", "node", "evidence_count", "int"),
        ("n_evidence_ids", "node", "evidence_ids", "string"),
        ("n_source_names", "node", "source_names", "string"),
        ("n_warning_count", "node", "warning_count", "int"),
        ("n_max_warning_severity", "node", "max_warning_severity", "string"),
        ("n_warning_types", "node", "warning_types", "string"),
        ("n_pos_x", "node", "pos_x", "double"),
        ("n_pos_y", "node", "pos_y", "double"),
        # Edge attributes
        ("e_correlation_id", "edge", "correlation_id", "int"),
        ("e_rule_id", "edge", "rule_id", "string"),
        ("e_rule_name", "edge", "rule_name", "string"),
        ("e_edge_type", "edge", "edge_type", "string"),
        ("e_edge_label", "edge", "edge_label", "string"),
        ("e_confidence", "edge", "confidence", "string"),
        ("e_confidence_label", "edge", "confidence_label", "string"),
        ("e_effective_confidence_label", "edge", "effective_confidence_label", "string"),
        ("e_review_status", "edge", "review_status", "string"),
        ("e_is_rejected", "edge", "is_rejected", "boolean"),
        ("e_reviewed_at_utc", "edge", "reviewed_at_utc", "string"),
        ("e_supporting_evidence_ids", "edge", "supporting_evidence_ids", "string"),
        ("e_supporting_evidence_count", "edge", "supporting_evidence_count", "int"),
        ("e_source_references", "edge", "source_references", "string"),
        ("e_confidence_explanation", "edge", "confidence_explanation", "string"),
        ("e_has_warning", "edge", "has_warning", "boolean"),
        ("e_warning_count", "edge", "warning_count", "int"),
        ("e_max_warning_severity", "edge", "max_warning_severity", "string"),
    ]
    for key_id, target, attr_name, attr_type in key_defs:
        ET.SubElement(
            root,
            f"{{{GRAPHML_NS}}}key",
            {
                "id": key_id,
                "for": target,
                "attr.name": attr_name,
                "attr.type": attr_type,
            },
        )

    graph_el = ET.SubElement(
        root,
        f"{{{GRAPHML_NS}}}graph",
        {
            "id": f"investigation-{investigation.id}",
            "edgedefault": "directed",
        },
    )
    _add_data(graph_el, "g_investigation_id", investigation.id)
    _add_data(graph_el, "g_case_reference", investigation.case_reference)
    _add_data(graph_el, "g_exported_at_utc", exported_utc)

    for node in graph_payload.nodes:
        node_el = ET.SubElement(graph_el, f"{{{GRAPHML_NS}}}node", {"id": _xml_safe_text(node.id)})
        _add_data(node_el, "n_node_type", node.node_type)
        _add_data(node_el, "n_indicator_value", node.indicator_value)
        _add_data(node_el, "n_normalized_value", node.normalized_value)
        _add_data(node_el, "n_confidence", node.confidence.value if node.confidence else None)
        _add_data(node_el, "n_evidence_count", node.evidence_count)
        _add_data(node_el, "n_evidence_ids", json.dumps(node.evidence_ids or []))
        _add_data(node_el, "n_source_names", json.dumps(node.source_names or []))
        _add_data(node_el, "n_warning_count", node.warning_count)
        _add_data(node_el, "n_max_warning_severity", node.max_warning_severity)
        _add_data(node_el, "n_warning_types", json.dumps(node.warning_types or []))
        _add_data(node_el, "n_pos_x", node.position.x)
        _add_data(node_el, "n_pos_y", node.position.y)

    for edge in graph_payload.edges:
        corr = corr_by_id.get(edge.correlation_id)
        is_rejected = edge.review_status == CorrelationReviewStatus.DISMISSED_FALSE_LINK
        safe_refs = _sanitize_evidence_data(corr.source_references or []) if corr else []
        reviewed_iso = (
            normalize_utc_timestamp(corr.reviewed_at)
            if corr and corr.reviewed_at
            else None
        )
        edge_el = ET.SubElement(
            graph_el,
            f"{{{GRAPHML_NS}}}edge",
            {
                "id": _xml_safe_text(edge.id),
                "source": _xml_safe_text(edge.source),
                "target": _xml_safe_text(edge.target),
                "directed": "true",
            },
        )
        _add_data(edge_el, "e_correlation_id", edge.correlation_id)
        _add_data(edge_el, "e_rule_id", edge.rule_id)
        _add_data(edge_el, "e_rule_name", edge.rule_name)
        _add_data(edge_el, "e_edge_type", edge.edge_type)
        _add_data(edge_el, "e_edge_label", edge.edge_label)
        _add_data(edge_el, "e_confidence", edge.confidence.value)
        _add_data(edge_el, "e_confidence_label", edge.confidence_label.value)
        _add_data(edge_el, "e_effective_confidence_label", edge.effective_confidence_label.value)
        _add_data(edge_el, "e_review_status", edge.review_status.value)
        _add_data(edge_el, "e_is_rejected", "true" if is_rejected else "false")
        _add_data(edge_el, "e_reviewed_at_utc", reviewed_iso)
        _add_data(edge_el, "e_supporting_evidence_ids", json.dumps(edge.supporting_evidence_ids or []))
        _add_data(edge_el, "e_supporting_evidence_count", edge.supporting_evidence_count)
        _add_data(edge_el, "e_source_references", json.dumps(safe_refs, ensure_ascii=False))
        _add_data(
            edge_el,
            "e_confidence_explanation",
            json.dumps(edge.confidence_explanation or [], ensure_ascii=False),
        )
        _add_data(edge_el, "e_has_warning", "true" if edge.has_warning else "false")
        _add_data(edge_el, "e_warning_count", edge.warning_count)
        _add_data(edge_el, "e_max_warning_severity", edge.max_warning_severity)

    ET.indent(root, space="  ")
    xml_bytes = ET.tostring(root, encoding="utf-8", xml_declaration=True)

    record_audit_event(
        db,
        user_id=current_user.id,
        action="EXPORT_GRAPHML",
        resource_type="graph_export",
        resource_id=investigation.id,
        details={
            "investigation_id": investigation.id,
            "node_count": len(graph_payload.nodes),
            "edge_count": len(graph_payload.edges),
        },
    )
    db.commit()

    safe_ref = re.sub(r"[^a-z0-9_-]+", "-", investigation.case_reference.lower()).strip("-") or str(
        investigation.id
    )
    return xml_bytes, "application/graphml+xml; charset=utf-8", f"tracesutra-{safe_ref}-graph.graphml"
