import csv
import io
import json
from datetime import datetime, timezone
from typing import Tuple
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.models.evidence import EvidenceRecord
from app.models.user import User
from app.services.audit_service import record_audit_event
from app.services.evidence_hash import GENESIS_CHAIN_HASH, normalize_utc_timestamp
from app.services.evidence_service import _evaluate_chain, _sanitize_evidence_data
from app.services.investigation_service import _ensure_can_view, _get_investigation_or_404

INTEGRITY_LIMITATIONS_NOTE = (
    "Hash chaining makes unauthorized edits or record deletions detectable when verified "
    "against a trusted checkpoint, but does not render the database physically immutable. "
    "An exported file is not independently authentic unless verified against a separately "
    "trusted checkpoint."
)


def export_investigation_evidence(
    db: Session,
    current_user: User,
    investigation_id: int,
    export_format: str,
) -> Tuple[bytes, str, str]:
    """Generate JSON, CSV, or PDF evidence ledger export for an authorized investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    records = list(
        db.scalars(
            select(EvidenceRecord)
            .options(selectinload(EvidenceRecord.collector))
            .where(EvidenceRecord.investigation_id == investigation.id)
            .order_by(EvidenceRecord.id.asc())
        ).all()
    )

    overall_status, first_failed_id, summary, per_record_status, _ = _evaluate_chain(
        db, investigation.id
    )
    exported_at = normalize_utc_timestamp(datetime.now(timezone.utc))

    record_audit_event(
        db,
        user_id=current_user.id,
        action="EXPORT_EVIDENCE_LEDGER",
        resource_type="evidence_export",
        resource_id=investigation.id,
        details={
            "investigation_id": investigation.id,
            "format": export_format,
            "record_count": len(records),
            "integrity_status": overall_status.value,
        },
    )
    db.commit()

    fmt = export_format.lower().strip()
    safe_ref = investigation.case_reference.lower()

    final_chain_hash = records[-1].chain_hash if records else GENESIS_CHAIN_HASH

    if fmt == "json":
        payload = {
            "export_metadata": {
                "investigation_id": investigation.id,
                "investigation_reference": investigation.case_reference,
                "case_title": investigation.case_title,
                "exported_at_utc": exported_at,
                "exported_by": current_user.email,
                "hash_algorithm": "SHA-256",
                "genesis_chain_hash": GENESIS_CHAIN_HASH,
                "final_chain_hash": final_chain_hash,
                "integrity_verification_status": overall_status.value,
                "first_failed_evidence_id": first_failed_id,
                "verification_summary": summary,
                "limitations_and_verification_note": INTEGRITY_LIMITATIONS_NOTE,
            },
            "evidence_records": [
                {
                    "evidence_id": rec.id,
                    "investigation_id": rec.investigation_id,
                    "record_category": getattr(rec, "record_category", "OBSERVATION"),
                    "lookup_status": getattr(rec, "lookup_status", "SUCCESS"),
                    "evidence_type": rec.evidence_type,
                    "original_indicator": rec.original_indicator,
                    "source_name": rec.source_name,
                    "source_reference": rec.source_reference,
                    "collected_at_utc": normalize_utc_timestamp(rec.collected_at_utc),
                    "collected_by": rec.collector.email if rec.collector else rec.created_by,
                    "content_hash": rec.content_hash,
                    "previous_chain_hash": rec.previous_chain_hash,
                    "chain_hash": rec.chain_hash,
                    "raw_response_sha256": getattr(rec, "raw_response_sha256", None),
                    "integrity_status": per_record_status.get(rec.id, overall_status).value,
                    "normalized_data": _sanitize_evidence_data(rec.normalized_data),
                }
                for rec in records
            ],
        }
        return (
            json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8"),
            "application/json",
            f"tracesutra-{safe_ref}-evidence.json",
        )

    if fmt == "csv":
        buffer = io.StringIO()
        writer = csv.writer(buffer)
        writer.writerow(
            [
                "evidence_id",
                "investigation_reference",
                "evidence_type",
                "original_indicator",
                "source_name",
                "source_reference",
                "collected_at_utc",
                "content_hash",
                "previous_chain_hash",
                "chain_hash",
                "integrity_status",
                "ledger_verification_status",
                "verification_limitations",
                "normalized_data_json",
            ]
        )
        for rec in records:
            writer.writerow(
                [
                    rec.id,
                    investigation.case_reference,
                    rec.evidence_type,
                    rec.original_indicator,
                    rec.source_name,
                    rec.source_reference,
                    normalize_utc_timestamp(rec.collected_at_utc),
                    rec.content_hash,
                    rec.previous_chain_hash,
                    rec.chain_hash,
                    per_record_status.get(rec.id, overall_status).value,
                    overall_status.value,
                    INTEGRITY_LIMITATIONS_NOTE,
                    json.dumps(
                        _sanitize_evidence_data(rec.normalized_data),
                        sort_keys=True,
                        ensure_ascii=False,
                    ),
                ]
            )
        return (
            buffer.getvalue().encode("utf-8"),
            "text/csv; charset=utf-8",
            f"tracesutra-{safe_ref}-evidence.csv",
        )

    # PDF generation using ReportLab
    pdf_buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        pdf_buffer,
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.6 * inch,
        bottomMargin=0.6 * inch,
        title=f"TraceSutra Evidence Ledger - {investigation.case_reference}",
    )
    styles = getSampleStyleSheet()
    heading_style = ParagraphStyle(
        "TSHeading",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#4C1D95"),
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "TSBody",
        parent=styles["BodyText"],
        fontSize=9,
        leading=12,
        textColor=colors.HexColor("#1F2937"),
    )
    mono_style = ParagraphStyle(
        "TSMono",
        parent=styles["BodyText"],
        fontName="Courier",
        fontSize=7.5,
        leading=9.5,
        textColor=colors.HexColor("#111827"),
    )

    elements = [
        Paragraph("TraceSutra – Tamper-Evident Evidence Ledger Export", heading_style),
        Paragraph(
            f"<b>Investigation Reference:</b> {xml_escape(investigation.case_reference)} &nbsp;|&nbsp; "
            f"<b>Case Title:</b> {xml_escape(investigation.case_title)}",
            body_style,
        ),
        Paragraph(
            f"<b>Exported UTC:</b> {xml_escape(exported_at)} &nbsp;|&nbsp; "
            f"<b>Ledger Integrity Status:</b> {xml_escape(overall_status.value)}",
            body_style,
        ),
        Paragraph(f"<b>Verification Summary:</b> {xml_escape(summary)}", body_style),
        Spacer(1, 8),
        Paragraph(
            f"<b>Integrity & Verification Notice:</b> {xml_escape(INTEGRITY_LIMITATIONS_NOTE)}",
            body_style,
        ),
        Spacer(1, 14),
    ]

    if not records:
        elements.append(
            Paragraph("No evidence records exist in this investigation at export time.", body_style)
        )
    else:
        table_data = [
            [
                Paragraph("<b>ID</b>", body_style),
                Paragraph("<b>Type / Source</b>", body_style),
                Paragraph("<b>Indicator & Reference</b>", body_style),
                Paragraph("<b>Collected UTC</b>", body_style),
                Paragraph("<b>SHA-256 Content & Chain Hashes</b>", body_style),
                Paragraph("<b>Status</b>", body_style),
            ]
        ]
        for rec in records:
            rec_status = per_record_status.get(rec.id, overall_status).value
            table_data.append(
                [
                    Paragraph(f"#{rec.id}", body_style),
                    Paragraph(
                        f"{xml_escape(rec.evidence_type)}<br/>{xml_escape(rec.source_name)}",
                        body_style,
                    ),
                    Paragraph(
                        f"<b>{xml_escape(rec.original_indicator)}</b><br/>"
                        f"{xml_escape(rec.source_reference)}",
                        mono_style,
                    ),
                    Paragraph(xml_escape(normalize_utc_timestamp(rec.collected_at_utc)), mono_style),
                    Paragraph(
                        f"C: {rec.content_hash[:24]}...<br/>"
                        f"P: {rec.previous_chain_hash[:24]}...<br/>"
                        f"L: {rec.chain_hash[:24]}...",
                        mono_style,
                    ),
                    Paragraph(f"<b>{xml_escape(rec_status)}</b>", body_style),
                ]
            )

        table = Table(
            table_data,
            colWidths=[0.45 * inch, 1.05 * inch, 2.0 * inch, 1.25 * inch, 1.7 * inch, 0.85 * inch],
            repeatRows=1,
        )
        table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDE9FE")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.HexColor("#4C1D95")),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#D1D5DB")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        elements.append(table)

    doc.build(elements)
    return (
        pdf_buffer.getvalue(),
        "application/pdf",
        f"tracesutra-{safe_ref}-evidence.pdf",
    )
