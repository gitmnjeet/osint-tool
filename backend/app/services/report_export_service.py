import csv
import io
import json
from datetime import datetime, timezone
from typing import Any, List, Tuple
from xml.sax.saxutils import escape as xml_escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.pdfgen import canvas
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.encryption import decrypt_text
from app.core.exceptions import AppException
from app.models.report import InvestigationReport
from app.models.user import User
from app.services.audit_service import record_audit_event
from app.services.evidence_hash import normalize_utc_timestamp
from app.services.evidence_service import _sanitize_evidence_data
from app.services.investigation_service import _ensure_can_view, _get_investigation_or_404


class _NumberedReportCanvas(canvas.Canvas):
    """Add page numbers and TraceSutra metadata footer to every PDF page."""

    def __init__(self, *args: Any, report_ref: str = "", generated_utc: str = "", **kwargs: Any):
        super().__init__(*args, **kwargs)
        self._saved_page_states: List[dict] = []
        self._report_ref = report_ref
        self._generated_utc = generated_utc

    def showPage(self) -> None:
        self._saved_page_states.append(dict(self.__dict__))
        self._startPage()

    def save(self) -> None:
        page_count = len(self._saved_page_states)
        for state in self._saved_page_states:
            self.__dict__.update(state)
            self._draw_footer(page_count)
            super().showPage()
        super().save()

    def _draw_footer(self, page_count: int) -> None:
        self.saveState()
        self.setFont("Helvetica", 8)
        self.setFillColor(colors.HexColor("#5B5566"))
        footer_left = f"TraceSutra OSINT Investigation Report · {self._report_ref} · Generated {self._generated_utc}"
        footer_right = f"Page {self._pageNumber} of {page_count}"
        self.drawString(0.55 * inch, 0.38 * inch, footer_left[:110])
        self.drawRightString(letter[0] - 0.55 * inch, 0.38 * inch, footer_right)
        self.restoreState()


def _safe_csv_cell(value: Any) -> str:
    """Neutralize spreadsheet formula prefixes (=, +, -, @) while preserving text safely."""
    text = str(value if value is not None else "")
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + text
    return text


def _safe_p(text: Any, style: ParagraphStyle) -> Paragraph:
    return Paragraph(xml_escape(str(text if text is not None else "")), style)


def export_investigation_report(
    db: Session,
    current_user: User,
    investigation_id: int,
    report_id: int,
    export_format: str,
) -> Tuple[bytes, str, str]:
    """Export a persisted 9-section InvestigationReport in PDF, JSON, or CSV format."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    report = db.scalar(
        select(InvestigationReport).where(
            InvestigationReport.id == report_id,
            InvestigationReport.investigation_id == investigation.id,
        )
    )
    if not report:
        raise AppException(
            status_code=404,
            code="REPORT_NOT_FOUND",
            message="Investigation report not found in this case.",
        )

    fmt = export_format.lower().strip()
    if fmt not in {"pdf", "json", "csv"}:
        raise AppException(
            status_code=400,
            code="UNSUPPORTED_EXPORT_FORMAT",
            message="Supported report export formats are pdf, json, and csv.",
        )

    sanitized_report = _sanitize_evidence_data(report.report_data or {})
    decrypted_notes = decrypt_text(report.analyst_notes)
    if isinstance(sanitized_report.get("analyst_notes_and_conclusion"), dict):
        sanitized_report["analyst_notes_and_conclusion"] = {
            **sanitized_report["analyst_notes_and_conclusion"],
            "analyst_notes": decrypted_notes,
        }
    exported_utc = normalize_utc_timestamp(datetime.now(timezone.utc))
    safe_ref = investigation.case_reference.lower()

    record_audit_event(
        db,
        user_id=current_user.id,
        action="EXPORT_REPORT",
        resource_type="report",
        resource_id=report.id,
        details={
            "investigation_id": investigation.id,
            "format": fmt,
        },
    )
    db.commit()

    if fmt == "json":
        payload = {
            "report_id": report.id,
            "investigation_id": report.investigation_id,
            "title": report.title,
            "status": report.status,
            "generated_at_utc": normalize_utc_timestamp(report.generated_at_utc),
            "exported_at_utc": exported_utc,
            "analyst_notes": decrypted_notes,
            "evidence_integrity": sanitized_report.get("integrity_and_limitations", {}),
            "sections": sanitized_report,
        }
        return (
            json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8"),
            "application/json",
            f"tracesutra-{safe_ref}-report-{report.id}.json",
        )

    if fmt == "csv":
        buf = io.StringIO()
        writer = csv.writer(buf)
        writer.writerow(
            [
                "report_id",
                "investigation_reference",
                "report_status",
                "report_generated_at_utc",
                "evidence_id",
                "evidence_type",
                "source_name",
                "original_indicator",
                "collected_at_utc",
                "content_hash",
                "chain_hash",
                "verification_status",
                "source_reference",
            ]
        )
        evidence_list = sanitized_report.get("evidence_summary") or []
        gen_iso = normalize_utc_timestamp(report.generated_at_utc)
        for ev in evidence_list:
            writer.writerow(
                [
                    report.id,
                    _safe_csv_cell(investigation.case_reference),
                    _safe_csv_cell(report.status),
                    gen_iso,
                    ev.get("evidence_id"),
                    _safe_csv_cell(ev.get("evidence_type")),
                    _safe_csv_cell(ev.get("source_name")),
                    _safe_csv_cell(ev.get("original_indicator")),
                    _safe_csv_cell(ev.get("collected_at_utc")),
                    _safe_csv_cell(ev.get("content_hash")),
                    _safe_csv_cell(ev.get("chain_hash")),
                    _safe_csv_cell(ev.get("verification_status")),
                    _safe_csv_cell(ev.get("source_reference")),
                ]
            )
        return (
            buf.getvalue().encode("utf-8"),
            "text/csv; charset=utf-8",
            f"tracesutra-{safe_ref}-report-{report.id}-appendix.csv",
        )

    # Print-friendly PDF generation
    pdf_buf = io.BytesIO()
    doc = SimpleDocTemplate(
        pdf_buf,
        pagesize=letter,
        leftMargin=0.55 * inch,
        rightMargin=0.55 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.65 * inch,
        title=f"TraceSutra Report {investigation.case_reference}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle(
        "TSReportTitle",
        parent=styles["Heading1"],
        fontSize=16,
        textColor=colors.HexColor("#4C1D95"),
        spaceAfter=6,
    )
    h2_style = ParagraphStyle(
        "TSReportH2",
        parent=styles["Heading2"],
        fontSize=11,
        textColor=colors.HexColor("#6D28D9"),
        spaceBefore=10,
        spaceAfter=4,
    )
    body_style = ParagraphStyle(
        "TSReportBody",
        parent=styles["Normal"],
        fontSize=8.5,
        leading=11.5,
        textColor=colors.HexColor("#1F2937"),
    )
    cell_style = ParagraphStyle(
        "TSReportCell",
        parent=styles["Normal"],
        fontSize=7.2,
        leading=9.5,
        textColor=colors.HexColor("#111827"),
    )

    cover = sanitized_report.get("cover", {})
    exec_sum = sanitized_report.get("executive_summary", {})
    scope = sanitized_report.get("investigation_scope", {})
    evidence_items = sanitized_report.get("evidence_summary", [])
    corr_items = sanitized_report.get("correlation_findings", [])
    apk_items = sanitized_report.get("apk_analysis_summary", [])
    osint_items = sanitized_report.get("osint_findings", [])
    notes_sec = sanitized_report.get("analyst_notes_and_conclusion", {})
    integ_sec = sanitized_report.get("integrity_and_limitations", {})

    elements: List[Any] = [
        _safe_p("TraceSutra – Investigator OSINT Assistant", title_style),
        _safe_p(
            f"1. Report Cover | Title: {report.title} | Case: {investigation.case_reference} (ID #{investigation.id}) | Status: {report.status} | Generated UTC: {cover.get('report_generated_at_utc', exported_utc)} | Creator: {cover.get('report_creator', {}).get('email', current_user.email)}",
            body_style,
        ),
        Spacer(1, 0.08 * inch),
        _safe_p("2. Executive Summary", h2_style),
        _safe_p(
            f"Purpose: {exec_sum.get('investigation_purpose', investigation.investigation_purpose)} | Evidence: {exec_sum.get('evidence_records_count', 0)} | Indicators: {exec_sum.get('indicators_count', 0)} | Correlations: {exec_sum.get('correlation_relationships_count', 0)} | Warnings: {exec_sum.get('warnings_count', 0)} | Integrity Status: {exec_sum.get('latest_ledger_integrity_status', 'INTACT')}",
            body_style,
        ),
        _safe_p("3. Investigation Scope & Limitations", h2_style),
        _safe_p(
            f"Description: {scope.get('case_description', '')} | Period UTC: {scope.get('analysis_period_start_utc', '')} to {scope.get('analysis_period_end_utc', '')} | Sources: {', '.join(scope.get('included_data_sources') or []) or 'None'} | Limitations: {scope.get('explicit_limitations', '')}",
            body_style,
        ),
        _safe_p(f"4. Evidence Summary ({len(evidence_items)})", h2_style),
    ]

    if evidence_items:
        ev_rows = [
            [
                _safe_p("<b>ID</b>", cell_style),
                _safe_p("<b>Source / Type</b>", cell_style),
                _safe_p("<b>Indicator</b>", cell_style),
                _safe_p("<b>SHA-256 Content & Chain Hash</b>", cell_style),
                _safe_p("<b>Status</b>", cell_style),
            ]
        ]
        for ev in evidence_items:
            ev_rows.append(
                [
                    _safe_p(ev.get("evidence_id"), cell_style),
                    _safe_p(f"{ev.get('source_name')} / {ev.get('evidence_type')}", cell_style),
                    _safe_p(f"{ev.get('original_indicator')}\nUTC: {ev.get('collected_at_utc')}", cell_style),
                    _safe_p(f"C: {ev.get('content_hash')}\nH: {ev.get('chain_hash')}", cell_style),
                    _safe_p(ev.get("verification_status"), cell_style),
                ]
            )
        tbl = Table(ev_rows, colWidths=[0.45 * inch, 1.2 * inch, 1.75 * inch, 3.15 * inch, 0.85 * inch], repeatRows=1)
        tbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDE9FE")),
                    ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ]
            )
        )
        elements.append(tbl)
    else:
        elements.append(_safe_p("No Evidence Ledger records preserved.", body_style))

    elements.append(_safe_p(f"5. Correlation Findings ({len(corr_items)})", h2_style))
    if corr_items:
        for rel in corr_items:
            elements.append(
                _safe_p(
                    f"Correlation #{rel.get('correlation_id')} [{rel.get('confidence')}] ({rel.get('rule_name')}): {rel.get('source_indicator')} <-> {rel.get('target_indicator')} | Review: {rel.get('review_status')} | Warnings: {len(rel.get('warnings') or [])}",
                    body_style,
                )
            )
    else:
        elements.append(_safe_p("No correlation relationships persisted.", body_style))

    elements.append(_safe_p(f"6. APK Analysis Summary ({len(apk_items)})", h2_style))
    if apk_items:
        for apk in apk_items:
            elements.append(
                _safe_p(
                    f"APK #{apk.get('analysis_id')} ({apk.get('package_name') or apk.get('original_filename')}) | Version: {apk.get('version_name')} | SHA-256: {apk.get('sha256_hash')} | Permissions: {len(apk.get('permission_findings') or [])} | Indicators: {len(apk.get('extracted_indicators') or [])} | {apk.get('static_limitations', '')}",
                    body_style,
                )
            )
    else:
        elements.append(_safe_p("No static APK analyses submitted.", body_style))

    elements.append(_safe_p(f"7. OSINT Findings ({len(osint_items)})", h2_style))
    if osint_items:
        for item in osint_items[:40]:
            elements.append(
                _safe_p(
                    f"[{item.get('source_name')}] {item.get('indicator')} -> {item.get('lookup_status')} ({item.get('lookup_timestamp_utc')}) | Ref: {item.get('source_reference')}",
                    body_style,
                )
            )
    else:
        elements.append(_safe_p("No OSINT lookup results persisted.", body_style))

    elements.append(_safe_p("8. Analyst Notes & Conclusion (Analyst-Authored Section)", h2_style))
    elements.append(
        _safe_p(
            notes_sec.get("analyst_notes") or "No analyst notes entered.",
            body_style,
        )
    )
    elements.append(_safe_p(notes_sec.get("conclusion_guardrail", ""), cell_style))

    elements.append(_safe_p("9. Integrity & Limitations", h2_style))
    integ_rows = [
        [_safe_p("<b>Field</b>", cell_style), _safe_p("<b>Value</b>", cell_style)],
        [_safe_p("Investigation ID", cell_style), _safe_p(integ_sec.get("investigation_id", investigation.id), cell_style)],
        [_safe_p("Total Evidence Records", cell_style), _safe_p(integ_sec.get("total_evidence_count", len(evidence_items)), cell_style)],
        [_safe_p("Successful OSINT Lookups", cell_style), _safe_p(integ_sec.get("successful_lookup_count", 0), cell_style)],
        [_safe_p("Failed OSINT Lookups", cell_style), _safe_p(integ_sec.get("failed_lookup_count", 0), cell_style)],
        [_safe_p("Final Evidence Chain Hash", cell_style), _safe_p(integ_sec.get("final_chain_hash", "N/A"), cell_style)],
        [_safe_p("Latest Checkpoint Hash", cell_style), _safe_p(integ_sec.get("latest_checkpoint_hash") or "None created", cell_style)],
        [_safe_p("Latest Checkpoint UTC", cell_style), _safe_p(integ_sec.get("latest_checkpoint_timestamp_utc") or "N/A", cell_style)],
        [_safe_p("Chain Verification Status", cell_style), _safe_p(integ_sec.get("chain_verification_status", integ_sec.get("current_chain_status")), cell_style)],
        [_safe_p("Checkpoint Verification Status", cell_style), _safe_p(integ_sec.get("checkpoint_verification_status", "NOT_CREATED"), cell_style)],
        [_safe_p("Report Generated UTC", cell_style), _safe_p(integ_sec.get("report_generated_at_utc", cover.get("report_generated_at_utc", exported_utc)), cell_style)],
    ]
    integ_tbl = Table(integ_rows, colWidths=[2.1 * inch, 5.3 * inch], repeatRows=1)
    integ_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDE9FE")),
                ("GRID", (0, 0), (-1, -1), 0.35, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ]
        )
    )
    elements.append(integ_tbl)
    elements.append(Spacer(1, 0.06 * inch))
    elements.append(
        _safe_p(
            f"Summary: {integ_sec.get('chain_summary', '')} | Distinction: {integ_sec.get('verification_distinction', '')} | Limitations: {integ_sec.get('integrity_limitations', '')}",
            body_style,
        )
    )

    gen_iso = normalize_utc_timestamp(report.generated_at_utc)
    doc.build(
        elements,
        canvasmaker=lambda *args, **kwargs: _NumberedReportCanvas(
            *args,
            report_ref=f"{investigation.case_reference} / Report #{report.id}",
            generated_utc=gen_iso,
            **kwargs,
        ),
    )

    return (
        pdf_buf.getvalue(),
        "application/pdf",
        f"tracesutra-{safe_ref}-report-{report.id}.pdf",
    )
