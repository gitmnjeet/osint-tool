import shutil
import zipfile
from pathlib import Path
from typing import Optional

from fastapi import UploadFile
from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session, selectinload

from app.config import get_settings
from app.core.exceptions import AppException
from app.models.apk_analysis import (
    APKAnalysis,
    APKExtractedIndicator,
    APKPermissionFinding,
)
from app.models.user import User
from app.schemas.apk_analysis import (
    APKAnalysisDetailResponse,
    APKAnalysisListResponse,
    APKAnalysisSummaryResponse,
    APKEvidenceSaveRequest,
    APKExtractedIndicatorResponse,
    APKExtractedIndicatorsListResponse,
    APKPermissionFindingResponse,
)
from app.schemas.evidence import EvidenceRecordResponse
from app.services.apk.apk_validator import (
    cleanup_temp_file,
    stream_and_validate_apk,
)
from app.services.apk.axml_parser import parse_android_manifest
from app.services.apk.cert_parser import extract_signing_certificates
from app.services.apk.indicator_extractor import extract_static_apk_indicators
from app.services.apk.permission_analyzer import analyze_declared_permissions
from app.services.audit_service import record_audit_event
from app.services.evidence_service import create_evidence_from_apk
from app.services.investigation_service import (
    _ensure_can_edit,
    _ensure_can_view,
    _get_investigation_or_404,
)


def _resolve_isolated_storage_path(investigation_id: int, sha256_hash: str) -> tuple[Path, str]:
    """Resolve an isolated server-side path strictly outside public web directories."""
    settings = get_settings()
    base_dir = Path(settings.apk_storage_dir)
    if not base_dir.is_absolute():
        backend_root = Path(__file__).resolve().parents[3]
        base_dir = (backend_root / base_dir).resolve()
    else:
        base_dir = base_dir.resolve()

    case_dir = (base_dir / str(investigation_id)).resolve()
    if case_dir.parent != base_dir:
        raise AppException(
            status_code=500,
            code="STORAGE_CONFIG_ERROR",
            message="Invalid APK storage directory resolution.",
        )
    case_dir.mkdir(parents=True, exist_ok=True)
    target = (case_dir / f"{sha256_hash}.apk").resolve()
    rel = f"{investigation_id}/{sha256_hash}.apk"
    return target, rel


def _to_summary(row: APKAnalysis) -> APKAnalysisSummaryResponse:
    return APKAnalysisSummaryResponse(
        id=row.id,
        investigation_id=row.investigation_id,
        uploaded_by=row.uploaded_by,
        uploader=row.uploader,
        original_filename=row.original_filename,
        file_size_bytes=row.file_size_bytes,
        sha256_hash=row.sha256_hash,
        validation_status=row.validation_status,
        package_name=row.package_name,
        version_name=row.version_name,
        version_code=row.version_code,
        min_sdk=row.min_sdk,
        target_sdk=row.target_sdk,
        declared_permissions_count=len(row.declared_permissions or []),
        permission_findings_count=len(row.permission_findings or []),
        extracted_indicators_count=len(row.extracted_indicators or []),
        evidence_record_id=row.evidence_record_id,
        analysis_summary=row.analysis_summary,
        created_at=row.created_at,
    )


def analyze_apk_upload(
    db: Session,
    current_user: User,
    investigation_id: int,
    upload_file: UploadFile,
) -> APKAnalysisDetailResponse:
    """Perform static-only APK validation, metadata parsing, permission inspection, and indicator extraction."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)

    settings = get_settings()
    validated = stream_and_validate_apk(upload_file.file, upload_file.filename)
    stored_rel_path: Optional[str] = None

    try:
        with zipfile.ZipFile(validated.temp_path, "r") as zf:
            manifest_bytes = zf.read(validated.manifest_entry_name)
            manifest = parse_android_manifest(manifest_bytes)
            signing_certs = extract_signing_certificates(zf)
            perm_findings = analyze_declared_permissions(manifest.declared_permissions)
            extracted_indicators = extract_static_apk_indicators(
                zf=zf,
                manifest=manifest,
                sha256_hash=validated.sha256_hash,
                signing_certs=signing_certs,
            )

        if settings.apk_retain_uploaded_files:
            dest_path, stored_rel_path = _resolve_isolated_storage_path(
                investigation.id, validated.sha256_hash
            )
            if not dest_path.exists():
                shutil.copyfile(validated.temp_path, dest_path)

        high_perms = sum(1 for f in perm_findings if f.severity == "HIGH")
        summary_text = (
            f"Static analysis completed for {validated.sanitized_filename} "
            f"(package: {manifest.package_name or 'unknown'}). "
            f"Extracted {len(manifest.declared_permissions)} permissions "
            f"({high_perms} high-attention) and {len(extracted_indicators)} static technical indicator(s). "
            "Metadata and permissions do not confirm runtime behavior or malicious intent."
        )

        analysis = APKAnalysis(
            investigation_id=investigation.id,
            uploaded_by=current_user.id,
            original_filename=validated.sanitized_filename,
            stored_rel_path=stored_rel_path,
            file_size_bytes=validated.file_size_bytes,
            sha256_hash=validated.sha256_hash,
            validation_status="VALID",
            package_name=manifest.package_name,
            version_name=manifest.version_name,
            version_code=manifest.version_code,
            min_sdk=manifest.min_sdk,
            target_sdk=manifest.target_sdk,
            declared_permissions=manifest.declared_permissions,
            activities=manifest.activities,
            services=manifest.services,
            receivers=manifest.receivers,
            providers=manifest.providers,
            manifest_metadata=manifest.manifest_metadata,
            signing_certificates=signing_certs,
            analysis_summary=summary_text,
        )
        db.add(analysis)
        db.flush()

        for pf in perm_findings:
            db.add(
                APKPermissionFinding(
                    apk_analysis_id=analysis.id,
                    investigation_id=investigation.id,
                    permission_name=pf.permission_name,
                    category=pf.category,
                    severity=pf.severity,
                    rationale=pf.rationale,
                    limitation=pf.limitation,
                )
            )

        for ind in extracted_indicators:
            db.add(
                APKExtractedIndicator(
                    apk_analysis_id=analysis.id,
                    investigation_id=investigation.id,
                    indicator_type=ind.indicator_type,
                    original_value=ind.original_value,
                    normalized_value=ind.normalized_value,
                    validation_status=ind.validation_status,
                    source_location=ind.source_location,
                    context_note=ind.context_note,
                )
            )

        record_audit_event(
            db,
            user_id=current_user.id,
            action="ANALYZE_APK",
            resource_type="apk_analysis",
            resource_id=analysis.id,
            details={
                "investigation_id": investigation.id,
                "sha256_hash": validated.sha256_hash,
                "file_size_bytes": validated.file_size_bytes,
                "package_name": manifest.package_name,
                "indicators_count": len(extracted_indicators),
            },
        )
        db.commit()

        return get_apk_analysis_detail(db, current_user, investigation.id, analysis.id)
    finally:
        cleanup_temp_file(validated.temp_path)


def list_apk_analyses(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    page: int = 1,
    page_size: int = 20,
) -> APKAnalysisListResponse:
    """List static APK analyses within an authorized investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    base_stmt = (
        select(APKAnalysis)
        .options(
            selectinload(APKAnalysis.uploader),
            selectinload(APKAnalysis.permission_findings),
            selectinload(APKAnalysis.extracted_indicators),
        )
        .where(APKAnalysis.investigation_id == investigation.id)
    )
    total = db.scalar(
        select(func.count()).where(APKAnalysis.investigation_id == investigation.id)
    ) or 0
    rows = list(
        db.scalars(
            base_stmt.order_by(APKAnalysis.created_at.desc(), APKAnalysis.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )
    return APKAnalysisListResponse(
        items=[_to_summary(row) for row in rows],
        total=total,
        page=page,
        page_size=page_size,
    )


def get_apk_analysis_detail(
    db: Session,
    current_user: User,
    investigation_id: int,
    analysis_id: int,
) -> APKAnalysisDetailResponse:
    """Return full static metadata, permission observations, and extracted indicators."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    row = db.scalar(
        select(APKAnalysis)
        .options(
            selectinload(APKAnalysis.uploader),
            selectinload(APKAnalysis.permission_findings),
            selectinload(APKAnalysis.extracted_indicators),
        )
        .where(
            APKAnalysis.id == analysis_id,
            APKAnalysis.investigation_id == investigation.id,
        )
    )
    if not row:
        raise AppException(
            status_code=404,
            code="APK_ANALYSIS_NOT_FOUND",
            message="APK static analysis record not found in this investigation.",
        )

    return APKAnalysisDetailResponse(
        id=row.id,
        investigation_id=row.investigation_id,
        uploaded_by=row.uploaded_by,
        uploader=row.uploader,
        original_filename=row.original_filename,
        file_size_bytes=row.file_size_bytes,
        sha256_hash=row.sha256_hash,
        validation_status=row.validation_status,
        package_name=row.package_name,
        version_name=row.version_name,
        version_code=row.version_code,
        min_sdk=row.min_sdk,
        target_sdk=row.target_sdk,
        declared_permissions=row.declared_permissions or [],
        activities=row.activities or [],
        services=row.services or [],
        receivers=row.receivers or [],
        providers=row.providers or [],
        manifest_metadata=row.manifest_metadata or {},
        signing_certificates=row.signing_certificates or [],
        analysis_summary=row.analysis_summary,
        evidence_record_id=row.evidence_record_id,
        created_at=row.created_at,
        permission_findings=[
            APKPermissionFindingResponse.model_validate(pf)
            for pf in row.permission_findings
        ],
        extracted_indicators=[
            APKExtractedIndicatorResponse.model_validate(ind)
            for ind in row.extracted_indicators
        ],
    )


def list_apk_extracted_indicators(
    db: Session,
    current_user: User,
    investigation_id: int,
    analysis_id: int,
    *,
    indicator_type: Optional[str] = None,
    search: Optional[str] = None,
) -> APKExtractedIndicatorsListResponse:
    """List filterable technical indicators extracted from an APK analysis."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    analysis = db.scalar(
        select(APKAnalysis).where(
            APKAnalysis.id == analysis_id,
            APKAnalysis.investigation_id == investigation.id,
        )
    )
    if not analysis:
        raise AppException(
            status_code=404,
            code="APK_ANALYSIS_NOT_FOUND",
            message="APK static analysis record not found in this investigation.",
        )

    stmt = select(APKExtractedIndicator).where(
        APKExtractedIndicator.apk_analysis_id == analysis.id,
        APKExtractedIndicator.investigation_id == investigation.id,
    )
    if indicator_type and indicator_type.strip() and indicator_type.upper() != "ALL":
        stmt = stmt.where(
            APKExtractedIndicator.indicator_type == indicator_type.strip().upper()
        )
    if search and search.strip():
        pattern = f"%{search.strip().lower()}%"
        stmt = stmt.where(
            or_(
                func.lower(APKExtractedIndicator.normalized_value).like(pattern),
                func.lower(APKExtractedIndicator.original_value).like(pattern),
                func.lower(APKExtractedIndicator.source_location).like(pattern),
            )
        )

    rows = list(db.scalars(stmt.order_by(APKExtractedIndicator.id.asc())).all())
    return APKExtractedIndicatorsListResponse(
        items=[APKExtractedIndicatorResponse.model_validate(r) for r in rows],
        total=len(rows),
    )


def save_apk_finding_to_evidence(
    db: Session,
    current_user: User,
    investigation_id: int,
    analysis_id: int,
    payload: APKEvidenceSaveRequest,
) -> EvidenceRecordResponse:
    """Preserve static APK metadata or an extracted indicator in the Phase 6 Evidence Ledger."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)

    analysis = db.scalar(
        select(APKAnalysis).where(
            APKAnalysis.id == analysis_id,
            APKAnalysis.investigation_id == investigation.id,
        )
    )
    if not analysis:
        raise AppException(
            status_code=404,
            code="APK_ANALYSIS_NOT_FOUND",
            message="APK static analysis record not found in this investigation.",
        )

    if payload.target == "METADATA":
        if analysis.evidence_record_id is not None:
            raise AppException(
                status_code=409,
                code="DUPLICATE_EVIDENCE",
                message="Static metadata for this APK is already preserved in the evidence ledger.",
            )
        ev_resp = create_evidence_from_apk(
            db,
            current_user,
            investigation.id,
            evidence_type="FILE_HASH",
            source_reference=f"apk://{analysis.sha256_hash}/AndroidManifest.xml",
            original_indicator=analysis.sha256_hash,
            normalized_payload={
                "lookup_status": "SUCCESS",
                "indicator": analysis.sha256_hash,
                "data": {
                    "apk_analysis_id": analysis.id,
                    "original_filename": analysis.original_filename,
                    "file_size_bytes": analysis.file_size_bytes,
                    "sha256_hash": analysis.sha256_hash,
                    "package_name": analysis.package_name,
                    "version_name": analysis.version_name,
                    "version_code": analysis.version_code,
                    "min_sdk": analysis.min_sdk,
                    "target_sdk": analysis.target_sdk,
                    "declared_permissions_count": len(analysis.declared_permissions or []),
                    "signing_certificates": analysis.signing_certificates or [],
                },
            },
            collected_at_utc=analysis.created_at,
            audit_details={
                "apk_analysis_id": analysis.id,
                "target": "METADATA",
                "sha256_hash": analysis.sha256_hash,
            },
        )
        analysis.evidence_record_id = ev_resp.id
        db.commit()
        return ev_resp

    indicator = db.scalar(
        select(APKExtractedIndicator).where(
            APKExtractedIndicator.id == payload.indicator_id,
            APKExtractedIndicator.apk_analysis_id == analysis.id,
            APKExtractedIndicator.investigation_id == investigation.id,
        )
    )
    if not indicator:
        raise AppException(
            status_code=404,
            code="APK_INDICATOR_NOT_FOUND",
            message="Extracted APK indicator not found in this analysis.",
        )

    if indicator.evidence_record_id is not None:
        raise AppException(
            status_code=409,
            code="DUPLICATE_EVIDENCE",
            message="This extracted APK indicator is already preserved in the evidence ledger.",
        )

    ev_resp = create_evidence_from_apk(
        db,
        current_user,
        investigation.id,
        evidence_type=indicator.indicator_type,
        source_reference=f"apk://{analysis.sha256_hash}/{indicator.source_location}",
        original_indicator=indicator.normalized_value,
        normalized_payload={
            "lookup_status": "SUCCESS",
            "indicator": indicator.normalized_value,
            "data": {
                "apk_analysis_id": analysis.id,
                "apk_sha256": analysis.sha256_hash,
                "package_name": analysis.package_name,
                "original_filename": analysis.original_filename,
                "original_value": indicator.original_value,
                "normalized_value": indicator.normalized_value,
                "source_location": indicator.source_location,
                "context_note": indicator.context_note,
                **(
                    {"sha256_hash": indicator.normalized_value}
                    if indicator.indicator_type == "FILE_HASH"
                    else {}
                ),
            },
        },
        collected_at_utc=analysis.created_at,
        audit_details={
            "apk_analysis_id": analysis.id,
            "apk_indicator_id": indicator.id,
            "sha256_hash": analysis.sha256_hash,
        },
    )
    indicator.evidence_record_id = ev_resp.id
    db.commit()
    return ev_resp
