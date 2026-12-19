from typing import Optional

from fastapi import APIRouter, Depends, File, Query, UploadFile
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.apk_analysis import (
    APKAnalysisDetailResponse,
    APKAnalysisListResponse,
    APKEvidenceSaveRequest,
    APKExtractedIndicatorsListResponse,
)
from app.schemas.evidence import EvidenceRecordResponse
from app.services.apk import apk_service

router = APIRouter(
    prefix="/investigations/{investigation_id}/apk-analysis",
    tags=["APK Static Analysis"],
)


@router.post(
    "",
    response_model=APKAnalysisDetailResponse,
    status_code=201,
    summary="Upload and statically analyze an authorized APK file",
)
def upload_and_analyze_apk(
    investigation_id: int,
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> APKAnalysisDetailResponse:
    """Validate, hash, and statically analyze an APK without executing it."""
    return apk_service.analyze_apk_upload(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        upload_file=file,
    )


@router.get(
    "",
    response_model=APKAnalysisListResponse,
    summary="List APK static analyses in an investigation",
)
def list_apks(
    investigation_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> APKAnalysisListResponse:
    """Return paginated static APK analysis summaries."""
    return apk_service.list_apk_analyses(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{analysis_id}",
    response_model=APKAnalysisDetailResponse,
    summary="Get full static metadata, permissions, and extracted indicators for an APK",
)
def get_apk_detail(
    investigation_id: int,
    analysis_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> APKAnalysisDetailResponse:
    """Retrieve complete static APK analysis findings."""
    return apk_service.get_apk_analysis_detail(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        analysis_id=analysis_id,
    )


@router.get(
    "/{analysis_id}/indicators",
    response_model=APKExtractedIndicatorsListResponse,
    summary="List normalized technical indicators extracted from an APK",
)
def get_apk_indicators(
    investigation_id: int,
    analysis_id: int,
    indicator_type: Optional[str] = Query(default=None, max_length=64),
    search: Optional[str] = Query(default=None, max_length=120),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> APKExtractedIndicatorsListResponse:
    """Return filterable extracted technical indicators for OSINT/Correlation pivoting."""
    return apk_service.list_apk_extracted_indicators(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        analysis_id=analysis_id,
        indicator_type=indicator_type,
        search=search,
    )


@router.post(
    "/{analysis_id}/evidence",
    response_model=EvidenceRecordResponse,
    status_code=201,
    summary="Save static APK metadata or an extracted indicator to the Evidence Ledger",
)
def save_apk_evidence(
    investigation_id: int,
    analysis_id: int,
    payload: APKEvidenceSaveRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> EvidenceRecordResponse:
    """Preserve static APK findings in the Phase 6 hash-chained Evidence Ledger."""
    return apk_service.save_apk_finding_to_evidence(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        analysis_id=analysis_id,
        payload=payload,
    )
