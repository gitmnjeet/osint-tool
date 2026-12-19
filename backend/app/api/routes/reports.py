from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.report import (
    ReportCreateRequest,
    ReportDetailResponse,
    ReportListResponse,
    ReportUpdateRequest,
)
from app.services import report_export_service, report_service

router = APIRouter(tags=["Reports"])


@router.get(
    "/reports",
    response_model=ReportListResponse,
    summary="List reports across all investigations authorized for the current user",
)
def list_all_accessible_reports(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportListResponse:
    """List persisted reports across accessible cases."""
    return report_service.list_accessible_reports(
        db=db, current_user=current_user, page=page, page_size=page_size
    )


@router.post(
    "/investigations/{investigation_id}/reports",
    response_model=ReportDetailResponse,
    status_code=201,
    summary="Generate and persist a 9-section investigation report",
)
def create_report(
    investigation_id: int,
    payload: ReportCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> ReportDetailResponse:
    """Compile a report strictly from persisted investigation records."""
    return report_service.generate_investigation_report(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        payload=payload,
    )


@router.get(
    "/investigations/{investigation_id}/reports",
    response_model=ReportListResponse,
    summary="List persisted reports for an investigation",
)
def list_case_reports(
    investigation_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportListResponse:
    """Return paginated reports within a specific investigation."""
    return report_service.list_investigation_reports(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/investigations/{investigation_id}/reports/{report_id}",
    response_model=ReportDetailResponse,
    summary="Preview a persisted 9-section investigation report",
)
def get_report(
    investigation_id: int,
    report_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> ReportDetailResponse:
    """Return complete report data for interactive review and export."""
    return report_service.get_report_detail(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        report_id=report_id,
    )


@router.patch(
    "/investigations/{investigation_id}/reports/{report_id}",
    response_model=ReportDetailResponse,
    summary="Update analyst notes, title, or status on a report",
)
def update_report(
    investigation_id: int,
    report_id: int,
    payload: ReportUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> ReportDetailResponse:
    """Edit analyst-authored notes or finalize report status."""
    return report_service.update_investigation_report(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        report_id=report_id,
        payload=payload,
    )


@router.get(
    "/investigations/{investigation_id}/reports/{report_id}/export",
    summary="Export investigation report as PDF, JSON, or CSV appendix",
)
def export_report(
    investigation_id: int,
    report_id: int,
    format: str = Query(default="pdf", pattern="^(pdf|json|csv)$"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Export persisted report snapshot as PDF, JSON, or CSV."""
    content, media_type, filename = report_export_service.export_investigation_report(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        report_id=report_id,
        export_format=format,
    )
    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
