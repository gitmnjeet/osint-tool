from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.core.deps import get_current_user
from app.db.session import get_db
from app.models.enums import CorrelationReviewStatus, EvidenceConfidenceLabel
from app.models.user import User
from app.schemas.cross_case import (
    CrossCaseGraphResponse,
    CrossCaseIndicatorDetailResponse,
    CrossCaseSharedIndicatorListResponse,
    CrossCaseSummaryResponse,
)
from app.services import cross_case_service

router = APIRouter(prefix="/cross-case", tags=["Cross-Case Intelligence"])


@router.get(
    "/summary",
    response_model=CrossCaseSummaryResponse,
    summary="Get RBAC-scoped cross-case intelligence summary KPIs",
)
def read_cross_case_summary(
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CrossCaseSummaryResponse:
    return cross_case_service.get_cross_case_summary(db, current_user)


@router.get(
    "/indicators",
    response_model=CrossCaseSharedIndicatorListResponse,
    summary="List shared technical indicators across authorized investigations",
)
def list_shared_indicators(
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    indicator_type: Optional[str] = Query(default=None, max_length=32),
    confidence_label: Optional[EvidenceConfidenceLabel] = Query(default=None),
    investigation_id: Optional[int] = Query(default=None, ge=1),
    review_status: Optional[CorrelationReviewStatus] = Query(default=None),
    date_from: Optional[datetime] = Query(default=None),
    date_to: Optional[datetime] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=160),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CrossCaseSharedIndicatorListResponse:
    return cross_case_service.list_cross_case_indicators(
        db,
        current_user,
        page=page,
        page_size=page_size,
        indicator_type=indicator_type,
        confidence_label=confidence_label,
        investigation_id=investigation_id,
        review_status=review_status,
        date_from=date_from,
        date_to=date_to,
        search=search,
    )


@router.get(
    "/indicator-detail",
    response_model=CrossCaseIndicatorDetailResponse,
    summary="Get full RBAC-scoped detail for a shared technical indicator",
)
def read_indicator_detail(
    indicator_type: str = Query(..., min_length=2, max_length=32),
    normalized_value: str = Query(..., min_length=1, max_length=2048),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CrossCaseIndicatorDetailResponse:
    return cross_case_service.get_cross_case_indicator_detail(
        db,
        current_user,
        indicator_type=indicator_type,
        normalized_value=normalized_value,
    )


@router.get(
    "/investigations/{investigation_id}/shared",
    response_model=CrossCaseSharedIndicatorListResponse,
    summary="List cross-case indicators linked to a specific authorized investigation",
)
def list_case_shared_indicators(
    investigation_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CrossCaseSharedIndicatorListResponse:
    return cross_case_service.list_investigation_shared_indicators(
        db,
        current_user,
        investigation_id=investigation_id,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/graph",
    response_model=CrossCaseGraphResponse,
    summary="Get RBAC-scoped cross-case investigation-indicator graph",
)
def read_cross_case_graph(
    indicator_type: Optional[str] = Query(default=None, max_length=32),
    confidence_label: Optional[EvidenceConfidenceLabel] = Query(default=None),
    investigation_id: Optional[int] = Query(default=None, ge=1),
    review_status: Optional[CorrelationReviewStatus] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=160),
    limit: int = Query(default=40, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CrossCaseGraphResponse:
    return cross_case_service.get_cross_case_graph(
        db,
        current_user,
        indicator_type=indicator_type,
        confidence_label=confidence_label,
        investigation_id=investigation_id,
        review_status=review_status,
        search=search,
        limit=limit,
    )


@router.get(
    "/export",
    summary="Export RBAC-scoped cross-case indicator overlaps as JSON",
)
def export_cross_case(
    indicator_type: Optional[str] = Query(default=None, max_length=32),
    confidence_label: Optional[EvidenceConfidenceLabel] = Query(default=None),
    investigation_id: Optional[int] = Query(default=None, ge=1),
    review_status: Optional[CorrelationReviewStatus] = Query(default=None),
    search: Optional[str] = Query(default=None, max_length=160),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    content_bytes, media_type, filename = cross_case_service.export_cross_case_json(
        db,
        current_user,
        indicator_type=indicator_type,
        confidence_label=confidence_label,
        investigation_id=investigation_id,
        review_status=review_status,
        search=search,
    )
    return Response(
        content=content_bytes,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
