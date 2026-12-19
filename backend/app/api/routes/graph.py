from typing import Optional

from fastapi import APIRouter, Depends, Query, Response
from sqlalchemy.orm import Session

from app.core.deps import get_current_user
from app.db.session import get_db
from app.models.enums import ConfidenceLevel, CorrelationReviewStatus
from app.models.user import User
from app.schemas.graph import InvestigationGraphResponse
from app.services import graph_export_service, graph_service

router = APIRouter(
    prefix="/investigations/{investigation_id}/graph",
    tags=["Investigation Graph"],
)


@router.get(
    "",
    response_model=InvestigationGraphResponse,
    summary="Build an interactive investigation graph from existing evidence and correlations",
)
def get_graph(
    investigation_id: int,
    confidence: Optional[ConfidenceLevel] = Query(default=None),
    edge_type: Optional[str] = Query(default=None, max_length=64),
    rule_id: Optional[str] = Query(default=None, max_length=64),
    indicator_type: Optional[str] = Query(default=None, max_length=64),
    review_status: Optional[CorrelationReviewStatus] = Query(default=None),
    warning_severity: Optional[str] = Query(default=None, max_length=32),
    search: Optional[str] = Query(default=None, max_length=120),
    include_warnings: bool = Query(default=True),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=200, ge=1, le=500),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> InvestigationGraphResponse:
    """Return traceable nodes, correlation edges, warnings, and summary metrics."""
    return graph_service.get_investigation_graph(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        confidence=confidence,
        edge_type=edge_type,
        rule_id=rule_id,
        indicator_type=indicator_type,
        review_status=review_status,
        warning_severity=warning_severity,
        search=search,
        include_warnings=include_warnings,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/export/graphml",
    summary="Export investigation graph as GraphML XML",
)
def export_graphml(
    investigation_id: int,
    confidence: Optional[ConfidenceLevel] = Query(default=None),
    edge_type: Optional[str] = Query(default=None, max_length=64),
    rule_id: Optional[str] = Query(default=None, max_length=64),
    indicator_type: Optional[str] = Query(default=None, max_length=64),
    review_status: Optional[CorrelationReviewStatus] = Query(default=None),
    warning_severity: Optional[str] = Query(default=None, max_length=32),
    search: Optional[str] = Query(default=None, max_length=120),
    include_warnings: bool = Query(default=True),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Download the investigation graph in XML-escaped GraphML format with confidence & evidence refs."""
    xml_bytes, media_type, filename = graph_export_service.export_investigation_graphml(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        confidence=confidence,
        edge_type=edge_type,
        rule_id=rule_id,
        indicator_type=indicator_type,
        review_status=review_status,
        warning_severity=warning_severity,
        search=search,
        include_warnings=include_warnings,
    )
    return Response(
        content=xml_bytes,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )
