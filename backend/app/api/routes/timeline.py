from datetime import datetime
from typing import Optional

from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.deps import get_current_user
from app.db.session import get_db
from app.models.user import User
from app.schemas.timeline import (
    TimelineEventDetailResponse,
    TimelineListResponse,
)
from app.services import timeline_service

router = APIRouter(prefix="/investigations/{investigation_id}/timeline", tags=["Timeline"])


@router.get(
    "",
    response_model=TimelineListResponse,
    summary="Get chronological RBAC-scoped timeline events for an investigation",
)
def read_investigation_timeline(
    investigation_id: int,
    event_type: Optional[str] = Query(default=None, max_length=64),
    category: Optional[str] = Query(default=None, max_length=32),
    start_date: Optional[datetime] = Query(default=None),
    end_date: Optional[datetime] = Query(default=None),
    actor_id: Optional[int] = Query(default=None, ge=1),
    sort_order: str = Query(default="desc", pattern="^(asc|desc)$"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> TimelineListResponse:
    return timeline_service.get_investigation_timeline(
        db,
        current_user,
        investigation_id,
        event_type=event_type,
        category=category,
        start_date=start_date,
        end_date=end_date,
        actor_id=actor_id,
        sort_order=sort_order,
        page=page,
        page_size=page_size,
    )


@router.get(
    "/{event_id}",
    response_model=TimelineEventDetailResponse,
    summary="Get full metadata for a specific authorized timeline event",
)
def read_timeline_event_detail(
    investigation_id: int,
    event_id: str,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> TimelineEventDetailResponse:
    return timeline_service.get_timeline_event_detail(
        db,
        current_user,
        investigation_id,
        event_id,
    )
