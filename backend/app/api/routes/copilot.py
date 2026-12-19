from fastapi import APIRouter, Depends, Query
from sqlalchemy.orm import Session

from app.core.deps import get_current_user
from app.db.session import get_db
from app.models.user import User
from app.schemas.copilot import (
    CopilotChatRequest,
    CopilotChatResponse,
    CopilotHistoryResponse,
    CopilotStatusResponse,
    CopilotSummaryRequest,
)
from app.services.copilot import copilot_service

router = APIRouter(
    prefix="/investigations/{investigation_id}/copilot",
    tags=["AI Copilot"],
)


@router.get(
    "/status",
    response_model=CopilotStatusResponse,
    summary="Check non-secret AI Copilot provider availability",
)
def copilot_status(
    investigation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CopilotStatusResponse:
    """Return Copilot provider availability without leaking API keys."""
    return copilot_service.get_copilot_status(
        db=db, current_user=current_user, investigation_id=investigation_id
    )


@router.post(
    "/chat",
    response_model=CopilotChatResponse,
    summary="Ask an evidence-grounded question about the selected investigation",
)
def copilot_chat(
    investigation_id: int,
    payload: CopilotChatRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CopilotChatResponse:
    """Answer analyst questions using only scoped investigation records."""
    return copilot_service.chat_with_copilot(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        question=payload.question,
    )


@router.get(
    "/history",
    response_model=CopilotHistoryResponse,
    summary="Get investigation-scoped Copilot conversation history",
)
def copilot_history(
    investigation_id: int,
    limit: int = Query(default=50, ge=1, le=200),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CopilotHistoryResponse:
    """Retrieve stored Copilot conversation messages for the case."""
    return copilot_service.get_copilot_history(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        limit=limit,
    )


@router.post(
    "/summary",
    response_model=CopilotChatResponse,
    summary="Draft an evidence-based investigation summary with citations",
)
def copilot_summary(
    investigation_id: int,
    payload: CopilotSummaryRequest | None = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CopilotChatResponse:
    """Generate an explainable summary grounded strictly in saved records."""
    return copilot_service.generate_copilot_summary(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        focus=payload.focus if payload else None,
    )
