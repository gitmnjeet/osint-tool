from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.core.exceptions import AppException
from app.core.rate_limit import PersistentSlidingWindowRateLimiter
from app.models.copilot import CopilotMessage
from app.models.user import User
from app.schemas.copilot import (
    CopilotChatResponse,
    CopilotHistoryResponse,
    CopilotMessageResponse,
    CopilotStatusResponse,
)
from app.services.audit_service import record_audit_event
from app.services.copilot.context_builder import build_copilot_context
from app.services.copilot.provider_base import ExternalHttpCopilotProvider
from app.services.copilot.response_validator import validate_copilot_output
from app.services.investigation_service import _ensure_can_view, _get_investigation_or_404

copilot_rate_limiter = PersistentSlidingWindowRateLimiter(namespace="copilot:")


def get_copilot_status(
    db: Session | None = None,
    current_user: User | None = None,
    investigation_id: int | None = None,
) -> CopilotStatusResponse:
    """Return non-secret AI provider availability metadata (enforcing case access when scoped)."""
    if db is not None and current_user is not None and investigation_id is not None:
        investigation = _get_investigation_or_404(db, investigation_id)
        _ensure_can_view(investigation, current_user)

    settings = get_settings()
    provider = (settings.ai_provider or "none").strip().lower()
    has_key = bool((settings.ai_api_key or "").strip())
    configured = provider not in {"", "none"} and has_key

    return CopilotStatusResponse(
        provider_configured=configured,
        provider_name=provider if configured else "RuleBasedExplainer",
        active_mode="AI_PROVIDER" if configured else "RULE_BASED",
        model_label=(
            f"{provider}:{settings.ai_model}"
            if configured
            else "Deterministic Rule-Based Mode (No External AI Key Configured)"
        ),
    )


def _enforce_copilot_rate_limit(db: Session, user_id: int) -> None:
    settings = get_settings()
    copilot_rate_limiter.check(
        key=f"user:{user_id}",
        max_attempts=settings.copilot_rate_limit_max_attempts,
        window_seconds=settings.copilot_rate_limit_window_seconds,
        db=db,
    )


def _execute_copilot_turn(
    db: Session,
    current_user: User,
    investigation_id: int,
    question: str,
    *,
    audit_action: str,
) -> CopilotChatResponse:
    settings = get_settings()
    clean_q = (question or "").strip()
    if len(clean_q) < 2:
        raise AppException(
            status_code=422,
            code="INVALID_COPILOT_PROMPT",
            message="Copilot question must contain at least 2 characters.",
        )
    if len(clean_q) > settings.copilot_max_message_chars:
        raise AppException(
            status_code=422,
            code="PROMPT_TOO_LONG",
            message=f"Copilot question exceeds maximum length of {settings.copilot_max_message_chars} characters.",
        )

    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)
    _enforce_copilot_rate_limit(db, current_user.id)

    context = build_copilot_context(db, investigation)
    raw_output = ExternalHttpCopilotProvider().generate(clean_q, context)
    validated_output = validate_copilot_output(clean_q, raw_output, context)

    user_msg = CopilotMessage(
        investigation_id=investigation.id,
        user_id=current_user.id,
        role="USER",
        content=clean_q,
        mode="USER_PROMPT",
        provider_name=None,
        ai_assisted_label=False,
        citations=[],
        uncertainty_notes=[],
    )
    assistant_msg = CopilotMessage(
        investigation_id=investigation.id,
        user_id=current_user.id,
        role="ASSISTANT",
        content=validated_output.text,
        mode=validated_output.mode,
        provider_name=validated_output.provider_name,
        ai_assisted_label=True,
        citations=validated_output.citations,
        uncertainty_notes=validated_output.uncertainty_notes,
    )
    db.add(user_msg)
    db.add(assistant_msg)
    db.flush()

    record_audit_event(
        db,
        user_id=current_user.id,
        action=audit_action,
        resource_type="copilot",
        resource_id=assistant_msg.id,
        details={
            "investigation_id": investigation.id,
            "mode": validated_output.mode,
            "citation_count": len(validated_output.citations),
        },
    )
    db.commit()
    db.refresh(assistant_msg)

    return CopilotChatResponse(
        message=CopilotMessageResponse.model_validate(assistant_msg),
        provider_status=get_copilot_status(),
    )


def chat_with_copilot(
    db: Session,
    current_user: User,
    investigation_id: int,
    question: str,
) -> CopilotChatResponse:
    """Answer an investigation-scoped question using verified evidence records only."""
    return _execute_copilot_turn(
        db,
        current_user,
        investigation_id,
        question,
        audit_action="COPILOT_CHAT",
    )


def generate_copilot_summary(
    db: Session,
    current_user: User,
    investigation_id: int,
    focus: str | None = None,
) -> CopilotChatResponse:
    """Draft an evidence-based investigation summary with traceable citations."""
    prompt = "Draft an evidence-based investigation summary covering verified evidence, correlations, warnings, APK analysis, and ledger integrity."
    if focus and focus.strip():
        prompt = f"{prompt} Focus: {focus.strip()}"
    return _execute_copilot_turn(
        db,
        current_user,
        investigation_id,
        prompt,
        audit_action="COPILOT_SUMMARY",
    )


def get_copilot_history(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    limit: int = 50,
) -> CopilotHistoryResponse:
    """Return chronological Copilot conversation history for an authorized investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    rows = list(
        db.scalars(
            select(CopilotMessage)
            .where(CopilotMessage.investigation_id == investigation.id)
            .order_by(CopilotMessage.id.asc())
            .limit(limit)
        ).all()
    )
    return CopilotHistoryResponse(
        items=[CopilotMessageResponse.model_validate(r) for r in rows],
        total=len(rows),
        provider_status=get_copilot_status(),
    )
