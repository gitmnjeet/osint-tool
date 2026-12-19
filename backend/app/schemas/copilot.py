from datetime import datetime
from typing import List, Literal, Optional

from pydantic import BaseModel, ConfigDict, Field


class CopilotCitation(BaseModel):
    """Verified reference linking an AI-assisted answer back to an investigation record."""

    record_type: Literal["EVIDENCE", "CORRELATION", "APK", "WARNING"]
    record_id: int
    label: str


class CopilotChatRequest(BaseModel):
    """Question submitted to the investigation-scoped AI Copilot."""

    model_config = ConfigDict(extra="forbid")

    question: str = Field(..., min_length=2, max_length=2000)


class CopilotSummaryRequest(BaseModel):
    """Optional focus prompt when drafting an evidence-based investigation summary."""

    model_config = ConfigDict(extra="forbid")

    focus: Optional[str] = Field(default=None, max_length=500)


class CopilotMessageResponse(BaseModel):
    """Stored Copilot prompt or response message with verified citations."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    investigation_id: int
    user_id: int
    role: str
    content: str
    mode: str
    provider_name: Optional[str] = None
    ai_assisted_label: bool = True
    citations: List[CopilotCitation] = []
    uncertainty_notes: List[str] = []
    created_at: datetime


class CopilotStatusResponse(BaseModel):
    """Non-secret status telling the UI whether an external AI provider is configured."""

    provider_configured: bool
    provider_name: str
    active_mode: Literal["RULE_BASED", "AI_PROVIDER"]
    model_label: str


class CopilotChatResponse(BaseModel):
    """Response wrapper containing the persisted assistant message and status metadata."""

    message: CopilotMessageResponse
    provider_status: CopilotStatusResponse


class CopilotHistoryResponse(BaseModel):
    """Investigation-scoped Copilot chat history."""

    items: List[CopilotMessageResponse]
    total: int
    provider_status: CopilotStatusResponse
