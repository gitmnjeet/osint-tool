from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import Boolean, CheckConstraint, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class CopilotMessage(Base):
    """Investigation-scoped Copilot interaction log with validated record citations."""

    __tablename__ = "copilot_messages"
    __table_args__ = (
        CheckConstraint(
            "role IN ('USER', 'ASSISTANT')",
            name="valid_copilot_role",
        ),
        CheckConstraint(
            "mode IN ('USER_PROMPT', 'RULE_BASED', 'AI_PROVIDER', 'INSUFFICIENT_DATA', 'FALLBACK')",
            name="valid_copilot_mode",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    user_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    role: Mapped[str] = mapped_column(String(16), nullable=False)
    content: Mapped[str] = mapped_column(Text, nullable=False)
    mode: Mapped[str] = mapped_column(String(32), nullable=False, default="RULE_BASED")
    provider_name: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    ai_assisted_label: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    citations: Mapped[List[Dict[str, Any]]] = mapped_column(JSON, nullable=False, default=list)
    uncertainty_notes: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    investigation = relationship("Investigation", back_populates="copilot_messages")
    user = relationship("User")
