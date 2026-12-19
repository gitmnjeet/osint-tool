from datetime import datetime, timezone
from typing import Any, Dict

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class InvestigationReport(Base):
    """Persisted structured investigation report compiled from verified case records."""

    __tablename__ = "investigation_reports"
    __table_args__ = (
        CheckConstraint(
            "status IN ('DRAFT', 'FINALIZED', 'ARCHIVED')",
            name="valid_report_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    created_by: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="DRAFT", index=True)
    analyst_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    report_data: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    generated_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    investigation = relationship("Investigation", back_populates="reports")
    creator = relationship("User")
