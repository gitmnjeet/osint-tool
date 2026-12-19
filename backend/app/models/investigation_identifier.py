from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    JSON,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class InvestigationIdentifier(Base):
    """Validated and normalized identifier associated with an investigation case."""

    __tablename__ = "investigation_identifiers"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id",
            "identifier_type",
            "normalized_value",
            name="investigation_identifier_unique",
        ),
        CheckConstraint(
            "identifier_type IN ('EMAIL', 'DOMAIN', 'IP_ADDRESS', 'URL', 'USERNAME', 'PHONE_NUMBER', 'FILE_HASH')",
            name="valid_identifier_type",
        ),
        CheckConstraint(
            "validation_status IN ('VALID', 'INVALID', 'NEEDS_REVIEW')",
            name="valid_identifier_validation_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    identifier_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    original_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(2048), nullable=False, index=True)
    validation_status: Mapped[str] = mapped_column(String(32), nullable=False)
    validation_message: Mapped[str] = mapped_column(Text, nullable=False)
    classification: Mapped[str] = mapped_column(String(64), nullable=False)
    details: Mapped[Optional[Dict[str, Any]]] = mapped_column(JSON, nullable=True)
    added_by: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    investigation = relationship("Investigation", back_populates="identifiers")
    added_by_user = relationship("User")
