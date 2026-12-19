from datetime import datetime, timezone

from sqlalchemy import CheckConstraint, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.enums import InvestigationStatus


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class Investigation(Base):
    """OSINT investigation case record with authorized-use purpose tracking."""

    __tablename__ = "investigations"
    __table_args__ = (
        CheckConstraint(
            "status IN ('ACTIVE', 'IN_REVIEW', 'COMPLETED', 'ARCHIVED')",
            name="valid_investigation_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    case_title: Mapped[str] = mapped_column(String(200), nullable=False, index=True)
    case_description: Mapped[str] = mapped_column(Text, nullable=False)
    case_reference: Mapped[str] = mapped_column(String(64), unique=True, nullable=False, index=True)
    investigation_purpose: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=InvestigationStatus.ACTIVE.value,
        index=True,
    )
    created_by: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    creator = relationship(
        "User",
        back_populates="created_investigations",
        foreign_keys=[created_by],
    )
    members = relationship(
        "InvestigationMember",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    identifiers = relationship(
        "InvestigationIdentifier",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    osint_lookups = relationship(
        "OsintLookup",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    evidence_records = relationship(
        "EvidenceRecord",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    verification_records = relationship(
        "IntegrityVerificationRecord",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    correlation_runs = relationship(
        "CorrelationRun",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    correlation_relationships = relationship(
        "CorrelationRelationship",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    correlation_warnings = relationship(
        "CorrelationWarning",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    apk_analyses = relationship(
        "APKAnalysis",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    reports = relationship(
        "InvestigationReport",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
    copilot_messages = relationship(
        "CopilotMessage",
        back_populates="investigation",
        cascade="all, delete-orphan",
    )
