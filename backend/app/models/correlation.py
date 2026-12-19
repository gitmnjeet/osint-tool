from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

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
from sqlalchemy.orm import Mapped, mapped_column, relationship as orm_relationship

from app.db.base import Base
from app.models.enums import (
    ConflictStatus,
    CorrelationReviewStatus,
    EvidenceConfidenceLabel,
    FreshnessStatus,
    SourceReliabilityCategory,
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class CorrelationRun(Base):
    """Audit-linked execution record of a correlation pass over investigation evidence."""

    __tablename__ = "correlation_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('COMPLETED', 'INSUFFICIENT_DATA', 'FAILED')",
            name="valid_correlation_run_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    initiated_by: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="COMPLETED")
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    relationships_found: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    warnings_found: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    investigation = orm_relationship("Investigation", back_populates="correlation_runs")
    initiator = orm_relationship("User")
    relationships = orm_relationship("CorrelationRelationship", back_populates="run")
    warnings = orm_relationship("CorrelationWarning", back_populates="run")


class CorrelationRelationship(Base):
    """Explainable rule-based relationship linking investigation evidence records."""

    __tablename__ = "correlation_relationships"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id",
            "relationship_key",
            name="investigation_correlation_key",
        ),
        CheckConstraint(
            "confidence IN ('HIGH', 'MEDIUM', 'LOW', 'INSUFFICIENT_DATA')",
            name="valid_correlation_confidence",
        ),
        CheckConstraint(
            "confidence_label IN ('VERIFIED', 'MATCHING_INDICATOR', 'UNVERIFIED_LEAD')",
            name="valid_correlation_confidence_label",
        ),
        CheckConstraint(
            "effective_confidence_label IN ('VERIFIED', 'MATCHING_INDICATOR', 'UNVERIFIED_LEAD')",
            name="valid_correlation_effective_confidence_label",
        ),
        CheckConstraint(
            "freshness_status IN ('FRESH', 'AGING', 'STALE', 'UNKNOWN')",
            name="valid_correlation_freshness_status",
        ),
        CheckConstraint(
            "conflict_status IN ('NO_CONFLICT', 'CONFLICT_DETECTED', 'INCOMPLETE_DATA')",
            name="valid_correlation_conflict_status",
        ),
        CheckConstraint(
            "review_status IN ('PENDING_REVIEW', 'CONFIRMED', 'DISMISSED_FALSE_LINK', 'NEEDS_CORROBORATION')",
            name="valid_correlation_review_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    run_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("correlation_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    relationship_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    rule_id: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    rule_name: Mapped[str] = mapped_column(String(128), nullable=False)
    source_evidence_ids: Mapped[List[int]] = mapped_column(JSON, nullable=False, default=list)
    target_evidence_ids: Mapped[List[int]] = mapped_column(JSON, nullable=False, default=list)
    source_indicator: Mapped[str] = mapped_column(String(2048), nullable=False)
    target_indicator: Mapped[str] = mapped_column(String(2048), nullable=False)
    matching_attributes: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    source_references: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    collection_timestamps: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    confidence: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    confidence_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=EvidenceConfidenceLabel.UNVERIFIED_LEAD.value,
        server_default=EvidenceConfidenceLabel.UNVERIFIED_LEAD.value,
        index=True,
    )
    effective_confidence_label: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=EvidenceConfidenceLabel.UNVERIFIED_LEAD.value,
        server_default=EvidenceConfidenceLabel.UNVERIFIED_LEAD.value,
        index=True,
    )
    confidence_explanation: Mapped[List[str]] = mapped_column(
        JSON, nullable=False, default=list, server_default="[]"
    )
    source_reliability_category: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default=SourceReliabilityCategory.UNCLASSIFIED.value,
        server_default=SourceReliabilityCategory.UNCLASSIFIED.value,
    )
    freshness_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=FreshnessStatus.UNKNOWN.value,
        server_default=FreshnessStatus.UNKNOWN.value,
        index=True,
    )
    corroboration_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default="0"
    )
    conflict_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=ConflictStatus.NO_CONFLICT.value,
        server_default=ConflictStatus.NO_CONFLICT.value,
        index=True,
    )
    evaluated_at_utc: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    score_components: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    limitations: Mapped[str] = mapped_column(Text, nullable=False)
    review_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=CorrelationReviewStatus.PENDING_REVIEW.value,
        index=True,
    )
    reviewed_by: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="SET NULL"),
        nullable=True,
    )
    review_notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    reviewed_at: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, onupdate=utc_now
    )

    run = orm_relationship("CorrelationRun", back_populates="relationships")
    investigation = orm_relationship("Investigation", back_populates="correlation_relationships")
    reviewer = orm_relationship("User")
    warnings = orm_relationship(
        "CorrelationWarning",
        back_populates="relationship",
        cascade="all, delete-orphan",
    )
    review_history = orm_relationship(
        "CorrelationReviewHistory",
        back_populates="relationship",
        cascade="all, delete-orphan",
        order_by="CorrelationReviewHistory.reviewed_at_utc.desc(), CorrelationReviewHistory.id.desc()",
    )


class CorrelationWarning(Base):
    """False-link or data-quality warning flagged without silently dropping relationships."""

    __tablename__ = "correlation_warnings"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id",
            "warning_key",
            name="investigation_warning_key",
        ),
        CheckConstraint(
            "severity IN ('HIGH', 'MEDIUM', 'LOW')",
            name="valid_warning_severity",
        ),
        CheckConstraint(
            "status IN ('OPEN', 'ACKNOWLEDGED', 'RESOLVED')",
            name="valid_warning_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    run_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("correlation_runs.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    relationship_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("correlation_relationships.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    warning_key: Mapped[str] = mapped_column(String(128), nullable=False, index=True)
    warning_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    affected_evidence_ids: Mapped[List[int]] = mapped_column(JSON, nullable=False, default=list)
    recommended_review: Mapped[str] = mapped_column(Text, nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="OPEN", index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    run = orm_relationship("CorrelationRun", back_populates="warnings")
    investigation = orm_relationship("Investigation", back_populates="correlation_warnings")
    relationship = orm_relationship("CorrelationRelationship", back_populates="warnings")


class CorrelationReviewHistory(Base):
    """Immutable analyst governance log retaining all confirmation/rejection decisions."""

    __tablename__ = "correlation_review_history"
    __table_args__ = (
        CheckConstraint(
            "previous_review_status IN ('PENDING_REVIEW', 'CONFIRMED', 'DISMISSED_FALSE_LINK', 'NEEDS_CORROBORATION')",
            name="valid_history_prev_review_status",
        ),
        CheckConstraint(
            "new_review_status IN ('PENDING_REVIEW', 'CONFIRMED', 'DISMISSED_FALSE_LINK', 'NEEDS_CORROBORATION')",
            name="valid_history_new_review_status",
        ),
        CheckConstraint(
            "previous_confidence_label IN ('VERIFIED', 'MATCHING_INDICATOR', 'UNVERIFIED_LEAD')",
            name="valid_history_prev_confidence_label",
        ),
        CheckConstraint(
            "new_confidence_label IN ('VERIFIED', 'MATCHING_INDICATOR', 'UNVERIFIED_LEAD')",
            name="valid_history_new_confidence_label",
        ),
        CheckConstraint(
            "calculated_confidence_label IN ('VERIFIED', 'MATCHING_INDICATOR', 'UNVERIFIED_LEAD')",
            name="valid_history_calc_confidence_label",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    relationship_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("correlation_relationships.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    reviewer_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    previous_review_status: Mapped[str] = mapped_column(String(32), nullable=False)
    new_review_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    previous_confidence_label: Mapped[str] = mapped_column(String(32), nullable=False)
    new_confidence_label: Mapped[str] = mapped_column(String(32), nullable=False)
    calculated_confidence_label: Mapped[str] = mapped_column(String(32), nullable=False)
    reason: Mapped[str] = mapped_column(Text, nullable=False)
    supporting_evidence_ids: Mapped[List[int]] = mapped_column(
        JSON, nullable=False, default=list
    )
    reviewed_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    relationship = orm_relationship("CorrelationRelationship", back_populates="review_history")
    reviewer = orm_relationship("User")
