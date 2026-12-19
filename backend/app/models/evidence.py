from datetime import datetime, timezone
from typing import Any, Dict, Optional

from sqlalchemy import (
    Boolean,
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


class EvidenceRecord(Base):
    """Tamper-evident hash-chained evidence record preserved from OSINT lookups and static analysis."""

    __tablename__ = "evidence_records"
    __table_args__ = (
        UniqueConstraint(
            "investigation_id",
            "previous_chain_hash",
            name="evidence_chain_link",
        ),
        UniqueConstraint(
            "investigation_id",
            "osint_result_id",
            name="evidence_osint_result",
        ),
        CheckConstraint(
            "record_category IN ('OBSERVATION', 'NEGATIVE_RESULT', 'FAILED_LOOKUP', 'APK_ARTIFACT')",
            name="valid_evidence_record_category",
        ),
        CheckConstraint(
            "lookup_status IN ('SUCCESS', 'NO_MATCH', 'UNAVAILABLE', 'RATE_LIMITED', 'ERROR', 'TIMEOUT', 'INVALID_RESPONSE', 'STATIC_ARTIFACT')",
            name="valid_evidence_lookup_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    osint_result_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("osint_lookup_results.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    raw_response_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("osint_raw_responses.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    raw_response_sha256: Mapped[Optional[str]] = mapped_column(
        String(64), nullable=True, index=True
    )
    record_category: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="OBSERVATION",
        server_default="OBSERVATION",
        index=True,
    )
    lookup_status: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="SUCCESS",
        server_default="SUCCESS",
        index=True,
    )
    evidence_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    source_reference: Mapped[str] = mapped_column(String(512), nullable=False)
    original_indicator: Mapped[str] = mapped_column(String(2048), nullable=False, index=True)
    normalized_data: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    collected_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False
    )
    created_by: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    content_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    previous_chain_hash: Mapped[str] = mapped_column(String(64), nullable=False)
    chain_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    investigation = relationship("Investigation", back_populates="evidence_records")
    collector = relationship("User")
    osint_result = relationship("OsintLookupResult")
    raw_response = relationship("OsintRawResponse")


class EvidenceCheckpoint(Base):
    """Canonical SHA-256 snapshot of an investigation's final chain hash for external/offline verification."""

    __tablename__ = "evidence_checkpoints"
    __table_args__ = (
        CheckConstraint(
            "last_compared_status IS NULL OR last_compared_status IN ('MATCHES', 'DIFFERS', 'CANNOT_VERIFY')",
            name="valid_checkpoint_comparison_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    checkpoint_uid: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    checkpoint_format_version: Mapped[str] = mapped_column(
        String(32), nullable=False, default="1.0", server_default="1.0"
    )
    chain_tip_evidence_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    evidence_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    final_chain_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    checkpoint_payload: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    checkpoint_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    external_reference: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    acknowledged_externally: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default="0"
    )
    acknowledged_at_utc: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    notes: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    last_compared_at_utc: Mapped[Optional[datetime]] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_compared_status: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    created_by: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    created_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    investigation = relationship("Investigation")
    creator = relationship("User")


class IntegrityVerificationRecord(Base):
    """Historical record of an investigation evidence ledger integrity verification run."""

    __tablename__ = "integrity_verification_records"
    __table_args__ = (
        CheckConstraint(
            "verification_status IN ('INTACT', 'TAMPER_DETECTED', 'CHAIN_BROKEN', 'VERIFICATION_ERROR')",
            name="valid_verification_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    verified_by: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    verification_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    first_failed_evidence_id: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    verification_summary: Mapped[str] = mapped_column(Text, nullable=False)
    verified_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    investigation = relationship("Investigation", back_populates="verification_records")
    verifier = relationship("User")
