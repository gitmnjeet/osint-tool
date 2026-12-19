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
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class OsintLookup(Base):
    """Persisted passive OSINT lookup batch initiated by an authorized user."""

    __tablename__ = "osint_lookups"
    __table_args__ = (
        CheckConstraint(
            "identifier_type IN ('EMAIL', 'DOMAIN', 'IP_ADDRESS', 'URL', 'USERNAME', 'PHONE_NUMBER', 'FILE_HASH')",
            name="valid_osint_identifier_type",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    investigation_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    identifier_type: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    original_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(2048), nullable=False, index=True)
    requested_sources: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    saved_to_investigation: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    initiated_by: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    investigation = relationship("Investigation", back_populates="osint_lookups")
    initiator = relationship("User")
    results = relationship(
        "OsintLookupResult",
        back_populates="lookup",
        cascade="all, delete-orphan",
    )


class OsintLookupResult(Base):
    """Normalized per-source OSINT connector result prepared for Phase 6 Evidence Ledger."""

    __tablename__ = "osint_lookup_results"
    __table_args__ = (
        CheckConstraint(
            "lookup_status IN ('SUCCESS', 'NO_MATCH', 'UNAVAILABLE', 'RATE_LIMITED', 'ERROR', 'TIMEOUT', 'INVALID_RESPONSE')",
            name="valid_osint_lookup_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    lookup_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("osint_lookups.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    investigation_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    source_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    indicator: Mapped[str] = mapped_column(String(2048), nullable=False)
    lookup_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    collected_at_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )
    source_reference: Mapped[str] = mapped_column(String(512), nullable=False)
    normalized_data: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    error_message: Mapped[Optional[str]] = mapped_column(Text, nullable=True)

    lookup = relationship("OsintLookup", back_populates="results")
    raw_response = relationship(
        "OsintRawResponse",
        back_populates="osint_result",
        uselist=False,
        cascade="all, delete-orphan",
    )


class OsintRawResponse(Base):
    """Sanitized, size-bounded original upstream OSINT response preserved separately from normalized JSON."""

    __tablename__ = "osint_raw_responses"
    __table_args__ = (
        CheckConstraint(
            "lookup_status IN ('SUCCESS', 'NO_MATCH', 'UNAVAILABLE', 'RATE_LIMITED', 'ERROR', 'TIMEOUT', 'INVALID_RESPONSE')",
            name="valid_raw_osint_lookup_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    osint_result_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("osint_lookup_results.id", ondelete="CASCADE"),
        nullable=False,
        unique=True,
        index=True,
    )
    lookup_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("osint_lookups.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    investigation_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=True,
        index=True,
    )
    case_reference: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    provider_name: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    connector_name: Mapped[str] = mapped_column(String(64), nullable=False)
    lookup_type: Mapped[str] = mapped_column(String(32), nullable=False)
    lookup_status: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    lookup_timestamp_utc: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )
    response_format: Mapped[str] = mapped_column(String(32), nullable=False, default="NONE")
    content_type: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    http_status_code: Mapped[Optional[int]] = mapped_column(Integer, nullable=True)
    raw_body: Mapped[str] = mapped_column(Text, nullable=False, default="")
    response_sha256: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    original_byte_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    stored_byte_size: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    is_truncated: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    request_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    osint_result = relationship("OsintLookupResult", back_populates="raw_response")
    lookup = relationship("OsintLookup")
