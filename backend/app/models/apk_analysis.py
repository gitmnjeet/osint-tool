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
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class APKAnalysis(Base):
    """Static APK metadata, security checks, and isolated artifact provenance record."""

    __tablename__ = "apk_analyses"
    __table_args__ = (
        CheckConstraint(
            "validation_status IN ('VALID', 'INVALID', 'MALFORMED')",
            name="valid_apk_validation_status",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    uploaded_by: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("users.id", ondelete="RESTRICT"),
        nullable=False,
        index=True,
    )
    original_filename: Mapped[str] = mapped_column(String(255), nullable=False)
    stored_rel_path: Mapped[Optional[str]] = mapped_column(String(512), nullable=True)
    file_size_bytes: Mapped[int] = mapped_column(Integer, nullable=False)
    sha256_hash: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    validation_status: Mapped[str] = mapped_column(
        String(32), nullable=False, default="VALID", index=True
    )
    package_name: Mapped[Optional[str]] = mapped_column(String(255), nullable=True, index=True)
    version_name: Mapped[Optional[str]] = mapped_column(String(128), nullable=True)
    version_code: Mapped[Optional[str]] = mapped_column(String(64), nullable=True)
    min_sdk: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    target_sdk: Mapped[Optional[str]] = mapped_column(String(32), nullable=True)
    declared_permissions: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    activities: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    services: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    receivers: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    providers: Mapped[List[str]] = mapped_column(JSON, nullable=False, default=list)
    manifest_metadata: Mapped[Dict[str, Any]] = mapped_column(JSON, nullable=False, default=dict)
    signing_certificates: Mapped[List[Dict[str, Any]]] = mapped_column(
        JSON, nullable=False, default=list
    )
    analysis_summary: Mapped[str] = mapped_column(Text, nullable=False)
    evidence_record_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("evidence_records.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now, index=True
    )

    investigation = relationship("Investigation", back_populates="apk_analyses")
    uploader = relationship("User")
    evidence_record = relationship("EvidenceRecord", foreign_keys=[evidence_record_id])
    permission_findings = relationship(
        "APKPermissionFinding",
        back_populates="analysis",
        cascade="all, delete-orphan",
    )
    extracted_indicators = relationship(
        "APKExtractedIndicator",
        back_populates="analysis",
        cascade="all, delete-orphan",
    )


class APKPermissionFinding(Base):
    """Explainable static observation on a declared Android permission."""

    __tablename__ = "apk_permission_findings"
    __table_args__ = (
        CheckConstraint(
            "severity IN ('HIGH', 'MEDIUM', 'LOW', 'INFO')",
            name="valid_apk_perm_severity",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    apk_analysis_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("apk_analyses.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    permission_name: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, index=True)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    limitation: Mapped[str] = mapped_column(Text, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    analysis = relationship("APKAnalysis", back_populates="permission_findings")


class APKExtractedIndicator(Base):
    """Normalized, deduplicated static technical indicator extracted from an APK."""

    __tablename__ = "apk_extracted_indicators"
    __table_args__ = (
        UniqueConstraint(
            "apk_analysis_id",
            "indicator_type",
            "normalized_value",
            name="apk_analysis_unique_indicator",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    apk_analysis_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("apk_analyses.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    investigation_id: Mapped[int] = mapped_column(
        Integer,
        ForeignKey("investigations.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    indicator_type: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    original_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    normalized_value: Mapped[str] = mapped_column(String(2048), nullable=False, index=True)
    validation_status: Mapped[str] = mapped_column(String(32), nullable=False, default="VALID")
    source_location: Mapped[str] = mapped_column(String(128), nullable=False)
    context_note: Mapped[Optional[str]] = mapped_column(Text, nullable=True)
    evidence_record_id: Mapped[Optional[int]] = mapped_column(
        Integer,
        ForeignKey("evidence_records.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    analysis = relationship("APKAnalysis", back_populates="extracted_indicators")
    evidence_record = relationship("EvidenceRecord", foreign_keys=[evidence_record_id])
