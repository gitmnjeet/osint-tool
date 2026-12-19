from datetime import datetime, timezone

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    String,
    UniqueConstraint,
)
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base
from app.models.enums import MemberPermission


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class InvestigationMember(Base):
    """Per-case access assignment linking users to permitted investigations."""

    __tablename__ = "investigation_members"
    __table_args__ = (
        UniqueConstraint("investigation_id", "user_id", name="investigation_user"),
        CheckConstraint(
            "permission IN ('OWNER', 'EDITOR', 'VIEWER')",
            name="valid_member_permission",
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
        ForeignKey("users.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    permission: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default=MemberPermission.VIEWER.value,
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=utc_now
    )

    investigation = relationship("Investigation", back_populates="members")
    user = relationship("User", back_populates="memberships")
