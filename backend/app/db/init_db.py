from sqlalchemy import Engine

import app.models  # noqa: F401 - ensures all ORM models are registered on Base.metadata
from app.db.base import Base
from app.db.session import engine


def init_db(bind_engine: Engine | None = None) -> None:
    """Create database tables for all registered ORM models."""
    target_engine = bind_engine or engine
    Base.metadata.create_all(bind=target_engine)
