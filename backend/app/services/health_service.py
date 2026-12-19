from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import Settings
from app.core.exceptions import AppException
from app.schemas.health import DatabaseHealthResponse, HealthResponse


def get_app_health(settings: Settings) -> HealthResponse:
    """Return current application health metadata."""
    return HealthResponse(
        status="OK",
        service=settings.app_name,
        environment=settings.app_env,
        version=settings.app_version,
        timestamp=datetime.now(timezone.utc),
    )


def check_database_health(db: Session, settings: Settings) -> DatabaseHealthResponse:
    """Verify database connectivity by executing a lightweight test query."""
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError as exc:
        raise AppException(
            status_code=503,
            code="DATABASE_UNAVAILABLE",
            message="Database connectivity check failed.",
            details={"backend": settings.database_backend},
        ) from exc

    return DatabaseHealthResponse(
        status="OK",
        database="connected",
        backend=settings.database_backend,
        timestamp=datetime.now(timezone.utc),
    )
