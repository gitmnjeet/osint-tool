from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.db.session import get_db
from app.schemas.health import DatabaseHealthResponse, ErrorResponse, HealthResponse
from app.services.health_service import check_database_health, get_app_health

router = APIRouter(prefix="/health", tags=["Health"])


@router.get(
    "",
    response_model=HealthResponse,
    summary="Application health check",
    description="Returns service readiness and environment metadata.",
)
def health_check(settings: Settings = Depends(get_settings)) -> HealthResponse:
    """Return application health status."""
    return get_app_health(settings)


@router.get(
    "/db",
    response_model=DatabaseHealthResponse,
    responses={503: {"model": ErrorResponse, "description": "Database unavailable"}},
    summary="Database health check",
    description="Verifies SQLAlchemy database connectivity.",
)
def database_health_check(
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> DatabaseHealthResponse:
    """Verify database connectivity via SQLAlchemy session."""
    return check_database_health(db, settings)
