from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.config import Settings, get_settings
from app.core.deps import get_current_user
from app.core.rate_limit import rate_limit_osint
from app.db.session import get_db
from app.models.user import User
from app.schemas.osint import (
    OsintLookupRequest,
    OsintLookupResponse,
    OsintRawResponseSchema,
    OsintSourcesResponse,
)
from app.services import osint_service
from app.services.osint.connector_registry import list_source_descriptors

router = APIRouter(prefix="/osint", tags=["OSINT Lookup"])


@router.get(
    "/sources",
    response_model=OsintSourcesResponse,
    summary="List available passive OSINT connectors",
)
def list_sources(
    settings: Settings = Depends(get_settings),
    _current_user: User = Depends(get_current_user),
) -> OsintSourcesResponse:
    """Return metadata and configuration status for all registered OSINT sources."""
    return OsintSourcesResponse(items=list_source_descriptors(settings))


@router.post(
    "/lookup",
    response_model=OsintLookupResponse,
    dependencies=[Depends(rate_limit_osint("lookup"))],
    summary="Run a passive multi-source OSINT lookup",
)
def execute_lookup(
    payload: OsintLookupRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
    settings: Settings = Depends(get_settings),
) -> OsintLookupResponse:
    """Execute authorized passive OSINT connectors for a validated technical indicator."""
    return osint_service.run_osint_lookup(db, current_user, settings, payload)


@router.get(
    "/lookup/{lookup_id}",
    response_model=OsintLookupResponse,
    summary="Retrieve a persisted OSINT lookup",
)
def read_lookup(
    lookup_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> OsintLookupResponse:
    """Return normalized OSINT connector outputs for an authorized lookup."""
    return osint_service.get_osint_lookup(db, current_user, lookup_id)


@router.get(
    "/results/{result_id}/raw-response",
    response_model=OsintRawResponseSchema,
    summary="Retrieve preserved original OSINT response",
)
def read_raw_response(
    result_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> OsintRawResponseSchema:
    """Return sanitized, size-bounded original upstream OSINT response and its SHA-256 hash."""
    return osint_service.get_osint_raw_response(db, current_user, result_id)
