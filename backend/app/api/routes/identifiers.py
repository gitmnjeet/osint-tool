from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.core.deps import get_current_user
from app.core.rate_limit import rate_limit_identifiers
from app.db.session import get_db
from app.models.user import User
from app.schemas.identifier import (
    IdentifierDetectRequest,
    IdentifierDetectResponse,
    IdentifierValidateRequest,
    IdentifierValidationResponse,
    SupportedTypesResponse,
)
from app.services import identifier_service

router = APIRouter(prefix="/identifiers", tags=["Identifiers"])


@router.get(
    "/supported-types",
    response_model=SupportedTypesResponse,
    summary="List supported identifier types",
)
def supported_types(
    _current_user: User = Depends(get_current_user),
) -> SupportedTypesResponse:
    """Return all identifier categories supported by the validation engine."""
    return SupportedTypesResponse(items=identifier_service.get_supported_identifier_types())


@router.post(
    "/detect",
    response_model=IdentifierDetectResponse,
    dependencies=[Depends(rate_limit_identifiers("detect"))],
    summary="Auto-detect identifier type",
)
def detect_identifier(
    payload: IdentifierDetectRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IdentifierDetectResponse:
    """Infer identifier type when unambiguous or request manual selection."""
    return identifier_service.detect_identifier(db, current_user, payload)


@router.post(
    "/validate",
    response_model=IdentifierValidationResponse,
    dependencies=[Depends(rate_limit_identifiers("validate"))],
    summary="Validate and normalize an identifier",
)
def validate_identifier(
    payload: IdentifierValidateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IdentifierValidationResponse:
    """Validate, normalize, classify, and optionally attach an identifier to an investigation."""
    return identifier_service.validate_identifier(db, current_user, payload)
