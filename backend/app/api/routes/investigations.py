from typing import List, Optional

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models.enums import InvestigationStatus, UserRole
from app.models.user import User
from app.schemas.auth import UserPublic
from app.schemas.identifier import (
    InvestigationIdentifierListResponse,
    InvestigationIdentifierResponse,
)
from app.schemas.investigation import (
    InvestigationCreateRequest,
    InvestigationListResponse,
    InvestigationMemberAddRequest,
    InvestigationResponse,
    InvestigationUpdateRequest,
)
from app.schemas.osint import OsintLookupListResponse
from app.services import identifier_service, investigation_service, osint_service

router = APIRouter(prefix="/investigations", tags=["Investigations"])


@router.post(
    "",
    response_model=InvestigationResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new investigation",
)
def create_investigation(
    payload: InvestigationCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> InvestigationResponse:
    """Create a new investigation case (ADMIN and INVESTIGATOR roles only)."""
    investigation = investigation_service.create_investigation(db, current_user, payload)
    return InvestigationResponse.model_validate(investigation)


@router.get(
    "",
    response_model=InvestigationListResponse,
    summary="List authorized investigations",
)
def list_investigations(
    search: Optional[str] = Query(default=None, max_length=120),
    status_filter: Optional[InvestigationStatus] = Query(default=None, alias="status"),
    include_archived: bool = Query(default=True),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> InvestigationListResponse:
    """Return investigations accessible to the authenticated user."""
    items = investigation_service.list_investigations(
        db,
        current_user,
        search=search,
        status=status_filter,
        include_archived=include_archived,
    )
    return InvestigationListResponse(
        items=[InvestigationResponse.model_validate(item) for item in items],
        total=len(items),
    )


@router.get(
    "/{investigation_id}",
    response_model=InvestigationResponse,
    summary="Get investigation details",
)
def get_investigation(
    investigation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> InvestigationResponse:
    """Return a single investigation if the user is authorized to view it."""
    investigation = investigation_service.get_investigation(db, current_user, investigation_id)
    return InvestigationResponse.model_validate(investigation)


@router.put(
    "/{investigation_id}",
    response_model=InvestigationResponse,
    summary="Update investigation details",
)
def update_investigation(
    investigation_id: int,
    payload: InvestigationUpdateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> InvestigationResponse:
    """Update permitted investigation fields."""
    investigation = investigation_service.update_investigation(
        db, current_user, investigation_id, payload
    )
    return InvestigationResponse.model_validate(investigation)


@router.delete(
    "/{investigation_id}",
    response_model=InvestigationResponse,
    summary="Archive an investigation",
)
def archive_investigation(
    investigation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> InvestigationResponse:
    """Archive an investigation instead of permanently deleting case records."""
    investigation = investigation_service.archive_investigation(
        db, current_user, investigation_id
    )
    return InvestigationResponse.model_validate(investigation)


@router.get(
    "/{investigation_id}/available-users",
    response_model=List[UserPublic],
    summary="List active users eligible for case membership",
)
def list_available_users(
    investigation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> List[UserPublic]:
    """List active users not yet assigned to this investigation (ADMIN or case OWNER only)."""
    users = investigation_service.list_available_users_for_investigation(
        db, current_user, investigation_id
    )
    return [UserPublic.model_validate(u) for u in users]


@router.post(
    "/{investigation_id}/members",
    response_model=InvestigationResponse,
    summary="Assign case member permission",
)
def add_member(
    investigation_id: int,
    payload: InvestigationMemberAddRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> InvestigationResponse:
    """Grant or update a user's case-level access permission."""
    investigation = investigation_service.add_investigation_member(
        db, current_user, investigation_id, payload
    )
    return InvestigationResponse.model_validate(investigation)


@router.delete(
    "/{investigation_id}/members/{target_user_id}",
    response_model=InvestigationResponse,
    summary="Remove case member",
)
def remove_member(
    investigation_id: int,
    target_user_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> InvestigationResponse:
    """Revoke a user's case-level access permission."""
    investigation = investigation_service.remove_investigation_member(
        db, current_user, investigation_id, target_user_id
    )
    return InvestigationResponse.model_validate(investigation)


@router.get(
    "/{investigation_id}/identifiers",
    response_model=InvestigationIdentifierListResponse,
    summary="List identifiers associated with an investigation",
)
def list_case_identifiers(
    investigation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> InvestigationIdentifierListResponse:
    """Return validated identifiers saved to a permitted investigation."""
    items = identifier_service.list_investigation_identifiers(
        db, current_user, investigation_id
    )
    return InvestigationIdentifierListResponse(
        items=[InvestigationIdentifierResponse.model_validate(item) for item in items],
        total=len(items),
    )


@router.delete(
    "/{investigation_id}/identifiers/{identifier_id}",
    status_code=status.HTTP_204_NO_CONTENT,
    summary="Remove an identifier from an investigation",
)
def delete_case_identifier(
    investigation_id: int,
    identifier_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> None:
    """Remove an associated identifier from a permitted investigation."""
    identifier_service.remove_investigation_identifier(
        db, current_user, investigation_id, identifier_id
    )


@router.get(
    "/{investigation_id}/osint-lookups",
    response_model=OsintLookupListResponse,
    summary="List saved OSINT lookups for an investigation",
)
def list_case_osint_lookups(
    investigation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> OsintLookupListResponse:
    """Return saved passive OSINT lookups associated with a permitted investigation."""
    items = osint_service.list_investigation_osint_lookups(
        db, current_user, investigation_id
    )
    return OsintLookupListResponse(items=items, total=len(items))
