from typing import Literal, Optional

from fastapi import APIRouter, Depends, Query, Response, status
from sqlalchemy.orm import Session

from app.core.deps import get_current_user, require_roles
from app.db.session import get_db
from app.models.enums import UserRole
from app.models.user import User
from app.schemas.evidence import (
    CheckpointAcknowledgeRequest,
    CheckpointCreateRequest,
    CheckpointVerificationResultResponse,
    CheckpointVerifyRequest,
    EvidenceCheckpointListResponse,
    EvidenceCheckpointResponse,
    EvidenceCreateRequest,
    EvidenceListResponse,
    EvidenceLookupAttemptListResponse,
    EvidenceRecordResponse,
    IntegrityVerificationResponse,
    VerificationHistoryResponse,
)
from app.schemas.osint import OsintRawResponseSchema
from app.services import (
    evidence_checkpoint_service,
    evidence_export_service,
    evidence_service,
)

router = APIRouter(
    prefix="/investigations/{investigation_id}/evidence",
    tags=["Evidence Ledger"],
)


@router.post(
    "",
    response_model=EvidenceRecordResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Preserve an OSINT result as tamper-evident evidence",
)
def create_evidence(
    investigation_id: int,
    payload: EvidenceCreateRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> EvidenceRecordResponse:
    """Save an actual OSINT connector result into the investigation hash chain."""
    return evidence_service.create_evidence_from_osint(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        osint_result_id=payload.osint_result_id,
        allow_failed_lookup=payload.allow_failed_lookup,
    )


@router.get(
    "",
    response_model=EvidenceListResponse,
    summary="List paginated evidence records for an investigation",
)
def list_evidence(
    investigation_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    search: Optional[str] = Query(default=None, max_length=120),
    source_name: Optional[str] = Query(default=None, max_length=64),
    evidence_type: Optional[str] = Query(default=None, max_length=64),
    lookup_status: Optional[str] = Query(default=None, max_length=32),
    record_category: Optional[str] = Query(default=None, max_length=32),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> EvidenceListResponse:
    """Return paginated evidence records with integrity status and latest verification."""
    return evidence_service.list_evidence(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        page=page,
        page_size=page_size,
        search=search,
        source_name=source_name,
        evidence_type=evidence_type,
        lookup_status=lookup_status,
        record_category=record_category,
    )


@router.get(
    "/lookup-attempts",
    response_model=EvidenceLookupAttemptListResponse,
    summary="List historical OSINT lookup attempts including failures",
)
def list_lookup_attempts(
    investigation_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    lookup_status: Optional[str] = Query(default=None, max_length=32),
    source_name: Optional[str] = Query(default=None, max_length=64),
    search: Optional[str] = Query(default=None, max_length=120),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> EvidenceLookupAttemptListResponse:
    """Return paginated OSINT lookup attempts and their preserved raw response metadata."""
    return evidence_service.list_evidence_lookup_attempts(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        page=page,
        page_size=page_size,
        lookup_status=lookup_status,
        source_name=source_name,
        search=search,
    )


@router.post(
    "/checkpoints",
    response_model=EvidenceCheckpointResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a deterministic external integrity checkpoint from current chain tip",
)
def create_checkpoint(
    investigation_id: int,
    payload: Optional[CheckpointCreateRequest] = None,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> EvidenceCheckpointResponse:
    """Snapshot the investigation final chain hash into a canonical SHA-256 checkpoint."""
    return evidence_checkpoint_service.create_evidence_checkpoint(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        external_reference=payload.external_reference if payload else None,
        notes=payload.notes if payload else None,
    )


@router.get(
    "/checkpoints",
    response_model=EvidenceCheckpointListResponse,
    summary="List integrity checkpoints and current chain tip",
)
def list_checkpoints(
    investigation_id: int,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=20, ge=1, le=100),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> EvidenceCheckpointListResponse:
    """Return historical integrity checkpoints for an investigation."""
    return evidence_checkpoint_service.list_evidence_checkpoints(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        page=page,
        page_size=page_size,
    )


@router.post(
    "/checkpoints/verify",
    response_model=CheckpointVerificationResultResponse,
    summary="Import and verify an external checkpoint against the current ledger chain",
)
def verify_checkpoint(
    investigation_id: int,
    payload: CheckpointVerifyRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> CheckpointVerificationResultResponse:
    """Compare an imported checkpoint JSON against the current investigation hash chain."""
    return evidence_checkpoint_service.verify_imported_checkpoint(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        payload=payload,
    )


@router.get(
    "/checkpoints/{checkpoint_id}/export",
    summary="Download canonical checkpoint JSON artifact for offline/external storage",
)
def export_checkpoint(
    investigation_id: int,
    checkpoint_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Download checkpoint JSON payload and SHA-256 checkpoint hash."""
    content_bytes, media_type, filename = (
        evidence_checkpoint_service.export_evidence_checkpoint_json(
            db=db,
            current_user=current_user,
            investigation_id=investigation_id,
            checkpoint_id=checkpoint_id,
        )
    )
    return Response(
        content=content_bytes,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.post(
    "/checkpoints/{checkpoint_id}/acknowledge",
    response_model=EvidenceCheckpointResponse,
    summary="Record external storage reference for an existing checkpoint",
)
def acknowledge_checkpoint(
    investigation_id: int,
    checkpoint_id: int,
    payload: CheckpointAcknowledgeRequest,
    db: Session = Depends(get_db),
    current_user: User = Depends(require_roles(UserRole.ADMIN, UserRole.INVESTIGATOR)),
) -> EvidenceCheckpointResponse:
    """Record where an exported checkpoint was anchored externally without altering its payload."""
    return evidence_checkpoint_service.acknowledge_external_checkpoint(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        checkpoint_id=checkpoint_id,
        external_reference=payload.external_reference,
        notes=payload.notes,
    )


@router.post(
    "/verify",
    response_model=IntegrityVerificationResponse,
    summary="Verify evidence ledger SHA-256 hash chain",
)
def verify_evidence(
    investigation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> IntegrityVerificationResponse:
    """Recalculate all content and chain hashes and persist a verification record."""
    return evidence_service.verify_investigation_evidence(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
    )


@router.get(
    "/verification-history",
    response_model=VerificationHistoryResponse,
    summary="List integrity verification history",
)
def verification_history(
    investigation_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> VerificationHistoryResponse:
    """Return past integrity verification runs for an investigation."""
    items = evidence_service.list_verification_history(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
    )
    return VerificationHistoryResponse(items=items, total=len(items))


@router.get(
    "/export",
    summary="Export investigation evidence ledger (JSON, CSV, PDF)",
)
def export_evidence(
    investigation_id: int,
    format: Literal["json", "csv", "pdf"] = Query(default="json"),
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> Response:
    """Download formatted evidence records with hashes, timestamps, and verification caveats."""
    content_bytes, media_type, filename = evidence_export_service.export_investigation_evidence(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        export_format=format,
    )
    return Response(
        content=content_bytes,
        media_type=media_type,
        headers={"Content-Disposition": f'attachment; filename="{filename}"'},
    )


@router.get(
    "/{evidence_id}",
    response_model=EvidenceRecordResponse,
    summary="Get evidence record details",
)
def get_evidence(
    investigation_id: int,
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> EvidenceRecordResponse:
    """Return a single evidence record and its current integrity status."""
    return evidence_service.get_evidence_detail(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        evidence_id=evidence_id,
    )


@router.get(
    "/{evidence_id}/raw-response",
    response_model=OsintRawResponseSchema,
    summary="Get preserved original OSINT response for an evidence record",
)
def get_evidence_raw_response(
    investigation_id: int,
    evidence_id: int,
    db: Session = Depends(get_db),
    current_user: User = Depends(get_current_user),
) -> OsintRawResponseSchema:
    """Return sanitized, size-bounded original response and SHA-256 hash linked to evidence."""
    return evidence_service.get_evidence_raw_response(
        db=db,
        current_user=current_user,
        investigation_id=investigation_id,
        evidence_id=evidence_id,
    )
