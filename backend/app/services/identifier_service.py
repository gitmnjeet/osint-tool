from datetime import datetime, timezone
from typing import List

from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, selectinload

from app.core.exceptions import AppException
from app.models.enums import IdentifierType, ValidationStatus
from app.models.investigation_identifier import InvestigationIdentifier
from app.models.user import User
from app.schemas.identifier import (
    IdentifierDetectRequest,
    IdentifierDetectResponse,
    IdentifierValidateRequest,
    IdentifierValidationResponse,
    SupportedIdentifierTypeInfo,
)
from app.services.audit_service import record_audit_event
from app.services.identifier_detector import detect_identifier_type
from app.services.identifier_normalizer import validate_and_normalize_identifier
from app.services.investigation_service import (
    _ensure_can_edit,
    _ensure_can_view,
    _get_investigation_or_404,
)

SUPPORTED_IDENTIFIER_TYPES: List[SupportedIdentifierTypeInfo] = [
    SupportedIdentifierTypeInfo(
        type=IdentifierType.EMAIL,
        label="Email Address",
        description="Validates email syntax and normalizes domain casing without mailbox checks.",
        example="analyst@Example.ORG",
    ),
    SupportedIdentifierTypeInfo(
        type=IdentifierType.DOMAIN,
        label="Domain Name",
        description="Validates DNS domain syntax and normalizes case without active scanning.",
        example="Example-Domain.COM",
    ),
    SupportedIdentifierTypeInfo(
        type=IdentifierType.IP_ADDRESS,
        label="IP Address",
        description="Validates IPv4/IPv6 syntax and classifies public, private, loopback, or reserved ranges.",
        example="8.8.8.8",
    ),
    SupportedIdentifierTypeInfo(
        type=IdentifierType.URL,
        label="URL",
        description="Validates HTTP(S) URL syntax and normalizes host/port safely without fetching.",
        example="https://Example.COM:443/login?ref=1",
    ),
    SupportedIdentifierTypeInfo(
        type=IdentifierType.USERNAME,
        label="Username",
        description="Applies safe syntax validation while preserving exact original value.",
        example="analyst_handle01",
    ),
    SupportedIdentifierTypeInfo(
        type=IdentifierType.PHONE_NUMBER,
        label="Phone Number",
        description="Parses numbering metadata and normalizes valid international numbers to E.164.",
        example="+1 415 555 0199",
    ),
    SupportedIdentifierTypeInfo(
        type=IdentifierType.FILE_HASH,
        label="File Hash",
        description="Recognizes MD5, SHA-1, and SHA-256 hexadecimal digests without executing files.",
        example="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ),
]


def get_supported_identifier_types() -> List[SupportedIdentifierTypeInfo]:
    """Return metadata for all supported identifier types."""
    return SUPPORTED_IDENTIFIER_TYPES


def detect_identifier(
    db: Session,
    current_user: User,
    payload: IdentifierDetectRequest,
) -> IdentifierDetectResponse:
    """Detect the identifier type or request manual selection when ambiguous."""
    detection = detect_identifier_type(payload.value)
    status = (
        ValidationStatus.NEEDS_REVIEW
        if detection.is_ambiguous or detection.detected_type is None
        else ValidationStatus.VALID
    )

    record_audit_event(
        db,
        user_id=current_user.id,
        action="DETECT_IDENTIFIER",
        resource_type="identifier",
        details={
            "detected_type": detection.detected_type.value if detection.detected_type else None,
            "is_ambiguous": detection.is_ambiguous,
        },
    )
    db.commit()

    return IdentifierDetectResponse(
        original_value=payload.value,
        detected_type=detection.detected_type,
        is_ambiguous=detection.is_ambiguous,
        candidate_types=detection.candidate_types,
        validation_status=status,
        message=detection.message,
    )


def validate_identifier(
    db: Session,
    current_user: User,
    payload: IdentifierValidateRequest,
) -> IdentifierValidationResponse:
    """Detect (if needed), validate, normalize, and optionally store an identifier on a case."""
    investigation = None
    if payload.investigation_id is not None:
        investigation = _get_investigation_or_404(db, payload.investigation_id)
        if payload.save_to_investigation:
            _ensure_can_edit(investigation, current_user)
        else:
            _ensure_can_view(investigation, current_user)
    elif payload.save_to_investigation:
        raise AppException(
            status_code=400,
            code="INVESTIGATION_REQUIRED",
            message="Select an investigation before saving an identifier.",
        )

    now = datetime.now(timezone.utc)
    selected_type = payload.identifier_type

    if selected_type is None:
        detection = detect_identifier_type(payload.value)
        if detection.is_ambiguous or detection.detected_type is None:
            if payload.save_to_investigation:
                raise AppException(
                    status_code=400,
                    code="AMBIGUOUS_IDENTIFIER",
                    message=(
                        "Identifier type is ambiguous. Select the identifier type manually before saving."
                    ),
                )

            record_audit_event(
                db,
                user_id=current_user.id,
                action="VALIDATE_IDENTIFIER",
                resource_type="identifier",
                details={
                    "validation_status": ValidationStatus.NEEDS_REVIEW.value,
                    "is_ambiguous": True,
                },
            )
            db.commit()
            return IdentifierValidationResponse(
                original_value=payload.value,
                normalized_value=None,
                detected_type=None,
                validation_status=ValidationStatus.NEEDS_REVIEW,
                validation_message=detection.message,
                classification="ambiguous_input",
                metadata={
                    "is_ambiguous": True,
                    "candidate_types": [t.value for t in detection.candidate_types],
                },
                created_at=now,
                investigation_id=payload.investigation_id,
            )
        selected_type = detection.detected_type

    result = validate_and_normalize_identifier(
        payload.value,
        selected_type,
        default_region=payload.default_region,
    )

    saved_record_id = None
    if payload.save_to_investigation and investigation is not None:
        if (
            result.validation_status == ValidationStatus.INVALID
            or not result.normalized_value
        ):
            raise AppException(
                status_code=400,
                code="INVALID_IDENTIFIER_FOR_CASE",
                message="Only identifiers with a valid normalized value can be saved to a case.",
            )

        existing = db.scalar(
            select(InvestigationIdentifier).where(
                InvestigationIdentifier.investigation_id == investigation.id,
                InvestigationIdentifier.identifier_type == selected_type.value,
                InvestigationIdentifier.normalized_value == result.normalized_value,
            )
        )
        if existing:
            raise AppException(
                status_code=409,
                code="DUPLICATE_IDENTIFIER",
                message="This normalized identifier is already associated with the investigation.",
            )

        record = InvestigationIdentifier(
            investigation_id=investigation.id,
            identifier_type=selected_type.value,
            original_value=result.original_value,
            normalized_value=result.normalized_value,
            validation_status=result.validation_status.value,
            validation_message=result.validation_message,
            classification=result.classification,
            details=result.metadata,
            added_by=current_user.id,
        )
        db.add(record)

        try:
            db.flush()
        except IntegrityError as exc:
            db.rollback()
            raise AppException(
                status_code=409,
                code="DUPLICATE_IDENTIFIER",
                message="This normalized identifier is already associated with the investigation.",
            ) from exc

        saved_record_id = record.id
        now = record.created_at
        record_audit_event(
            db,
            user_id=current_user.id,
            action="ADD_INVESTIGATION_IDENTIFIER",
            resource_type="investigation_identifier",
            resource_id=record.id,
            details={
                "investigation_id": investigation.id,
                "identifier_type": selected_type.value,
                "validation_status": result.validation_status.value,
            },
        )
    else:
        record_audit_event(
            db,
            user_id=current_user.id,
            action="VALIDATE_IDENTIFIER",
            resource_type="identifier",
            details={
                "identifier_type": selected_type.value,
                "validation_status": result.validation_status.value,
                "investigation_id": payload.investigation_id,
            },
        )

    db.commit()

    return IdentifierValidationResponse(
        original_value=result.original_value,
        normalized_value=result.normalized_value,
        detected_type=result.detected_type,
        validation_status=result.validation_status,
        validation_message=result.validation_message,
        classification=result.classification,
        metadata=result.metadata,
        created_at=now,
        saved_record_id=saved_record_id,
        investigation_id=payload.investigation_id,
    )


def list_investigation_identifiers(
    db: Session,
    current_user: User,
    investigation_id: int,
) -> List[InvestigationIdentifier]:
    """List validated identifiers associated with a permitted investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    stmt = (
        select(InvestigationIdentifier)
        .options(selectinload(InvestigationIdentifier.added_by_user))
        .where(InvestigationIdentifier.investigation_id == investigation.id)
        .order_by(InvestigationIdentifier.created_at.desc(), InvestigationIdentifier.id.desc())
    )
    return list(db.scalars(stmt).all())


def remove_investigation_identifier(
    db: Session,
    current_user: User,
    investigation_id: int,
    identifier_id: int,
) -> None:
    """Remove an associated identifier from a permitted investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)

    record = db.scalar(
        select(InvestigationIdentifier).where(
            InvestigationIdentifier.id == identifier_id,
            InvestigationIdentifier.investigation_id == investigation.id,
        )
    )
    if not record:
        raise AppException(
            status_code=404,
            code="IDENTIFIER_NOT_FOUND",
            message="Associated identifier not found.",
        )

    db.delete(record)
    record_audit_event(
        db,
        user_id=current_user.id,
        action="REMOVE_INVESTIGATION_IDENTIFIER",
        resource_type="investigation_identifier",
        resource_id=identifier_id,
        details={
            "investigation_id": investigation.id,
            "identifier_type": record.identifier_type,
        },
    )
    db.commit()
