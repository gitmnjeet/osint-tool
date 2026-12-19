from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from typing import Dict, List, Optional

import httpx
from sqlalchemy import select
from sqlalchemy.orm import Session, selectinload

from app.config import Settings
from app.core.encryption import decrypt_text, encrypt_text
from app.core.exceptions import AppException
from app.models.enums import (
    IdentifierType,
    OsintLookupStatus,
    UserRole,
    ValidationStatus,
)
from app.models.osint_lookup import OsintLookup, OsintLookupResult, OsintRawResponse
from app.models.user import User
from app.schemas.osint import (
    OsintConnectorResultSchema,
    OsintLookupRequest,
    OsintLookupResponse,
    OsintRawResponseSchema,
)
from app.services.audit_service import record_audit_event
from app.services.identifier_detector import detect_identifier_type
from app.services.identifier_normalizer import validate_and_normalize_identifier
from app.services.investigation_service import (
    _ensure_can_edit,
    _ensure_can_view,
    _get_investigation_or_404,
)
from app.services.osint.base_connector import BaseOsintConnector, ConnectorOutput
from app.services.osint.connector_registry import (
    get_connector,
    select_connectors_for_lookup,
)
from app.services.osint.raw_response_service import capture_raw_response
from app.services.osint.ssrf_guard import SsrfBlockedError

_ENRICHABLE_TYPES = {
    IdentifierType.DOMAIN,
    IdentifierType.IP_ADDRESS,
    IdentifierType.URL,
    IdentifierType.FILE_HASH,
}

_FAILED_LOOKUP_STATUSES = {
    OsintLookupStatus.ERROR.value,
    OsintLookupStatus.RATE_LIMITED.value,
    OsintLookupStatus.UNAVAILABLE.value,
    OsintLookupStatus.TIMEOUT.value,
    OsintLookupStatus.INVALID_RESPONSE.value,
}


def _to_result_schema(item: OsintLookupResult) -> OsintConnectorResultSchema:
    raw_obj = getattr(item, "raw_response", None)
    return OsintConnectorResultSchema(
        id=item.id,
        source_name=item.source_name,
        indicator=item.indicator,
        lookup_status=OsintLookupStatus(item.lookup_status),
        collected_at_utc=item.collected_at_utc,
        source_reference=item.source_reference,
        normalized_data=item.normalized_data or {},
        error_message=item.error_message,
        has_raw_response=raw_obj is not None,
        raw_response_sha256=raw_obj.response_sha256 if raw_obj is not None else None,
        response_format=raw_obj.response_format if raw_obj is not None else None,
    )


def _to_lookup_response(
    lookup: OsintLookup, *, deduplicated: bool = False
) -> OsintLookupResponse:
    return OsintLookupResponse(
        id=lookup.id,
        investigation_id=lookup.investigation_id,
        identifier_type=IdentifierType(lookup.identifier_type),
        original_value=lookup.original_value,
        normalized_value=lookup.normalized_value,
        requested_sources=lookup.requested_sources or [],
        saved_to_investigation=lookup.saved_to_investigation,
        deduplicated=deduplicated,
        initiated_by=lookup.initiated_by,
        initiator=lookup.initiator,
        created_at=lookup.created_at,
        results=[_to_result_schema(item) for item in (lookup.results or [])],
    )


def _execute_single_connector(
    connector: BaseOsintConnector,
    indicator: str,
    identifier_type: IdentifierType,
    settings: Settings,
    http_client: Optional[httpx.Client] = None,
) -> ConnectorOutput:
    try:
        return connector.lookup(
            indicator=indicator,
            identifier_type=identifier_type,
            settings=settings,
            client=http_client,
        )
    except Exception as exc:
        return ConnectorOutput(
            source_name=connector.source_name,
            indicator=indicator,
            lookup_status=OsintLookupStatus.ERROR,
            collected_at_utc=datetime.now(timezone.utc),
            source_reference=connector.metadata.endpoint_reference,
            normalized_data={},
            error_message=f"Connector failed unexpectedly ({type(exc).__name__}).",
        )


def run_osint_lookup(
    db: Session,
    current_user: User,
    settings: Settings,
    payload: OsintLookupRequest,
    *,
    http_client: Optional[httpx.Client] = None,
) -> OsintLookupResponse:
    """Validate indicator + SSRF policy, run passive connectors, persist & audit results."""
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
            message="Select an investigation before saving OSINT lookup results.",
        )

    selected_type = payload.identifier_type
    if selected_type is None:
        detection = detect_identifier_type(payload.value)
        if detection.is_ambiguous or detection.detected_type is None:
            raise AppException(
                status_code=400,
                code="AMBIGUOUS_IDENTIFIER",
                message="Identifier type is ambiguous. Please select the identifier type manually.",
            )
        selected_type = detection.detected_type

    if selected_type not in _ENRICHABLE_TYPES:
        raise AppException(
            status_code=400,
            code="UNSUPPORTED_FOR_EXTERNAL_ENRICHMENT",
            message=(
                "External passive OSINT enrichment is restricted to technical indicators "
                "(DOMAIN, IP_ADDRESS, URL, FILE_HASH)."
            ),
        )

    validation = validate_and_normalize_identifier(payload.value, selected_type)
    if validation.validation_status == ValidationStatus.INVALID or not validation.normalized_value:
        raise AppException(
            status_code=400,
            code="INVALID_INDICATOR",
            message=validation.validation_message,
        )

    # Critical SSRF guard: reject private, loopback, link-local, reserved IPs & local URLs
    if not validation.metadata.get("enrichment_eligible", True):
        raise SsrfBlockedError(
            "Non-public IP addresses or internal URLs are not eligible for external OSINT enrichment."
        )

    if payload.sources:
        unknown = [name for name in payload.sources if get_connector(name) is None]
        if unknown:
            raise AppException(
                status_code=400,
                code="UNKNOWN_OSINT_SOURCE",
                message=f"Unsupported OSINT source(s): {', '.join(unknown)}.",
            )

    connectors = select_connectors_for_lookup(selected_type, payload.sources)
    if not connectors:
        raise AppException(
            status_code=400,
            code="NO_ELIGIBLE_CONNECTORS",
            message=f"No selected passive connectors support {selected_type.value}.",
        )

    source_names = sorted(c.source_name for c in connectors)
    normalized_indicator = validation.normalized_value

    # Prevent duplicate requests within dedup window unless force_refresh=True
    if not payload.force_refresh and settings.osint_dedup_window_seconds > 0:
        cutoff = datetime.now(timezone.utc) - timedelta(
            seconds=settings.osint_dedup_window_seconds
        )
        recent_stmt = (
            select(OsintLookup)
            .options(
                selectinload(OsintLookup.results).selectinload(OsintLookupResult.raw_response),
                selectinload(OsintLookup.initiator),
            )
            .where(
                OsintLookup.investigation_id == payload.investigation_id,
                OsintLookup.identifier_type == selected_type.value,
                OsintLookup.normalized_value == normalized_indicator,
                OsintLookup.created_at >= cutoff,
            )
            .order_by(OsintLookup.created_at.desc(), OsintLookup.id.desc())
        )
        for existing in db.scalars(recent_stmt).all():
            if sorted(existing.requested_sources or []) == source_names:
                if payload.save_to_investigation and not existing.saved_to_investigation:
                    existing.saved_to_investigation = True
                    db.commit()
                record_audit_event(
                    db,
                    user_id=current_user.id,
                    action="OSINT_LOOKUP_DEDUPLICATED",
                    resource_type="osint_lookup",
                    resource_id=existing.id,
                    details={
                        "investigation_id": payload.investigation_id,
                        "identifier_type": selected_type.value,
                        "sources": source_names,
                    },
                )
                db.commit()
                return _to_lookup_response(existing, deduplicated=True)

    # Execute independent connectors with controlled concurrency
    max_workers = max(1, min(len(connectors), settings.osint_max_concurrency))
    outputs: List[ConnectorOutput] = []
    if max_workers == 1 or http_client is not None:
        # When an injected httpx.Client is supplied (e.g. mocked tests), run sequentially on it
        for connector in connectors:
            outputs.append(
                _execute_single_connector(
                    connector, normalized_indicator, selected_type, settings, http_client
                )
            )
    else:
        with ThreadPoolExecutor(max_workers=max_workers) as pool:
            futures = [
                pool.submit(
                    _execute_single_connector,
                    connector,
                    normalized_indicator,
                    selected_type,
                    settings,
                    None,
                )
                for connector in connectors
            ]
            for future in futures:
                outputs.append(future.result())

    lookup = OsintLookup(
        investigation_id=payload.investigation_id,
        identifier_type=selected_type.value,
        original_value=payload.value,
        normalized_value=normalized_indicator,
        requested_sources=source_names,
        saved_to_investigation=payload.save_to_investigation,
        initiated_by=current_user.id,
    )
    db.add(lookup)
    db.flush()

    status_summary: Dict[str, int] = {}
    failed_result_ids: List[int] = []
    case_ref = investigation.case_reference if investigation is not None else None

    for out in outputs:
        status_summary[out.lookup_status.value] = (
            status_summary.get(out.lookup_status.value, 0) + 1
        )
        res_row = OsintLookupResult(
            lookup_id=lookup.id,
            investigation_id=payload.investigation_id if payload.save_to_investigation else None,
            source_name=out.source_name,
            indicator=out.indicator,
            lookup_status=out.lookup_status.value,
            collected_at_utc=out.collected_at_utc,
            source_reference=out.source_reference,
            normalized_data=out.normalized_data,
            error_message=out.error_message,
        )
        db.add(res_row)
        db.flush()

        capture = out.raw_response
        if capture is None:
            capture = capture_raw_response(
                raw_payload=out.normalized_data if out.normalized_data else None,
                raw_format="JSON" if out.normalized_data else "NONE",
                request_metadata={
                    "connector_name": out.source_name,
                    "source_reference": out.source_reference,
                },
                settings=settings,
            )

        db.add(
            OsintRawResponse(
                osint_result_id=res_row.id,
                lookup_id=lookup.id,
                investigation_id=payload.investigation_id if payload.save_to_investigation else None,
                case_reference=case_ref,
                provider_name=out.source_name,
                connector_name=out.source_name,
                lookup_type=selected_type.value,
                lookup_status=out.lookup_status.value,
                lookup_timestamp_utc=out.collected_at_utc,
                response_format=capture.response_format,
                content_type=capture.content_type,
                http_status_code=capture.http_status_code,
                raw_body=encrypt_text(capture.raw_body),
                response_sha256=capture.response_sha256,
                original_byte_size=capture.original_byte_size,
                stored_byte_size=capture.stored_byte_size,
                is_truncated=capture.is_truncated,
                request_metadata=capture.request_metadata,
            )
        )

        if (
            payload.save_to_investigation
            and investigation is not None
            and out.lookup_status.value in _FAILED_LOOKUP_STATUSES
        ):
            failed_result_ids.append(res_row.id)

    record_audit_event(
        db,
        user_id=current_user.id,
        action="OSINT_LOOKUP_EXECUTED",
        resource_type="osint_lookup",
        resource_id=lookup.id,
        details={
            "investigation_id": payload.investigation_id,
            "identifier_type": selected_type.value,
            "sources": source_names,
            "saved_to_investigation": payload.save_to_investigation,
            "status_summary": status_summary,
        },
    )
    db.commit()

    if failed_result_ids and investigation is not None:
        from app.services.evidence_service import create_evidence_from_osint

        for res_id in failed_result_ids:
            create_evidence_from_osint(
                db=db,
                current_user=current_user,
                investigation_id=investigation.id,
                osint_result_id=res_id,
                allow_failed_lookup=True,
            )

    saved = db.scalar(
        select(OsintLookup)
        .options(
            selectinload(OsintLookup.results).selectinload(OsintLookupResult.raw_response),
            selectinload(OsintLookup.initiator),
        )
        .where(OsintLookup.id == lookup.id)
    )
    return _to_lookup_response(saved, deduplicated=False)


def get_osint_lookup(
    db: Session,
    current_user: User,
    lookup_id: int,
) -> OsintLookupResponse:
    """Retrieve a persisted OSINT lookup by ID with case/owner authorization."""
    lookup = db.scalar(
        select(OsintLookup)
        .options(
            selectinload(OsintLookup.results).selectinload(OsintLookupResult.raw_response),
            selectinload(OsintLookup.initiator),
        )
        .where(OsintLookup.id == lookup_id)
    )
    if not lookup:
        raise AppException(
            status_code=404,
            code="OSINT_LOOKUP_NOT_FOUND",
            message="OSINT lookup record not found.",
        )

    if lookup.investigation_id is not None:
        investigation = _get_investigation_or_404(db, lookup.investigation_id)
        _ensure_can_view(investigation, current_user)
    elif current_user.role != UserRole.ADMIN.value and lookup.initiated_by != current_user.id:
        raise AppException(
            status_code=403,
            code="FORBIDDEN",
            message="You do not have permission to view this OSINT lookup.",
        )

    return _to_lookup_response(lookup, deduplicated=False)


def list_investigation_osint_lookups(
    db: Session,
    current_user: User,
    investigation_id: int,
) -> List[OsintLookupResponse]:
    """List saved OSINT lookups associated with a permitted investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    stmt = (
        select(OsintLookup)
        .options(
            selectinload(OsintLookup.results).selectinload(OsintLookupResult.raw_response),
            selectinload(OsintLookup.initiator),
        )
        .where(
            OsintLookup.investigation_id == investigation.id,
            OsintLookup.saved_to_investigation.is_(True),
        )
        .order_by(OsintLookup.created_at.desc(), OsintLookup.id.desc())
    )
    rows = list(db.scalars(stmt).unique().all())
    return [_to_lookup_response(item, deduplicated=False) for item in rows]


def get_osint_raw_response(
    db: Session,
    current_user: User,
    osint_result_id: int,
) -> OsintRawResponseSchema:
    """Retrieve preserved sanitized original response for an authorized OSINT connector result."""
    raw_rec = db.scalar(
        select(OsintRawResponse)
        .options(selectinload(OsintRawResponse.lookup))
        .where(OsintRawResponse.osint_result_id == osint_result_id)
    )
    if not raw_rec or not raw_rec.lookup:
        raise AppException(
            status_code=404,
            code="RAW_RESPONSE_NOT_FOUND",
            message="Preserved raw OSINT response not found for this result.",
        )

    if raw_rec.lookup.investigation_id is not None:
        investigation = _get_investigation_or_404(db, raw_rec.lookup.investigation_id)
        _ensure_can_view(investigation, current_user)
    elif (
        current_user.role != UserRole.ADMIN.value
        and raw_rec.lookup.initiated_by != current_user.id
    ):
        raise AppException(
            status_code=403,
            code="FORBIDDEN",
            message="You do not have permission to view this raw OSINT response.",
        )

    record_audit_event(
        db,
        user_id=current_user.id,
        action="VIEW_RAW_OSINT_RESPONSE",
        resource_type="osint_raw_response",
        resource_id=raw_rec.id,
        details={
            "investigation_id": raw_rec.lookup.investigation_id,
            "osint_result_id": osint_result_id,
            "provider_name": raw_rec.provider_name,
            "response_sha256": raw_rec.response_sha256,
        },
    )
    db.commit()
    schema = OsintRawResponseSchema.model_validate(raw_rec)
    schema.raw_body = decrypt_text(raw_rec.raw_body)
    return schema
