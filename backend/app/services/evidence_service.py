import threading
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, or_, select, text
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.orm import Session, selectinload

from app.core.encryption import decrypt_text
from app.core.exceptions import AppException
from app.models.audit_log import AuditLog
from app.models.enums import (
    EvidenceRecordCategory,
    IntegrityStatus,
    OsintLookupStatus,
    UserRole,
)
from app.models.evidence import EvidenceRecord, IntegrityVerificationRecord
from app.models.investigation import Investigation
from app.models.osint_lookup import OsintLookup, OsintLookupResult, OsintRawResponse
from app.models.user import User
from app.schemas.evidence import (
    EvidenceListResponse,
    EvidenceLookupAttemptItem,
    EvidenceLookupAttemptListResponse,
    EvidenceRecordResponse,
    IntegrityVerificationResponse,
)
from app.schemas.osint import OsintRawResponseSchema
from app.services.audit_service import record_audit_event
from app.services.evidence_hash import (
    GENESIS_CHAIN_HASH,
    compute_chain_hash,
    compute_content_hash,
)
from app.services.investigation_service import (
    _ensure_can_edit,
    _ensure_can_view,
    _get_investigation_or_404,
)
from app.services.osint.raw_response_service import sanitize_raw_text

_FAILED_OSINT_STATUSES = {
    OsintLookupStatus.ERROR.value,
    OsintLookupStatus.RATE_LIMITED.value,
    OsintLookupStatus.UNAVAILABLE.value,
    OsintLookupStatus.TIMEOUT.value,
    OsintLookupStatus.INVALID_RESPONSE.value,
}


def _to_evidence_response(
    record: EvidenceRecord, integrity_status: IntegrityStatus
) -> EvidenceRecordResponse:
    raw_obj = getattr(record, "raw_response", None)
    resp = EvidenceRecordResponse.model_validate(record)
    resp.integrity_status = integrity_status
    resp.has_raw_response = raw_obj is not None
    resp.raw_response_format = raw_obj.response_format if raw_obj is not None else None
    if not resp.raw_response_sha256 and raw_obj is not None:
        resp.raw_response_sha256 = raw_obj.response_sha256
    return resp

_LOCK_MAP_GUARD = threading.Lock()
_INVESTIGATION_LOCKS: Dict[int, threading.Lock] = {}


def _get_investigation_lock(investigation_id: int) -> threading.Lock:
    with _LOCK_MAP_GUARD:
        lock = _INVESTIGATION_LOCKS.get(investigation_id)
        if lock is None:
            lock = threading.Lock()
            _INVESTIGATION_LOCKS[investigation_id] = lock
        return lock


def _sanitize_evidence_data(data: Any) -> Any:
    """Recursively strip any accidental secret-like keys before storing or exporting."""
    sensitive_keys = {
        "password",
        "password_hash",
        "secret",
        "secret_key",
        "private_key",
        "api_key",
        "apikey",
        "x-apikey",
        "authorization",
        "token",
        "access_token",
        "refresh_token",
    }
    if isinstance(data, dict):
        return {
            k: _sanitize_evidence_data(v)
            for k, v in data.items()
            if str(k).lower() not in sensitive_keys
        }
    if isinstance(data, list):
        return [_sanitize_evidence_data(item) for item in data]
    return data


def _evaluate_chain(
    db: Session,
    investigation_id: int,
) -> Tuple[IntegrityStatus, Optional[int], str, Dict[int, IntegrityStatus], int]:
    """Recalculate every content hash, chain hash, and link for an investigation."""
    records = list(
        db.scalars(
            select(EvidenceRecord)
            .where(EvidenceRecord.investigation_id == investigation_id)
            .order_by(EvidenceRecord.id.asc())
        ).all()
    )

    # Check expected creation count from audit logs to detect trailing deletions
    audit_entries = list(
        db.scalars(
            select(AuditLog).where(
                AuditLog.action == "CREATE_EVIDENCE",
                AuditLog.resource_type == "evidence",
            )
        ).all()
    )
    expected_created_count = sum(
        1
        for entry in audit_entries
        if isinstance(entry.details, dict)
        and entry.details.get("investigation_id") == investigation_id
    )

    per_record_status: Dict[int, IntegrityStatus] = {}
    if not records:
        if expected_created_count > 0:
            return (
                IntegrityStatus.CHAIN_BROKEN,
                None,
                (
                    f"Missing evidence detected: audit trail recorded {expected_created_count} "
                    "evidence item(s), but 0 remain in the ledger."
                ),
                per_record_status,
                0,
            )
        return (
            IntegrityStatus.INTACT,
            None,
            "No evidence records exist in this investigation yet.",
            per_record_status,
            0,
        )

    expected_prev_hash = GENESIS_CHAIN_HASH
    overall_status = IntegrityStatus.INTACT
    first_failed_id: Optional[int] = None
    failure_summary = ""
    chain_compromised = False

    for record in records:
        recomputed_content = compute_content_hash(
            investigation_id=record.investigation_id,
            evidence_type=record.evidence_type,
            source_name=record.source_name,
            source_reference=record.source_reference,
            original_indicator=record.original_indicator,
            normalized_data=record.normalized_data,
            collected_at_utc=record.collected_at_utc,
            created_by=record.created_by,
        )

        content_ok = recomputed_content == record.content_hash
        link_ok = record.previous_chain_hash == expected_prev_hash
        recomputed_chain = compute_chain_hash(
            investigation_id=record.investigation_id,
            evidence_id=record.id,
            content_hash=record.content_hash,
            previous_chain_hash=record.previous_chain_hash,
        )
        chain_ok = recomputed_chain == record.chain_hash

        if not content_ok:
            per_record_status[record.id] = IntegrityStatus.TAMPER_DETECTED
            if first_failed_id is None:
                overall_status = IntegrityStatus.TAMPER_DETECTED
                first_failed_id = record.id
                failure_summary = (
                    f"Tampering detected at Evidence #{record.id}: "
                    "stored content does not match its SHA-256 content_hash."
                )
            chain_compromised = True
        elif not link_ok or not chain_ok:
            per_record_status[record.id] = IntegrityStatus.CHAIN_BROKEN
            if first_failed_id is None:
                overall_status = IntegrityStatus.CHAIN_BROKEN
                first_failed_id = record.id
                if not link_ok:
                    failure_summary = (
                        f"Broken chain link at Evidence #{record.id}: "
                        "previous_chain_hash does not match the preceding link (or genesis hash), "
                        "indicating altered linking or a missing record."
                    )
                else:
                    failure_summary = (
                        f"Broken chain digest at Evidence #{record.id}: "
                        "stored chain_hash does not match recalculated SHA-256 chain hash."
                    )
            chain_compromised = True
        elif chain_compromised:
            per_record_status[record.id] = IntegrityStatus.CHAIN_BROKEN
        else:
            per_record_status[record.id] = IntegrityStatus.INTACT

        expected_prev_hash = record.chain_hash

    if overall_status == IntegrityStatus.INTACT and len(records) < expected_created_count:
        overall_status = IntegrityStatus.CHAIN_BROKEN
        first_failed_id = records[-1].id
        failure_summary = (
            f"Missing evidence detected: audit trail recorded {expected_created_count} "
            f"record(s), but {len(records)} exist in the ledger."
        )

    if overall_status == IntegrityStatus.INTACT:
        failure_summary = (
            f"All {len(records)} evidence record(s) passed SHA-256 content and chain verification."
        )

    return overall_status, first_failed_id, failure_summary, per_record_status, len(records)


def _acquire_db_chain_lock(db: Session, investigation_id: int) -> None:
    """Acquire database-level serialization across multiple worker processes.

    - SQLite: issues BEGIN IMMEDIATE to hold a cross-process write lock before reading chain tip.
    - PostgreSQL/other: locks the parent investigation row with SELECT ... FOR UPDATE.
    """
    bind = db.get_bind()
    dialect = bind.dialect.name if bind is not None else ""
    if dialect == "sqlite":
        try:
            db.execute(text("BEGIN IMMEDIATE"))
        except OperationalError:
            # Already inside an explicit transaction in the current connection.
            pass
    else:
        db.scalar(
            select(Investigation.id)
            .where(Investigation.id == investigation_id)
            .with_for_update()
        )


def _append_chained_evidence_record_locked(
    db: Session,
    *,
    investigation_id: int,
    current_user_id: int,
    evidence_type: str,
    source_name: str,
    source_reference: str,
    original_indicator: str,
    normalized_payload: Dict[str, Any],
    collected_at_utc: datetime,
    osint_result_id: Optional[int] = None,
    raw_response_id: Optional[int] = None,
    raw_response_sha256: Optional[str] = None,
    record_category: str = EvidenceRecordCategory.OBSERVATION.value,
    lookup_status: str = OsintLookupStatus.SUCCESS.value,
    audit_details: Optional[Dict[str, Any]] = None,
) -> EvidenceRecord:
    """Append a single tamper-evident record while holding per-investigation DB & process locks."""
    sanitized_payload = _sanitize_evidence_data(normalized_payload)
    last_record = db.scalar(
        select(EvidenceRecord)
        .where(EvidenceRecord.investigation_id == investigation_id)
        .order_by(EvidenceRecord.id.desc())
        .limit(1)
    )
    previous_chain_hash = (
        last_record.chain_hash if last_record is not None else GENESIS_CHAIN_HASH
    )

    ts = collected_at_utc
    if ts.tzinfo is None:
        ts = ts.replace(tzinfo=timezone.utc)

    content_hash = compute_content_hash(
        investigation_id=investigation_id,
        evidence_type=evidence_type,
        source_name=source_name,
        source_reference=source_reference,
        original_indicator=original_indicator,
        normalized_data=sanitized_payload,
        collected_at_utc=ts,
        created_by=current_user_id,
    )

    record = EvidenceRecord(
        investigation_id=investigation_id,
        osint_result_id=osint_result_id,
        raw_response_id=raw_response_id,
        raw_response_sha256=raw_response_sha256,
        record_category=record_category,
        lookup_status=lookup_status,
        evidence_type=evidence_type,
        source_name=source_name,
        source_reference=source_reference,
        original_indicator=original_indicator,
        normalized_data=sanitized_payload,
        collected_at_utc=ts,
        created_by=current_user_id,
        content_hash=content_hash,
        previous_chain_hash=previous_chain_hash,
        chain_hash="0" * 64,  # replaced immediately after flush assigns record.id
    )
    db.add(record)

    try:
        db.flush()
    except IntegrityError as exc:
        db.rollback()
        raise AppException(
            status_code=409,
            code="EVIDENCE_CONFLICT",
            message="Evidence record could not be added due to a duplicate or chain conflict.",
        ) from exc

    record.chain_hash = compute_chain_hash(
        investigation_id=investigation_id,
        evidence_id=record.id,
        content_hash=content_hash,
        previous_chain_hash=previous_chain_hash,
    )

    details_payload = {
        "investigation_id": investigation_id,
        "source_name": source_name,
        "content_hash": content_hash,
    }
    if audit_details:
        details_payload.update(audit_details)

    record_audit_event(
        db,
        user_id=current_user_id,
        action="CREATE_EVIDENCE",
        resource_type="evidence",
        resource_id=record.id,
        details=details_payload,
    )
    return record


def create_evidence_from_osint(
    db: Session,
    current_user: User,
    investigation_id: int,
    osint_result_id: int,
    *,
    allow_failed_lookup: bool = False,
) -> EvidenceRecordResponse:
    """Persist an actual OSINT connector result into the tamper-evident hash chain."""
    lock = _get_investigation_lock(investigation_id)
    with lock:
        # Ensure fresh transaction snapshot after acquiring the per-investigation lock.
        db.rollback()
        _acquire_db_chain_lock(db, investigation_id)

        investigation = _get_investigation_or_404(db, investigation_id)
        _ensure_can_edit(investigation, current_user)

        result = db.scalar(
            select(OsintLookupResult)
            .options(
                selectinload(OsintLookupResult.lookup),
                selectinload(OsintLookupResult.raw_response),
            )
            .where(OsintLookupResult.id == osint_result_id)
        )
        if not result or not result.lookup:
            raise AppException(
                status_code=404,
                code="OSINT_RESULT_NOT_FOUND",
                message="OSINT connector result not found.",
            )

        lookup: OsintLookup = result.lookup
        if lookup.investigation_id is not None and lookup.investigation_id != investigation.id:
            raise AppException(
                status_code=403,
                code="FORBIDDEN",
                message="OSINT result belongs to a different investigation.",
            )
        if (
            lookup.investigation_id is None
            and current_user.role != UserRole.ADMIN.value
            and lookup.initiated_by != current_user.id
        ):
            raise AppException(
                status_code=403,
                code="FORBIDDEN",
                message="You do not have permission to preserve this OSINT result.",
            )

        is_failed_status = result.lookup_status in _FAILED_OSINT_STATUSES
        if is_failed_status and not allow_failed_lookup:
            raise AppException(
                status_code=400,
                code="CANNOT_SAVE_FAILED_LOOKUP",
                message="Failed, rate-limited, or unavailable OSINT lookups cannot be saved as positive evidence.",
            )

        existing = db.scalar(
            select(EvidenceRecord).where(
                EvidenceRecord.investigation_id == investigation.id,
                EvidenceRecord.osint_result_id == result.id,
            )
        )
        if existing:
            raise AppException(
                status_code=409,
                code="DUPLICATE_EVIDENCE",
                message="This OSINT connector result is already preserved in the evidence ledger.",
            )

        raw_obj = result.raw_response
        raw_id = raw_obj.id if raw_obj is not None else None
        raw_sha = raw_obj.response_sha256 if raw_obj is not None else None

        if is_failed_status:
            record_category = EvidenceRecordCategory.FAILED_LOOKUP.value
            safe_err = sanitize_raw_text(
                (result.error_message or f"Provider lookup finished with status {result.lookup_status}.")
            )[:500]
            normalized_payload = {
                "lookup_status": result.lookup_status,
                "record_category": record_category,
                "indicator": result.indicator,
                "error_description": safe_err,
                "provider_failure_note": (
                    "Provider lookup did not succeed. This failure record preserves historical lookup telemetry "
                    "and must never be interpreted as negative, safe, or malicious intelligence."
                ),
                "raw_response_sha256": raw_sha,
            }
        elif result.lookup_status == OsintLookupStatus.NO_MATCH.value:
            record_category = EvidenceRecordCategory.NEGATIVE_RESULT.value
            normalized_payload = {
                "lookup_status": result.lookup_status,
                "indicator": result.indicator,
                "data": result.normalized_data or {},
            }
        else:
            record_category = EvidenceRecordCategory.OBSERVATION.value
            normalized_payload = {
                "lookup_status": result.lookup_status,
                "indicator": result.indicator,
                "data": result.normalized_data or {},
            }

        record = _append_chained_evidence_record_locked(
            db,
            investigation_id=investigation.id,
            current_user_id=current_user.id,
            evidence_type=lookup.identifier_type,
            source_name=result.source_name,
            source_reference=result.source_reference,
            original_indicator=result.indicator,
            normalized_payload=normalized_payload,
            collected_at_utc=result.collected_at_utc,
            osint_result_id=result.id,
            raw_response_id=raw_id,
            raw_response_sha256=raw_sha,
            record_category=record_category,
            lookup_status=result.lookup_status,
            audit_details={
                "osint_result_id": result.id,
                "record_category": record_category,
                "lookup_status": result.lookup_status,
            },
        )
        db.commit()

    if not is_failed_status:
        from app.services.correlation.correlation_engine import (
            re_evaluate_existing_relationships_if_present,
        )

        re_evaluate_existing_relationships_if_present(
            db, investigation.id, actor_user_id=current_user.id
        )

    saved = db.scalar(
        select(EvidenceRecord)
        .options(
            selectinload(EvidenceRecord.collector),
            selectinload(EvidenceRecord.raw_response),
        )
        .where(EvidenceRecord.id == record.id)
    )
    return _to_evidence_response(saved, IntegrityStatus.INTACT)


def create_evidence_from_apk(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    evidence_type: str,
    source_reference: str,
    original_indicator: str,
    normalized_payload: Dict[str, Any],
    collected_at_utc: datetime,
    audit_details: Optional[Dict[str, Any]] = None,
) -> EvidenceRecordResponse:
    """Persist a static APK metadata finding or extracted indicator using the Evidence hash chain."""
    lock = _get_investigation_lock(investigation_id)
    with lock:
        db.rollback()
        _acquire_db_chain_lock(db, investigation_id)

        investigation = _get_investigation_or_404(db, investigation_id)
        _ensure_can_edit(investigation, current_user)

        existing = db.scalar(
            select(EvidenceRecord).where(
                EvidenceRecord.investigation_id == investigation.id,
                EvidenceRecord.source_name == "APK_STATIC_ANALYSIS",
                EvidenceRecord.evidence_type == evidence_type,
                EvidenceRecord.source_reference == source_reference,
                EvidenceRecord.original_indicator == original_indicator,
            )
        )
        if existing:
            raise AppException(
                status_code=409,
                code="DUPLICATE_EVIDENCE",
                message="This static APK artifact or indicator is already preserved in the evidence ledger.",
            )

        record = _append_chained_evidence_record_locked(
            db,
            investigation_id=investigation.id,
            current_user_id=current_user.id,
            evidence_type=evidence_type,
            source_name="APK_STATIC_ANALYSIS",
            source_reference=source_reference,
            original_indicator=original_indicator,
            normalized_payload=normalized_payload,
            collected_at_utc=collected_at_utc,
            osint_result_id=None,
            record_category=EvidenceRecordCategory.APK_ARTIFACT.value,
            lookup_status="STATIC_ARTIFACT",
            audit_details=audit_details,
        )
        db.commit()

    from app.services.correlation.correlation_engine import (
        re_evaluate_existing_relationships_if_present,
    )

    re_evaluate_existing_relationships_if_present(
        db, investigation.id, actor_user_id=current_user.id
    )

    saved = db.scalar(
        select(EvidenceRecord)
        .options(
            selectinload(EvidenceRecord.collector),
            selectinload(EvidenceRecord.raw_response),
        )
        .where(EvidenceRecord.id == record.id)
    )
    return _to_evidence_response(saved, IntegrityStatus.INTACT)


def list_evidence(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    page: int = 1,
    page_size: int = 20,
    search: Optional[str] = None,
    source_name: Optional[str] = None,
    evidence_type: Optional[str] = None,
    lookup_status: Optional[str] = None,
    record_category: Optional[str] = None,
) -> EvidenceListResponse:
    """List paginated evidence records for a permitted investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    _, _, _, per_record_status, _ = _evaluate_chain(db, investigation.id)

    base_stmt = (
        select(EvidenceRecord)
        .options(
            selectinload(EvidenceRecord.collector),
            selectinload(EvidenceRecord.raw_response),
        )
        .where(EvidenceRecord.investigation_id == investigation.id)
    )

    if source_name and source_name.strip() and source_name.upper() != "ALL":
        base_stmt = base_stmt.where(
            func.lower(EvidenceRecord.source_name) == source_name.strip().lower()
        )

    if evidence_type and evidence_type.strip() and evidence_type.upper() != "ALL":
        base_stmt = base_stmt.where(EvidenceRecord.evidence_type == evidence_type.strip().upper())

    if record_category and record_category.strip() and record_category.upper() != "ALL":
        base_stmt = base_stmt.where(
            EvidenceRecord.record_category == record_category.strip().upper()
        )

    if lookup_status and lookup_status.strip() and lookup_status.upper() != "ALL":
        norm_status = lookup_status.strip().upper()
        if norm_status == "FAILED_ONLY":
            base_stmt = base_stmt.where(
                EvidenceRecord.lookup_status.in_(sorted(_FAILED_OSINT_STATUSES))
            )
        else:
            base_stmt = base_stmt.where(EvidenceRecord.lookup_status == norm_status)

    if search and search.strip():
        pattern = f"%{search.strip().lower()}%"
        base_stmt = base_stmt.where(
            or_(
                func.lower(EvidenceRecord.original_indicator).like(pattern),
                func.lower(EvidenceRecord.source_name).like(pattern),
                func.lower(EvidenceRecord.content_hash).like(pattern),
                func.lower(EvidenceRecord.chain_hash).like(pattern),
                func.lower(func.coalesce(EvidenceRecord.raw_response_sha256, "")).like(pattern),
            )
        )

    total = db.scalar(select(func.count()).select_from(base_stmt.subquery())) or 0
    rows = list(
        db.scalars(
            base_stmt.order_by(EvidenceRecord.id.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )

    items: List[EvidenceRecordResponse] = [
        _to_evidence_response(row, per_record_status.get(row.id, IntegrityStatus.INTACT))
        for row in rows
    ]

    distinct_sources = list(
        db.scalars(
            select(EvidenceRecord.source_name)
            .where(EvidenceRecord.investigation_id == investigation.id)
            .distinct()
            .order_by(EvidenceRecord.source_name.asc())
        ).all()
    )

    status_count_rows = db.execute(
        select(EvidenceRecord.lookup_status, func.count(EvidenceRecord.id))
        .where(EvidenceRecord.investigation_id == investigation.id)
        .group_by(EvidenceRecord.lookup_status)
    ).all()
    status_counts = {str(st): int(cnt) for st, cnt in status_count_rows if st}

    latest_verif = db.scalar(
        select(IntegrityVerificationRecord)
        .options(selectinload(IntegrityVerificationRecord.verifier))
        .where(IntegrityVerificationRecord.investigation_id == investigation.id)
        .order_by(IntegrityVerificationRecord.verified_at_utc.desc(), IntegrityVerificationRecord.id.desc())
        .limit(1)
    )

    return EvidenceListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        latest_verification=(
            IntegrityVerificationResponse.model_validate(latest_verif)
            if latest_verif
            else None
        ),
        distinct_sources=distinct_sources,
        status_counts=status_counts,
    )


def get_evidence_detail(
    db: Session,
    current_user: User,
    investigation_id: int,
    evidence_id: int,
) -> EvidenceRecordResponse:
    """Retrieve a single evidence record with its current integrity evaluation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    record = db.scalar(
        select(EvidenceRecord)
        .options(
            selectinload(EvidenceRecord.collector),
            selectinload(EvidenceRecord.raw_response),
        )
        .where(
            EvidenceRecord.id == evidence_id,
            EvidenceRecord.investigation_id == investigation.id,
        )
    )
    if not record:
        raise AppException(
            status_code=404,
            code="EVIDENCE_NOT_FOUND",
            message="Evidence record not found.",
        )

    _, _, _, per_record_status, _ = _evaluate_chain(db, investigation.id)
    return _to_evidence_response(record, per_record_status.get(record.id, IntegrityStatus.INTACT))


def get_evidence_raw_response(
    db: Session,
    current_user: User,
    investigation_id: int,
    evidence_id: int,
) -> OsintRawResponseSchema:
    """Retrieve the preserved sanitized original OSINT response linked to an evidence record."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    record = db.scalar(
        select(EvidenceRecord)
        .options(selectinload(EvidenceRecord.raw_response))
        .where(
            EvidenceRecord.id == evidence_id,
            EvidenceRecord.investigation_id == investigation.id,
        )
    )
    if not record:
        raise AppException(
            status_code=404,
            code="EVIDENCE_NOT_FOUND",
            message="Evidence record not found.",
        )

    raw_rec = record.raw_response
    if raw_rec is None and record.raw_response_id is not None:
        raw_rec = db.scalar(
            select(OsintRawResponse).where(OsintRawResponse.id == record.raw_response_id)
        )
    if raw_rec is None and record.osint_result_id is not None:
        raw_rec = db.scalar(
            select(OsintRawResponse).where(
                OsintRawResponse.osint_result_id == record.osint_result_id
            )
        )

    if raw_rec is None:
        raise AppException(
            status_code=404,
            code="RAW_RESPONSE_NOT_FOUND",
            message="No preserved original OSINT response is attached to this evidence record.",
        )

    record_audit_event(
        db,
        user_id=current_user.id,
        action="VIEW_EVIDENCE_RAW_RESPONSE",
        resource_type="osint_raw_response",
        resource_id=raw_rec.id,
        details={
            "investigation_id": investigation.id,
            "evidence_id": record.id,
            "response_sha256": raw_rec.response_sha256,
        },
    )
    db.commit()
    schema = OsintRawResponseSchema.model_validate(raw_rec)
    schema.raw_body = decrypt_text(raw_rec.raw_body)
    return schema


def list_evidence_lookup_attempts(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    page: int = 1,
    page_size: int = 20,
    lookup_status: Optional[str] = None,
    source_name: Optional[str] = None,
    search: Optional[str] = None,
) -> EvidenceLookupAttemptListResponse:
    """List historical OSINT lookup attempts (including failed attempts) for an investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    base_stmt = (
        select(OsintLookupResult)
        .join(OsintLookup, OsintLookupResult.lookup_id == OsintLookup.id)
        .options(
            selectinload(OsintLookupResult.lookup),
            selectinload(OsintLookupResult.raw_response),
        )
        .where(
            or_(
                OsintLookupResult.investigation_id == investigation.id,
                OsintLookup.investigation_id == investigation.id,
            )
        )
    )

    if source_name and source_name.strip() and source_name.upper() != "ALL":
        base_stmt = base_stmt.where(
            func.lower(OsintLookupResult.source_name) == source_name.strip().lower()
        )

    if lookup_status and lookup_status.strip() and lookup_status.upper() != "ALL":
        norm_status = lookup_status.strip().upper()
        if norm_status == "FAILED_ONLY":
            base_stmt = base_stmt.where(
                OsintLookupResult.lookup_status.in_(sorted(_FAILED_OSINT_STATUSES))
            )
        else:
            base_stmt = base_stmt.where(OsintLookupResult.lookup_status == norm_status)

    if search and search.strip():
        pattern = f"%{search.strip().lower()}%"
        base_stmt = base_stmt.where(
            or_(
                func.lower(OsintLookupResult.indicator).like(pattern),
                func.lower(OsintLookupResult.source_name).like(pattern),
                func.lower(func.coalesce(OsintLookupResult.error_message, "")).like(pattern),
            )
        )

    total = db.scalar(select(func.count()).select_from(base_stmt.subquery())) or 0
    rows = list(
        db.scalars(
            base_stmt.order_by(
                OsintLookupResult.collected_at_utc.desc(),
                OsintLookupResult.id.desc(),
            )
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )

    result_ids = [row.id for row in rows]
    ev_map: Dict[int, int] = {}
    if result_ids:
        ev_rows = db.execute(
            select(EvidenceRecord.osint_result_id, EvidenceRecord.id).where(
                EvidenceRecord.investigation_id == investigation.id,
                EvidenceRecord.osint_result_id.in_(result_ids),
            )
        ).all()
        ev_map = {int(osint_id): int(ev_id) for osint_id, ev_id in ev_rows if osint_id is not None}

    items: List[EvidenceLookupAttemptItem] = []
    for row in rows:
        raw_obj = row.raw_response
        items.append(
            EvidenceLookupAttemptItem(
                osint_result_id=row.id,
                lookup_id=row.lookup_id,
                investigation_id=investigation.id,
                identifier_type=row.lookup.identifier_type if row.lookup else "UNKNOWN",
                indicator=row.indicator,
                source_name=row.source_name,
                lookup_status=row.lookup_status,
                collected_at_utc=row.collected_at_utc,
                source_reference=row.source_reference,
                error_message=row.error_message,
                has_raw_response=raw_obj is not None,
                raw_response_sha256=raw_obj.response_sha256 if raw_obj is not None else None,
                raw_response_format=raw_obj.response_format if raw_obj is not None else None,
                evidence_record_id=ev_map.get(row.id),
            )
        )

    return EvidenceLookupAttemptListResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
    )


def verify_investigation_evidence(
    db: Session,
    current_user: User,
    investigation_id: int,
) -> IntegrityVerificationResponse:
    """Verify the entire SHA-256 hash chain for an investigation and persist the run."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    total_checked = 0
    try:
        status_val, first_failed_id, summary, _, total_checked = _evaluate_chain(
            db, investigation.id
        )
    except Exception as exc:
        status_val = IntegrityStatus.VERIFICATION_ERROR
        first_failed_id = None
        summary = f"Integrity verification encountered an error ({type(exc).__name__})."

    verification = IntegrityVerificationRecord(
        investigation_id=investigation.id,
        verified_by=current_user.id,
        verification_status=status_val.value,
        first_failed_evidence_id=first_failed_id,
        verification_summary=summary,
        verified_at_utc=datetime.now(timezone.utc),
    )
    db.add(verification)
    db.flush()

    record_audit_event(
        db,
        user_id=current_user.id,
        action="VERIFY_EVIDENCE_LEDGER",
        resource_type="evidence_verification",
        resource_id=verification.id,
        details={
            "investigation_id": investigation.id,
            "verification_status": status_val.value,
            "first_failed_evidence_id": first_failed_id,
            "records_checked": total_checked,
        },
    )
    db.commit()

    saved = db.scalar(
        select(IntegrityVerificationRecord)
        .options(selectinload(IntegrityVerificationRecord.verifier))
        .where(IntegrityVerificationRecord.id == verification.id)
    )
    resp = IntegrityVerificationResponse.model_validate(saved)
    resp.total_records_checked = total_checked
    return resp


def list_verification_history(
    db: Session,
    current_user: User,
    investigation_id: int,
) -> List[IntegrityVerificationResponse]:
    """Return chronological verification history for an authorized investigation."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    rows = list(
        db.scalars(
            select(IntegrityVerificationRecord)
            .options(selectinload(IntegrityVerificationRecord.verifier))
            .where(IntegrityVerificationRecord.investigation_id == investigation.id)
            .order_by(
                IntegrityVerificationRecord.verified_at_utc.desc(),
                IntegrityVerificationRecord.id.desc(),
            )
            .limit(50)
        ).all()
    )
    return [IntegrityVerificationResponse.model_validate(row) for row in rows]
