import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional, Tuple

from sqlalchemy import func, select
from sqlalchemy.orm import Session, selectinload

from app.core.exceptions import AppException
from app.models.enums import CheckpointComparisonStatus, IntegrityStatus
from app.models.evidence import EvidenceCheckpoint, EvidenceRecord
from app.models.user import User
from app.schemas.evidence import (
    CheckpointVerificationResultResponse,
    CheckpointVerifyRequest,
    EvidenceCheckpointListResponse,
    EvidenceCheckpointResponse,
)
from app.services.audit_service import record_audit_event
from app.services.evidence_hash import (
    GENESIS_CHAIN_HASH,
    compute_checkpoint_hash,
    normalize_utc_timestamp,
)
from app.services.evidence_service import _evaluate_chain
from app.services.investigation_service import (
    _ensure_can_edit,
    _ensure_can_view,
    _get_investigation_or_404,
)

CHECKPOINT_FORMAT_VERSION = "1.0"

EXTERNAL_CHECKPOINT_LIMITATION = (
    "A checkpoint stored solely inside the same database cannot protect against a compromised database "
    "administrator who controls both database records and audit logs. Export the checkpoint JSON file to "
    "external offline or append-only storage (e.g., WORM storage, separate witness host, or signed archive) "
    "to independently detect chain rewrites."
)


def _current_chain_snapshot(db: Session, investigation_id: int) -> Dict[str, Any]:
    overall_status, first_failed_id, summary, _, total_checked = _evaluate_chain(
        db, investigation_id
    )
    last_rec = db.scalar(
        select(EvidenceRecord)
        .where(EvidenceRecord.investigation_id == investigation_id)
        .order_by(EvidenceRecord.id.desc())
        .limit(1)
    )
    final_hash = last_rec.chain_hash if last_rec is not None else GENESIS_CHAIN_HASH
    return {
        "overall_status": overall_status,
        "first_failed_id": first_failed_id,
        "summary": summary,
        "evidence_count": total_checked,
        "chain_tip_evidence_id": last_rec.id if last_rec is not None else None,
        "final_chain_hash": final_hash,
    }


def create_evidence_checkpoint(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    external_reference: Optional[str] = None,
    notes: Optional[str] = None,
) -> EvidenceCheckpointResponse:
    """Create a canonical immutable snapshot of the current final chain hash."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)

    snap = _current_chain_snapshot(db, investigation.id)
    now_utc = datetime.now(timezone.utc)
    now_iso = normalize_utc_timestamp(now_utc)
    checkpoint_uid = f"chk-{investigation.id}-{uuid.uuid4().hex[:16]}"

    checkpoint_payload: Dict[str, Any] = {
        "checkpoint_format_version": CHECKPOINT_FORMAT_VERSION,
        "checkpoint_uid": checkpoint_uid,
        "investigation_id": investigation.id,
        "case_reference": investigation.case_reference,
        "created_at_utc": now_iso,
        "evidence_count": snap["evidence_count"],
        "chain_tip_evidence_id": snap["chain_tip_evidence_id"],
        "final_chain_hash": snap["final_chain_hash"],
        "genesis_chain_hash": GENESIS_CHAIN_HASH,
        "chain_verification_status": snap["overall_status"].value,
    }
    checkpoint_hash = compute_checkpoint_hash(checkpoint_payload)

    clean_ext_ref = external_reference.strip() if external_reference and external_reference.strip() else None
    clean_notes = notes.strip() if notes and notes.strip() else None

    row = EvidenceCheckpoint(
        investigation_id=investigation.id,
        checkpoint_uid=checkpoint_uid,
        checkpoint_format_version=CHECKPOINT_FORMAT_VERSION,
        chain_tip_evidence_id=snap["chain_tip_evidence_id"],
        evidence_count=snap["evidence_count"],
        final_chain_hash=snap["final_chain_hash"],
        checkpoint_payload=checkpoint_payload,
        checkpoint_hash=checkpoint_hash,
        external_reference=clean_ext_ref,
        acknowledged_externally=bool(clean_ext_ref),
        acknowledged_at_utc=now_utc if clean_ext_ref else None,
        notes=clean_notes,
        created_by=current_user.id,
        created_at_utc=now_utc,
    )
    db.add(row)
    db.flush()

    record_audit_event(
        db,
        user_id=current_user.id,
        action="CREATE_EVIDENCE_CHECKPOINT",
        resource_type="evidence_checkpoint",
        resource_id=row.id,
        details={
            "investigation_id": investigation.id,
            "checkpoint_uid": checkpoint_uid,
            "final_chain_hash": snap["final_chain_hash"],
            "checkpoint_hash": checkpoint_hash,
            "evidence_count": snap["evidence_count"],
            "acknowledged_externally": bool(clean_ext_ref),
        },
    )
    db.commit()

    saved = db.scalar(
        select(EvidenceCheckpoint)
        .options(selectinload(EvidenceCheckpoint.creator))
        .where(EvidenceCheckpoint.id == row.id)
    )
    return EvidenceCheckpointResponse.model_validate(saved)


def list_evidence_checkpoints(
    db: Session,
    current_user: User,
    investigation_id: int,
    *,
    page: int = 1,
    page_size: int = 20,
) -> EvidenceCheckpointListResponse:
    """List paginated checkpoint history along with current chain tip metadata."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    snap = _current_chain_snapshot(db, investigation.id)

    base_stmt = (
        select(EvidenceCheckpoint)
        .options(selectinload(EvidenceCheckpoint.creator))
        .where(EvidenceCheckpoint.investigation_id == investigation.id)
    )
    total = db.scalar(select(func.count()).select_from(base_stmt.subquery())) or 0
    rows = list(
        db.scalars(
            base_stmt.order_by(
                EvidenceCheckpoint.created_at_utc.desc(),
                EvidenceCheckpoint.id.desc(),
            )
            .offset((page - 1) * page_size)
            .limit(page_size)
        ).all()
    )

    return EvidenceCheckpointListResponse(
        items=[EvidenceCheckpointResponse.model_validate(r) for r in rows],
        total=total,
        page=page,
        page_size=page_size,
        current_final_chain_hash=snap["final_chain_hash"],
        current_evidence_count=snap["evidence_count"],
        current_chain_status=snap["overall_status"],
    )


def export_evidence_checkpoint_json(
    db: Session,
    current_user: User,
    investigation_id: int,
    checkpoint_id: int,
) -> Tuple[bytes, str, str]:
    """Export a deterministic checkpoint JSON artifact for independent external storage."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    row = db.scalar(
        select(EvidenceCheckpoint).where(
            EvidenceCheckpoint.id == checkpoint_id,
            EvidenceCheckpoint.investigation_id == investigation.id,
        )
    )
    if not row:
        raise AppException(
            status_code=404,
            code="CHECKPOINT_NOT_FOUND",
            message="Evidence integrity checkpoint not found in this investigation.",
        )

    export_doc = {
        "checkpoint_format_version": row.checkpoint_format_version,
        "checkpoint_payload": row.checkpoint_payload,
        "checkpoint_hash": row.checkpoint_hash,
        "external_reference": row.external_reference,
        "acknowledged_externally": row.acknowledged_externally,
        "honest_limitation": EXTERNAL_CHECKPOINT_LIMITATION,
    }

    record_audit_event(
        db,
        user_id=current_user.id,
        action="EXPORT_EVIDENCE_CHECKPOINT",
        resource_type="evidence_checkpoint",
        resource_id=row.id,
        details={
            "investigation_id": investigation.id,
            "checkpoint_uid": row.checkpoint_uid,
            "checkpoint_hash": row.checkpoint_hash,
        },
    )
    db.commit()

    safe_ref = re.sub(r"[^a-z0-9_-]+", "-", investigation.case_reference.lower()).strip("-") or str(
        investigation.id
    )
    return (
        json.dumps(export_doc, indent=2, ensure_ascii=False).encode("utf-8"),
        "application/json",
        f"tracesutra-{safe_ref}-checkpoint-{row.id}.json",
    )


def acknowledge_external_checkpoint(
    db: Session,
    current_user: User,
    investigation_id: int,
    checkpoint_id: int,
    *,
    external_reference: str,
    notes: Optional[str] = None,
) -> EvidenceCheckpointResponse:
    """Record where an analyst stored an exported checkpoint externally without altering its payload."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_edit(investigation, current_user)

    row = db.scalar(
        select(EvidenceCheckpoint)
        .options(selectinload(EvidenceCheckpoint.creator))
        .where(
            EvidenceCheckpoint.id == checkpoint_id,
            EvidenceCheckpoint.investigation_id == investigation.id,
        )
    )
    if not row:
        raise AppException(
            status_code=404,
            code="CHECKPOINT_NOT_FOUND",
            message="Evidence integrity checkpoint not found in this investigation.",
        )

    now_utc = datetime.now(timezone.utc)
    row.external_reference = external_reference.strip()
    row.acknowledged_externally = True
    row.acknowledged_at_utc = now_utc
    if notes is not None and notes.strip():
        row.notes = notes.strip()

    record_audit_event(
        db,
        user_id=current_user.id,
        action="ACKNOWLEDGE_EXTERNAL_CHECKPOINT",
        resource_type="evidence_checkpoint",
        resource_id=row.id,
        details={
            "investigation_id": investigation.id,
            "checkpoint_uid": row.checkpoint_uid,
            "external_reference": row.external_reference,
        },
    )
    db.commit()
    db.refresh(row)
    return EvidenceCheckpointResponse.model_validate(row)


def verify_imported_checkpoint(
    db: Session,
    current_user: User,
    investigation_id: int,
    payload: CheckpointVerifyRequest,
) -> CheckpointVerificationResultResponse:
    """Compare an externally stored/imported checkpoint JSON against current ledger state without overwriting history."""
    investigation = _get_investigation_or_404(db, investigation_id)
    _ensure_can_view(investigation, current_user)

    snap = _current_chain_snapshot(db, investigation.id)
    now_utc = datetime.now(timezone.utc)
    cp_body = payload.checkpoint_payload or {}
    imported_hash = payload.checkpoint_hash.strip().lower()
    computed_hash = compute_checkpoint_hash(cp_body)
    checkpoint_file_intact = computed_hash == imported_hash

    required_keys = {
        "checkpoint_format_version",
        "investigation_id",
        "final_chain_hash",
        "evidence_count",
        "created_at_utc",
    }
    has_required_fields = required_keys.issubset(set(cp_body.keys()))
    imported_case_id = cp_body.get("investigation_id")
    imported_final_hash = cp_body.get("final_chain_hash")
    imported_count = cp_body.get("evidence_count")

    payload_valid = bool(
        has_required_fields
        and isinstance(imported_case_id, int)
        and imported_case_id == investigation.id
        and isinstance(imported_final_hash, str)
        and len(imported_final_hash) == 64
        and isinstance(imported_count, int)
        and imported_count >= 0
    )

    chain_intact = snap["overall_status"] == IntegrityStatus.INTACT

    if not payload_valid:
        status_val = CheckpointComparisonStatus.CANNOT_VERIFY
        summary = (
            "Checkpoint cannot be verified: payload is missing required fields, malformed, "
            f"or belongs to a different investigation (expected case #{investigation.id})."
        )
    elif not checkpoint_file_intact:
        status_val = CheckpointComparisonStatus.CANNOT_VERIFY
        summary = (
            "Checkpoint cannot be verified: SHA-256 checkpoint_hash does not match the canonical "
            "checkpoint_payload (the imported checkpoint file was modified or corrupted)."
        )
    elif not chain_intact:
        status_val = CheckpointComparisonStatus.DIFFERS
        summary = (
            f"Checkpoint comparison failed: current ledger chain status is {snap['overall_status'].value} "
            f"({snap['summary']})."
        )
    elif (
        imported_final_hash == snap["final_chain_hash"]
        and imported_count == snap["evidence_count"]
    ):
        status_val = CheckpointComparisonStatus.MATCHES
        summary = (
            f"Imported checkpoint matches the current intact SHA-256 chain tip across "
            f"{snap['evidence_count']} evidence record(s)."
        )
    else:
        status_val = CheckpointComparisonStatus.DIFFERS
        records = list(
            db.scalars(
                select(EvidenceRecord)
                .where(EvidenceRecord.investigation_id == investigation.id)
                .order_by(EvidenceRecord.id.asc())
            ).all()
        )
        prefix_match = (
            0 < imported_count <= len(records)
            and records[imported_count - 1].chain_hash == imported_final_hash
        )
        if imported_count == 0 and imported_final_hash == GENESIS_CHAIN_HASH:
            prefix_match = True
        if prefix_match:
            summary = (
                f"Chain tip differs because {snap['evidence_count'] - imported_count} new evidence record(s) "
                f"were appended since checkpoint ({imported_count} -> {snap['evidence_count']}); "
                "the historical prefix hash at the checkpoint position still matches."
            )
        else:
            summary = (
                f"Imported checkpoint differs from current ledger state: expected final hash "
                f"{imported_final_hash[:16]}... ({imported_count} records), found "
                f"{snap['final_chain_hash'][:16]}... ({snap['evidence_count']} records)."
            )

    record_audit_event(
        db,
        user_id=current_user.id,
        action="VERIFY_EXTERNAL_CHECKPOINT",
        resource_type="evidence_checkpoint",
        resource_id=investigation.id,
        details={
            "investigation_id": investigation.id,
            "comparison_status": status_val.value,
            "checkpoint_file_intact": checkpoint_file_intact,
            "imported_checkpoint_hash": imported_hash,
            "computed_checkpoint_hash": computed_hash,
            "imported_final_chain_hash": imported_final_hash,
            "current_final_chain_hash": snap["final_chain_hash"],
        },
    )
    db.commit()

    return CheckpointVerificationResultResponse(
        investigation_id=investigation.id,
        comparison_status=status_val,
        checkpoint_payload_valid=payload_valid,
        checkpoint_file_intact=checkpoint_file_intact,
        chain_intact=chain_intact,
        imported_checkpoint_hash=imported_hash,
        computed_checkpoint_hash=computed_hash,
        imported_final_chain_hash=str(imported_final_hash) if imported_final_hash else None,
        current_final_chain_hash=snap["final_chain_hash"],
        imported_evidence_count=imported_count if isinstance(imported_count, int) else None,
        current_evidence_count=snap["evidence_count"],
        summary=summary,
        honest_limitation=EXTERNAL_CHECKPOINT_LIMITATION,
        verified_at_utc=now_utc,
    )
