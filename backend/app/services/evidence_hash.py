import hashlib
import json
from datetime import datetime, timezone
from typing import Any, Dict

GENESIS_CHAIN_HASH = "0" * 64


def normalize_utc_timestamp(dt: datetime) -> str:
    """Convert a datetime (naive or aware) into a deterministic UTC ISO-8601 string."""
    if dt.tzinfo is None:
        aware = dt.replace(tzinfo=timezone.utc)
    else:
        aware = dt.astimezone(timezone.utc)
    return aware.isoformat(timespec="microseconds").replace("+00:00", "Z")


def canonicalize_evidence_content(
    *,
    investigation_id: int,
    evidence_type: str,
    source_name: str,
    source_reference: str,
    original_indicator: str,
    normalized_data: Dict[str, Any],
    collected_at_utc: datetime,
    created_by: int,
) -> str:
    """Produce deterministic UTF-8 canonical JSON for an evidence record's core content."""
    canonical_payload = {
        "investigation_id": int(investigation_id),
        "evidence_type": str(evidence_type),
        "source_name": str(source_name),
        "source_reference": str(source_reference),
        "original_indicator": str(original_indicator),
        "normalized_data": normalized_data,
        "collected_at_utc": normalize_utc_timestamp(collected_at_utc),
        "created_by": int(created_by),
    }
    return json.dumps(
        canonical_payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_content_hash(
    *,
    investigation_id: int,
    evidence_type: str,
    source_name: str,
    source_reference: str,
    original_indicator: str,
    normalized_data: Dict[str, Any],
    collected_at_utc: datetime,
    created_by: int,
) -> str:
    """Compute SHA-256 hex digest of the canonicalized evidence content."""
    canonical_json = canonicalize_evidence_content(
        investigation_id=investigation_id,
        evidence_type=evidence_type,
        source_name=source_name,
        source_reference=source_reference,
        original_indicator=original_indicator,
        normalized_data=normalized_data,
        collected_at_utc=collected_at_utc,
        created_by=created_by,
    )
    return hashlib.sha256(canonical_json.encode("utf-8")).hexdigest()


def compute_chain_hash(
    *,
    investigation_id: int,
    evidence_id: int,
    content_hash: str,
    previous_chain_hash: str,
) -> str:
    """Compute SHA-256 hash linking an evidence record to the preceding chain link."""
    payload = f"{int(investigation_id)}|{int(evidence_id)}|{content_hash}|{previous_chain_hash}"
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def canonicalize_checkpoint_payload(payload: Dict[str, Any]) -> str:
    """Produce deterministic UTF-8 canonical JSON for an external integrity checkpoint."""
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    )


def compute_checkpoint_hash(payload: Dict[str, Any]) -> str:
    """Compute SHA-256 hex digest over the canonical checkpoint JSON payload."""
    canonical = canonicalize_checkpoint_payload(payload)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
