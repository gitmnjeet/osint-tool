import re

from app.models.enums import IdentifierType, ValidationStatus
from app.services.validators.base import IdentifierValidationResult

_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_HASH_ALGORITHMS = {
    32: "MD5",
    40: "SHA-1",
    64: "SHA-256",
}


def validate_file_hash_identifier(raw_value: str) -> IdentifierValidationResult:
    """Recognize MD5, SHA-1, and SHA-256 hexadecimal digests without executing files."""
    cleaned = raw_value.strip()

    if not cleaned or not _HEX_RE.match(cleaned):
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.FILE_HASH,
            validation_status=ValidationStatus.INVALID,
            validation_message="File hash must contain hexadecimal characters (0-9, a-f) only.",
            classification="malformed_hash",
            metadata={"syntax_valid": False},
        )

    algorithm = _HASH_ALGORITHMS.get(len(cleaned))
    if not algorithm:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.FILE_HASH,
            validation_status=ValidationStatus.INVALID,
            validation_message=(
                f"Unsupported hash length ({len(cleaned)} chars). Supported algorithms: MD5 (32), SHA-1 (40), SHA-256 (64)."
            ),
            classification="unsupported_hash_length",
            metadata={"length": len(cleaned), "syntax_valid": False},
        )

    normalized = cleaned.lower()
    return IdentifierValidationResult(
        original_value=raw_value,
        normalized_value=normalized,
        detected_type=IdentifierType.FILE_HASH,
        validation_status=ValidationStatus.VALID,
        validation_message=(
            f"Valid {algorithm} cryptographic digest format. Format recognition does not indicate maliciousness."
        ),
        classification=algorithm.lower().replace("-", "_"),
        metadata={
            "algorithm": algorithm,
            "bit_length": len(normalized) * 4,
            "enrichment_eligible": True,
        },
    )
