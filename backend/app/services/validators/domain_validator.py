import ipaddress
import re

from app.models.enums import IdentifierType, ValidationStatus
from app.services.validators.base import IdentifierValidationResult

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_ALPHA_TLD_RE = re.compile(r"^(?:[a-z]{2,63}|xn--[a-z0-9]{2,59})$")


def is_valid_domain_syntax(candidate: str) -> bool:
    """Check RFC-style domain syntax (rejects bare IPs, schemes, and paths)."""
    if not candidate or len(candidate) > 253:
        return False

    try:
        ipaddress.ip_address(candidate)
        return False
    except ValueError:
        pass

    labels = candidate.split(".")
    if len(labels) < 2:
        return False

    for label in labels:
        if not _LABEL_RE.match(label):
            return False

    return bool(_ALPHA_TLD_RE.match(labels[-1]))


def validate_domain_identifier(raw_value: str) -> IdentifierValidationResult:
    """Validate and normalize a domain name without performing external DNS scans."""
    cleaned = raw_value.strip().rstrip(".").lower()

    if not is_valid_domain_syntax(cleaned):
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.DOMAIN,
            validation_status=ValidationStatus.INVALID,
            validation_message="Malformed domain name syntax.",
            classification="malformed_domain",
            metadata={"syntax_valid": False},
        )

    labels = cleaned.split(".")
    return IdentifierValidationResult(
        original_value=raw_value,
        normalized_value=cleaned,
        detected_type=IdentifierType.DOMAIN,
        validation_status=ValidationStatus.VALID,
        validation_message=(
            "Valid domain syntax. No external DNS lookup or active scan was performed."
        ),
        classification="domain_name",
        metadata={
            "tld": labels[-1],
            "label_count": len(labels),
            "enrichment_eligible": True,
        },
    )
