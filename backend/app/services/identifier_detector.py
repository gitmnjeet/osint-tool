import ipaddress
import re
from dataclasses import dataclass, field
from typing import List, Optional

from app.models.enums import IdentifierType
from app.services.validators.domain_validator import is_valid_domain_syntax

_URL_SCHEME_RE = re.compile(r"^[a-zA-Z][a-zA-Z0-9+.-]*://")
_EMAIL_LIKE_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_HEX_HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")
_INTL_PHONE_RE = re.compile(r"^\+[0-9][0-9\s\-().]{5,24}$")
_DIGITS_OR_LOCAL_PHONE_RE = re.compile(r"^[0-9\s\-().]{6,25}$")
_USERNAME_TOKEN_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{1,63}$")


@dataclass
class DetectionResult:
    """Result of automatic identifier type classification."""

    detected_type: Optional[IdentifierType]
    is_ambiguous: bool
    candidate_types: List[IdentifierType] = field(default_factory=list)
    message: str = ""


def detect_identifier_type(raw_value: str) -> DetectionResult:
    """Infer identifier type when unambiguous; request manual selection otherwise."""
    cleaned = raw_value.strip()
    if not cleaned:
        return DetectionResult(
            detected_type=None,
            is_ambiguous=True,
            candidate_types=[],
            message="Input is empty. Enter an identifier value to analyze.",
        )

    # 1. Explicit URL scheme
    if _URL_SCHEME_RE.match(cleaned) and not any(ch.isspace() for ch in cleaned):
        return DetectionResult(
            detected_type=IdentifierType.URL,
            is_ambiguous=False,
            candidate_types=[IdentifierType.URL],
            message="Detected URL based on explicit protocol scheme.",
        )

    # 2. Email syntax (local@domain.tld)
    if _EMAIL_LIKE_RE.match(cleaned):
        return DetectionResult(
            detected_type=IdentifierType.EMAIL,
            is_ambiguous=False,
            candidate_types=[IdentifierType.EMAIL],
            message="Detected email address pattern.",
        )

    # 3. IPv4 / IPv6 address
    ip_candidate = cleaned[1:-1] if cleaned.startswith("[") and cleaned.endswith("]") else cleaned
    try:
        ipaddress.ip_address(ip_candidate)
        return DetectionResult(
            detected_type=IdentifierType.IP_ADDRESS,
            is_ambiguous=False,
            candidate_types=[IdentifierType.IP_ADDRESS],
            message="Detected IP address format.",
        )
    except ValueError:
        pass

    # 4. Standard MD5 / SHA-1 / SHA-256 hexadecimal hash
    if _HEX_HASH_RE.match(cleaned):
        return DetectionResult(
            detected_type=IdentifierType.FILE_HASH,
            is_ambiguous=False,
            candidate_types=[IdentifierType.FILE_HASH],
            message="Detected cryptographic file hash digest length.",
        )

    # 5. International phone number starting with '+'
    if _INTL_PHONE_RE.match(cleaned):
        return DetectionResult(
            detected_type=IdentifierType.PHONE_NUMBER,
            is_ambiguous=False,
            candidate_types=[IdentifierType.PHONE_NUMBER],
            message="Detected international phone number format.",
        )

    # 6. Ambiguous scheme-less URL/path like example.com/login
    if "/" in cleaned and not any(ch.isspace() for ch in cleaned):
        host_part = cleaned.split("/", 1)[0].split(":", 1)[0].rstrip(".").lower()
        if is_valid_domain_syntax(host_part):
            return DetectionResult(
                detected_type=None,
                is_ambiguous=True,
                candidate_types=[IdentifierType.URL, IdentifierType.DOMAIN],
                message=(
                    "Ambiguous input: looks like a URL without a scheme (http:// or https://). "
                    "Select an identifier type manually or include the URL scheme."
                ),
            )

    # 7. Ambiguous numeric/local phone string without country code
    if _DIGITS_OR_LOCAL_PHONE_RE.match(cleaned):
        return DetectionResult(
            detected_type=None,
            is_ambiguous=True,
            candidate_types=[IdentifierType.PHONE_NUMBER, IdentifierType.USERNAME],
            message=(
                "Ambiguous numeric input: could be a local phone number missing a country code "
                "or a numeric identifier. Please select the identifier type manually."
            ),
        )

    # 8. Domain name
    domain_candidate = cleaned.rstrip(".").lower()
    if is_valid_domain_syntax(domain_candidate):
        return DetectionResult(
            detected_type=IdentifierType.DOMAIN,
            is_ambiguous=False,
            candidate_types=[IdentifierType.DOMAIN],
            message="Detected domain name format.",
        )

    # 9. Ambiguous @handle (could be username with @ prefix or incomplete email)
    if cleaned.startswith("@") and len(cleaned) > 2 and "." not in cleaned:
        return DetectionResult(
            detected_type=None,
            is_ambiguous=True,
            candidate_types=[IdentifierType.USERNAME],
            message=(
                "Ambiguous '@' handle. Select USERNAME manually if analyzing a social handle."
            ),
        )

    # 10. Safe single-token username starting with a letter
    if _USERNAME_TOKEN_RE.match(cleaned):
        return DetectionResult(
            detected_type=IdentifierType.USERNAME,
            is_ambiguous=False,
            candidate_types=[IdentifierType.USERNAME],
            message="Detected username handle format.",
        )

    # 11. Fallback: request manual selection instead of guessing
    return DetectionResult(
        detected_type=None,
        is_ambiguous=True,
        candidate_types=list(IdentifierType),
        message=(
            "Unable to unambiguously auto-detect identifier type. "
            "Please select an identifier type manually."
        ),
    )
