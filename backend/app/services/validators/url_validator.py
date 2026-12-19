import ipaddress
from urllib.parse import urlsplit, urlunsplit

from app.models.enums import IdentifierType, ValidationStatus
from app.services.validators.base import IdentifierValidationResult
from app.services.validators.domain_validator import is_valid_domain_syntax

_SAFE_WEB_SCHEMES = {"http", "https"}
_UNSAFE_SCHEMES = {"javascript", "data", "vbscript", "file"}


def validate_url_identifier(raw_value: str) -> IdentifierValidationResult:
    """Validate and safely normalize URLs without making any network requests."""
    cleaned = raw_value.strip()

    if not cleaned or any(ch.isspace() for ch in cleaned):
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.URL,
            validation_status=ValidationStatus.INVALID,
            validation_message="Malformed URL: empty input or embedded whitespace.",
            classification="malformed_url",
            metadata={"syntax_valid": False},
        )

    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()

    if scheme in _UNSAFE_SCHEMES:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.URL,
            validation_status=ValidationStatus.INVALID,
            validation_message=f"Unsupported or unsafe URL scheme '{scheme}'.",
            classification="unsafe_scheme",
            metadata={"scheme": scheme, "syntax_valid": False},
        )

    if not scheme:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.URL,
            validation_status=ValidationStatus.NEEDS_REVIEW,
            validation_message="URL scheme is missing (expected http:// or https://).",
            classification="missing_scheme",
            metadata={"syntax_valid": False},
        )

    if scheme not in _SAFE_WEB_SCHEMES:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.URL,
            validation_status=ValidationStatus.NEEDS_REVIEW,
            validation_message=f"Non-HTTP(S) URL scheme '{scheme}' requires manual review.",
            classification="non_http_scheme",
            metadata={"scheme": scheme},
        )

    hostname = (parsed.hostname or "").rstrip(".").lower()
    if not hostname:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.URL,
            validation_status=ValidationStatus.INVALID,
            validation_message="Malformed URL: missing hostname.",
            classification="malformed_url",
            metadata={"scheme": scheme, "syntax_valid": False},
        )

    try:
        port = parsed.port
    except ValueError:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.URL,
            validation_status=ValidationStatus.INVALID,
            validation_message="Malformed URL: invalid port number.",
            classification="malformed_url",
            metadata={"scheme": scheme, "hostname": hostname, "syntax_valid": False},
        )

    host_is_ip = False
    host_is_internal = hostname == "localhost"
    try:
        ip_obj = ipaddress.ip_address(hostname)
        host_is_ip = True
        host_is_internal = not ip_obj.is_global
    except ValueError:
        if not host_is_internal and not is_valid_domain_syntax(hostname):
            return IdentifierValidationResult(
                original_value=raw_value,
                normalized_value=None,
                detected_type=IdentifierType.URL,
                validation_status=ValidationStatus.INVALID,
                validation_message="Malformed URL: invalid hostname syntax.",
                classification="malformed_url",
                metadata={"scheme": scheme, "hostname": hostname, "syntax_valid": False},
            )

    default_port = 80 if scheme == "http" else 443
    netloc_host = f"[{hostname}]" if ":" in hostname else hostname
    netloc = (
        f"{netloc_host}:{port}"
        if port is not None and port != default_port
        else netloc_host
    )
    path = parsed.path or "/"
    normalized = urlunsplit((scheme, netloc, path, parsed.query, ""))

    status = ValidationStatus.NEEDS_REVIEW if host_is_internal else ValidationStatus.VALID
    classification = "internal_url" if host_is_internal else "web_url"
    message = (
        "URL syntax is valid, but targets an internal/local host not eligible for public enrichment."
        if host_is_internal
        else "Valid URL syntax. Normalized safely without fetching remote content."
    )

    return IdentifierValidationResult(
        original_value=raw_value,
        normalized_value=normalized,
        detected_type=IdentifierType.URL,
        validation_status=status,
        validation_message=message,
        classification=classification,
        metadata={
            "scheme": scheme,
            "hostname": hostname,
            "port": port or default_port,
            "path": path,
            "host_is_ip": host_is_ip,
            "enrichment_eligible": not host_is_internal,
        },
    )
