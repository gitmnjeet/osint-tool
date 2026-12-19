import ipaddress

from app.models.enums import IdentifierType, ValidationStatus
from app.services.validators.base import IdentifierValidationResult


def _classify_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> tuple[str, bool]:
    if ip_obj.is_loopback:
        return "loopback", False
    if ip_obj.is_link_local:
        return "link_local", False
    if ip_obj.is_multicast:
        return "multicast", False
    if ip_obj.is_unspecified:
        return "unspecified", False
    if ip_obj.is_reserved:
        return "reserved", False
    if ip_obj.is_private:
        return "private", False
    if ip_obj.is_global:
        return "public_routable", True
    return "non_global", False


def validate_ip_identifier(raw_value: str) -> IdentifierValidationResult:
    """Validate IPv4/IPv6 addresses and classify public vs. non-routable ranges."""
    cleaned = raw_value.strip()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]

    try:
        ip_obj = ipaddress.ip_address(cleaned)
    except ValueError:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.IP_ADDRESS,
            validation_status=ValidationStatus.INVALID,
            validation_message="Invalid IPv4 or IPv6 address format.",
            classification="malformed_ip",
            metadata={"syntax_valid": False},
        )

    classification, enrichment_eligible = _classify_ip(ip_obj)
    normalized = str(ip_obj)
    version = ip_obj.version

    if enrichment_eligible:
        message = f"Valid public IPv{version} address eligible for future public technical enrichment."
    else:
        message = (
            f"Valid IPv{version} address classified as {classification}; "
            "not eligible for public technical enrichment."
        )

    return IdentifierValidationResult(
        original_value=raw_value,
        normalized_value=normalized,
        detected_type=IdentifierType.IP_ADDRESS,
        validation_status=ValidationStatus.VALID,
        validation_message=message,
        classification=classification,
        metadata={
            "ip_version": version,
            "is_private": ip_obj.is_private,
            "is_loopback": ip_obj.is_loopback,
            "is_reserved": ip_obj.is_reserved,
            "is_global": ip_obj.is_global,
            "enrichment_eligible": enrichment_eligible,
        },
    )
