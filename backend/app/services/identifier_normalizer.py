from typing import Optional

from app.models.enums import IdentifierType
from app.services.validators import (
    IdentifierValidationResult,
    validate_domain_identifier,
    validate_email_identifier,
    validate_file_hash_identifier,
    validate_ip_identifier,
    validate_phone_identifier,
    validate_url_identifier,
    validate_username_identifier,
)


def validate_and_normalize_identifier(
    raw_value: str,
    identifier_type: IdentifierType,
    default_region: Optional[str] = None,
) -> IdentifierValidationResult:
    """Dispatch validation and normalization to the matching identifier validator."""
    if identifier_type == IdentifierType.EMAIL:
        return validate_email_identifier(raw_value)
    if identifier_type == IdentifierType.DOMAIN:
        return validate_domain_identifier(raw_value)
    if identifier_type == IdentifierType.IP_ADDRESS:
        return validate_ip_identifier(raw_value)
    if identifier_type == IdentifierType.URL:
        return validate_url_identifier(raw_value)
    if identifier_type == IdentifierType.USERNAME:
        return validate_username_identifier(raw_value)
    if identifier_type == IdentifierType.PHONE_NUMBER:
        return validate_phone_identifier(raw_value, default_region=default_region)
    if identifier_type == IdentifierType.FILE_HASH:
        return validate_file_hash_identifier(raw_value)

    raise ValueError(f"Unsupported identifier type: {identifier_type}")
