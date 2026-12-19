from email_validator import EmailNotValidError, validate_email as check_email_syntax

from app.models.enums import IdentifierType, ValidationStatus
from app.services.validators.base import IdentifierValidationResult


def validate_email_identifier(raw_value: str) -> IdentifierValidationResult:
    """Validate email syntax and normalize domain casing without DNS queries."""
    cleaned = raw_value.strip()

    try:
        # check_deliverability=False strictly prohibits outbound DNS lookups.
        info = check_email_syntax(cleaned, check_deliverability=False)
    except EmailNotValidError:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.EMAIL,
            validation_status=ValidationStatus.INVALID,
            validation_message="Invalid email address syntax.",
            classification="malformed_email",
            metadata={"syntax_valid": False},
        )

    local_part = info.local_part
    domain = info.domain.lower()
    normalized = f"{local_part}@{domain}"

    return IdentifierValidationResult(
        original_value=raw_value,
        normalized_value=normalized,
        detected_type=IdentifierType.EMAIL,
        validation_status=ValidationStatus.VALID,
        validation_message=(
            "Valid email syntax. Format validation does not confirm mailbox ownership or identity."
        ),
        classification="email_address",
        metadata={
            "local_part": local_part,
            "domain": domain,
            "enrichment_eligible": True,
            "identity_verified": False,
        },
    )
