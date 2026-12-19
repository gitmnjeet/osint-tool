import re

from app.models.enums import IdentifierType, ValidationStatus
from app.services.validators.base import IdentifierValidationResult

_USERNAME_RE = re.compile(r"^@?[A-Za-z0-9][A-Za-z0-9._-]{1,63}$")


def validate_username_identifier(raw_value: str) -> IdentifierValidationResult:
    """Validate username syntax safely while preserving the original handle."""
    cleaned = raw_value.strip()

    if (
        not cleaned
        or len(cleaned) < 2
        or len(cleaned) > 64
        or ".." in cleaned
        or not _USERNAME_RE.match(cleaned)
    ):
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.USERNAME,
            validation_status=ValidationStatus.INVALID,
            validation_message=(
                "Invalid username syntax. Use 2-64 alphanumeric, dot, underscore, or hyphen characters."
            ),
            classification="malformed_username",
            metadata={"syntax_valid": False},
        )

    return IdentifierValidationResult(
        original_value=raw_value,
        normalized_value=cleaned,
        detected_type=IdentifierType.USERNAME,
        validation_status=ValidationStatus.VALID,
        validation_message=(
            "Valid username syntax (original value preserved). No profile discovery or attribution performed."
        ),
        classification="username_handle",
        metadata={
            "length": len(cleaned),
            "has_at_prefix": cleaned.startswith("@"),
            "identity_verified": False,
        },
    )
