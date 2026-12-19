import re
from typing import Optional

import phonenumbers
from phonenumbers import NumberParseException, PhoneNumberFormat, geocoder

from app.models.enums import IdentifierType, ValidationStatus
from app.services.validators.base import IdentifierValidationResult

_ALLOWED_PHONE_CHARS = re.compile(r"^\+?[0-9\s\-().]{6,25}$")


def validate_phone_identifier(
    raw_value: str,
    default_region: Optional[str] = None,
) -> IdentifierValidationResult:
    """Parse and normalize a phone number to E.164 without claiming identity or exact location."""
    cleaned = raw_value.strip()
    region = default_region.strip().upper() if default_region else None

    if not _ALLOWED_PHONE_CHARS.match(cleaned):
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.PHONE_NUMBER,
            validation_status=ValidationStatus.INVALID,
            validation_message="Invalid phone number characters or length.",
            classification="malformed_phone_number",
            metadata={"syntax_valid": False},
        )

    if not cleaned.startswith("+") and not region:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.PHONE_NUMBER,
            validation_status=ValidationStatus.NEEDS_REVIEW,
            validation_message=(
                "International country code required for E.164 normalization (e.g. +14155550199) or provide a region code."
            ),
            classification="missing_country_code",
            metadata={"has_country_code": False},
        )

    try:
        parsed = phonenumbers.parse(cleaned, region)
    except NumberParseException:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.PHONE_NUMBER,
            validation_status=ValidationStatus.INVALID,
            validation_message="Unable to parse phone number.",
            classification="malformed_phone_number",
            metadata={"syntax_valid": False},
        )

    is_possible = phonenumbers.is_possible_number(parsed)
    is_valid = phonenumbers.is_valid_number(parsed)

    if not is_possible:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=None,
            detected_type=IdentifierType.PHONE_NUMBER,
            validation_status=ValidationStatus.INVALID,
            validation_message="Phone number does not match valid numbering length.",
            classification="invalid_phone_number",
            metadata={"syntax_valid": False},
        )

    e164 = phonenumbers.format_number(parsed, PhoneNumberFormat.E164)
    region_code = phonenumbers.region_code_for_number(parsed)
    country_meta = geocoder.description_for_number(parsed, "en") or None

    if not is_valid:
        return IdentifierValidationResult(
            original_value=raw_value,
            normalized_value=e164,
            detected_type=IdentifierType.PHONE_NUMBER,
            validation_status=ValidationStatus.NEEDS_REVIEW,
            validation_message=(
                "Phone number length is possible, but numbering plan validity requires review."
            ),
            classification="unverified_numbering_plan",
            metadata={
                "country_code": f"+{parsed.country_code}",
                "region_code": region_code,
                "country_metadata": country_meta,
                "identity_verified": False,
            },
        )

    return IdentifierValidationResult(
        original_value=raw_value,
        normalized_value=e164,
        detected_type=IdentifierType.PHONE_NUMBER,
        validation_status=ValidationStatus.VALID,
        validation_message=(
            "Valid E.164 phone number format. Metadata reflects numbering plan only, not subscriber identity or live location."
        ),
        classification="e164_phone_number",
        metadata={
            "country_code": f"+{parsed.country_code}",
            "region_code": region_code,
            "country_metadata": country_meta,
            "identity_verified": False,
        },
    )
