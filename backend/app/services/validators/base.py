from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from app.models.enums import IdentifierType, ValidationStatus


@dataclass
class IdentifierValidationResult:
    """Structured output returned by every identifier validator."""

    original_value: str
    normalized_value: Optional[str]
    detected_type: Optional[IdentifierType]
    validation_status: ValidationStatus
    validation_message: str
    classification: str
    metadata: Dict[str, Any] = field(default_factory=dict)
