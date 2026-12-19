from enum import Enum


class UserRole(str, Enum):
    """System-wide role controlling administrative and case privileges."""

    ADMIN = "ADMIN"
    INVESTIGATOR = "INVESTIGATOR"
    VIEWER = "VIEWER"


class InvestigationStatus(str, Enum):
    """Lifecycle status for an investigation case."""

    ACTIVE = "ACTIVE"
    IN_REVIEW = "IN_REVIEW"
    COMPLETED = "COMPLETED"
    ARCHIVED = "ARCHIVED"


class MemberPermission(str, Enum):
    """Case-level permission assigned to a user on a specific investigation."""

    OWNER = "OWNER"
    EDITOR = "EDITOR"
    VIEWER = "VIEWER"


class IdentifierType(str, Enum):
    """Supported OSINT identifier categories for detection and validation."""

    EMAIL = "EMAIL"
    DOMAIN = "DOMAIN"
    IP_ADDRESS = "IP_ADDRESS"
    URL = "URL"
    USERNAME = "USERNAME"
    PHONE_NUMBER = "PHONE_NUMBER"
    FILE_HASH = "FILE_HASH"


class ValidationStatus(str, Enum):
    """Validation outcome for a submitted identifier."""

    VALID = "VALID"
    INVALID = "INVALID"
    NEEDS_REVIEW = "NEEDS_REVIEW"


class OsintLookupStatus(str, Enum):
    """Consistent status returned by every passive OSINT connector."""

    SUCCESS = "SUCCESS"
    NO_MATCH = "NO_MATCH"
    UNAVAILABLE = "UNAVAILABLE"
    RATE_LIMITED = "RATE_LIMITED"
    ERROR = "ERROR"
    TIMEOUT = "TIMEOUT"
    INVALID_RESPONSE = "INVALID_RESPONSE"


class EvidenceRecordCategory(str, Enum):
    """Distinguishes positive observations, negative results, failed lookups, and static artifacts."""

    OBSERVATION = "OBSERVATION"
    NEGATIVE_RESULT = "NEGATIVE_RESULT"
    FAILED_LOOKUP = "FAILED_LOOKUP"
    APK_ARTIFACT = "APK_ARTIFACT"


class CheckpointComparisonStatus(str, Enum):
    """Comparison outcome when verifying an imported integrity checkpoint against current chain."""

    MATCHES = "MATCHES"
    DIFFERS = "DIFFERS"
    CANNOT_VERIFY = "CANNOT_VERIFY"


class IntegrityStatus(str, Enum):
    """Integrity verification outcome for an investigation evidence ledger."""

    INTACT = "INTACT"
    TAMPER_DETECTED = "TAMPER_DETECTED"
    CHAIN_BROKEN = "CHAIN_BROKEN"
    VERIFICATION_ERROR = "VERIFICATION_ERROR"


class ConfidenceLevel(str, Enum):
    """Evidence-support confidence level (never probability of guilt or identity)."""

    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INSUFFICIENT_DATA = "INSUFFICIENT_DATA"


class CorrelationReviewStatus(str, Enum):
    """Analyst review state for a correlation relationship."""

    PENDING_REVIEW = "PENDING_REVIEW"
    CONFIRMED = "CONFIRMED"
    DISMISSED_FALSE_LINK = "DISMISSED_FALSE_LINK"
    NEEDS_CORROBORATION = "NEEDS_CORROBORATION"


class EvidenceConfidenceLabel(str, Enum):
    """Blueprint v1.2 explainable relationship confidence classification."""

    VERIFIED = "VERIFIED"
    MATCHING_INDICATOR = "MATCHING_INDICATOR"
    UNVERIFIED_LEAD = "UNVERIFIED_LEAD"


class SourceReliabilityCategory(str, Enum):
    """Source reliability classification distinguishing primary vs third-party intelligence."""

    PRIMARY_TECHNICAL_OBSERVATION = "PRIMARY_TECHNICAL_OBSERVATION"
    VERIFIED_PUBLIC_REGISTRY = "VERIFIED_PUBLIC_REGISTRY"
    THIRD_PARTY_INTELLIGENCE = "THIRD_PARTY_INTELLIGENCE"
    STATIC_ARTIFACT_METADATA = "STATIC_ARTIFACT_METADATA"
    MIXED_SOURCES = "MIXED_SOURCES"
    UNCLASSIFIED = "UNCLASSIFIED"


class FreshnessStatus(str, Enum):
    """Evidence observation age classification relative to configurable type policies."""

    FRESH = "FRESH"
    AGING = "AGING"
    STALE = "STALE"
    UNKNOWN = "UNKNOWN"


class ConflictStatus(str, Enum):
    """Conflict detection status across supporting evidence records."""

    NO_CONFLICT = "NO_CONFLICT"
    CONFLICT_DETECTED = "CONFLICT_DETECTED"
    INCOMPLETE_DATA = "INCOMPLETE_DATA"
