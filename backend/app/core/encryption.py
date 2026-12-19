from cryptography.fernet import Fernet, InvalidToken

from app.config import get_settings
from app.core.exceptions import AppException

ENCRYPTED_VALUE_PREFIX = "enc:v1:"


def _get_fernet() -> Fernet | None:
    """Return a Fernet instance when FIELD_ENCRYPTION_KEY is configured."""
    settings = get_settings()
    raw_key = (settings.field_encryption_key or "").strip()
    if not raw_key:
        if settings.field_encryption_required:
            raise AppException(
                status_code=503,
                code="ENCRYPTION_NOT_CONFIGURED",
                message="Field encryption is required but FIELD_ENCRYPTION_KEY is missing.",
            )
        return None
    try:
        return Fernet(raw_key.encode("utf-8"))
    except Exception as exc:
        raise AppException(
            status_code=503,
            code="INVALID_ENCRYPTION_KEY",
            message="Configured FIELD_ENCRYPTION_KEY is invalid.",
        ) from exc


def is_field_encryption_active() -> bool:
    """Return True if a valid FIELD_ENCRYPTION_KEY is active in settings."""
    return bool((get_settings().field_encryption_key or "").strip())


def encrypt_text(plaintext: str) -> str:
    """
    Encrypt text with authenticated Fernet encryption (AES-128-CBC + HMAC-SHA256)
    when FIELD_ENCRYPTION_KEY is configured. Leaves legacy/dev mode transparent
    unless FIELD_ENCRYPTION_REQUIRED=true.
    """
    if plaintext is None:
        return ""
    if plaintext.startswith(ENCRYPTED_VALUE_PREFIX):
        return plaintext
    fernet = _get_fernet()
    if fernet is None:
        return plaintext
    token = fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")
    return f"{ENCRYPTED_VALUE_PREFIX}{token}"


def decrypt_text(stored_value: str | None) -> str:
    """
    Decrypt an `enc:v1:`-prefixed value or return legacy plaintext unchanged.
    Fails safely if encrypted data is present without the matching key.
    """
    if not stored_value:
        return ""
    if not stored_value.startswith(ENCRYPTED_VALUE_PREFIX):
        return stored_value

    raw_key = (get_settings().field_encryption_key or "").strip()
    if not raw_key:
        raise AppException(
            status_code=503,
            code="ENCRYPTION_KEY_MISSING",
            message="Encrypted record cannot be decrypted because FIELD_ENCRYPTION_KEY is not configured.",
        )
    try:
        fernet = Fernet(raw_key.encode("utf-8"))
        token = stored_value[len(ENCRYPTED_VALUE_PREFIX) :].encode("ascii")
        return fernet.decrypt(token).decode("utf-8")
    except (InvalidToken, Exception) as exc:
        raise AppException(
            status_code=500,
            code="FIELD_DECRYPTION_FAILED",
            message="Stored encrypted field failed integrity/decryption verification.",
        ) from exc
