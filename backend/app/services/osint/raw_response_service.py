import hashlib
import json
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, Optional

import httpx

from app.config import Settings

_SENSITIVE_KEY_EXACT = {
    "password",
    "password_hash",
    "secret",
    "secret_key",
    "private_key",
    "api_key",
    "apikey",
    "x-apikey",
    "auth-key",
    "auth_key",
    "authorization",
    "proxy-authorization",
    "x-auth-token",
    "token",
    "access_token",
    "refresh_token",
    "client_secret",
    "cookie",
    "set-cookie",
}

_BEARER_PATTERN = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9\-._~+/]+=*")
_KEY_VALUE_PATTERN = re.compile(
    r'(?i)(["\']?(?:api[_-]?key|x-apikey|auth[_-]?key|authorization|access[_-]?token|refresh[_-]?token|secret[_-]?key|password|token)["\']?\s*[:=]\s*["\']?)([^"\'\s,&}\]]+)(["\']?)'
)


@dataclass
class RawResponseCapture:
    """Sanitized, size-bounded raw response snapshot captured by an OSINT connector."""

    response_format: str = "NONE"
    content_type: Optional[str] = None
    http_status_code: Optional[int] = None
    raw_body: str = ""
    response_sha256: str = ""
    original_byte_size: int = 0
    stored_byte_size: int = 0
    is_truncated: bool = False
    request_metadata: Dict[str, Any] = field(default_factory=dict)


def _extract_secret_literals(settings: Optional[Settings]) -> Iterable[str]:
    if settings is None:
        return ()
    candidates = [
        settings.github_token,
        settings.abuseipdb_api_key,
        settings.virustotal_api_key,
        settings.secret_key,
        settings.ai_api_key,
    ]
    return [val.strip() for val in candidates if val and len(val.strip()) >= 4]


def sanitize_raw_text(
    text: str,
    *,
    settings: Optional[Settings] = None,
    extra_secrets: Optional[Iterable[str]] = None,
) -> str:
    """Scrub secret values, Bearer tokens, and credential-like key=value substrings."""
    cleaned = text or ""
    for secret in _extract_secret_literals(settings):
        cleaned = cleaned.replace(secret, "[REDACTED]")
    if extra_secrets:
        for secret in extra_secrets:
            if secret and len(secret.strip()) >= 4:
                cleaned = cleaned.replace(secret.strip(), "[REDACTED]")
    cleaned = _BEARER_PATTERN.sub("Bearer [REDACTED]", cleaned)
    cleaned = _KEY_VALUE_PATTERN.sub(r"\1[REDACTED]\3", cleaned)
    return cleaned


def sanitize_raw_value(
    value: Any,
    *,
    settings: Optional[Settings] = None,
) -> Any:
    """Recursively redact sensitive dictionary keys and strings in JSON-compatible values."""
    if isinstance(value, dict):
        sanitized: Dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if key_str.lower() in _SENSITIVE_KEY_EXACT:
                sanitized[key_str] = "[REDACTED]"
            else:
                sanitized[key_str] = sanitize_raw_value(v, settings=settings)
        return sanitized
    if isinstance(value, list):
        return [sanitize_raw_value(item, settings=settings) for item in value]
    if isinstance(value, str):
        return sanitize_raw_text(value, settings=settings)
    return value


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, int, int, bool]:
    encoded = text.encode("utf-8", errors="replace")
    orig_len = len(encoded)
    if orig_len <= max_bytes:
        return text, orig_len, orig_len, False
    bounded = encoded[:max_bytes].decode("utf-8", errors="ignore")
    stored_len = len(bounded.encode("utf-8"))
    return bounded, orig_len, stored_len, True


def capture_raw_response(
    *,
    http_response: Optional[httpx.Response] = None,
    raw_payload: Any = None,
    raw_format: Optional[str] = None,
    content_type: Optional[str] = None,
    http_status_code: Optional[int] = None,
    request_metadata: Optional[Dict[str, Any]] = None,
    settings: Optional[Settings] = None,
) -> RawResponseCapture:
    """Build a sanitized, size-bounded raw response capture and compute its SHA-256 hash."""
    max_bytes = max(1024, int(getattr(settings, "osint_raw_response_max_bytes", 262_144) or 262_144))

    resolved_content_type = content_type
    resolved_status = http_status_code
    resolved_format = (raw_format or "").upper()
    raw_text = ""

    if http_response is not None:
        resolved_status = http_response.status_code
        resolved_content_type = http_response.headers.get("content-type") or resolved_content_type
        try:
            raw_text = http_response.text
        except Exception:
            raw_text = (http_response.content or b"").decode("utf-8", errors="replace")
        if raw_text:
            try:
                parsed = json.loads(raw_text)
                sanitized_json = sanitize_raw_value(parsed, settings=settings)
                raw_text = json.dumps(sanitized_json, ensure_ascii=False, separators=(",", ":"))
                resolved_format = resolved_format or "JSON"
            except (ValueError, TypeError):
                raw_text = sanitize_raw_text(raw_text, settings=settings)
                resolved_format = resolved_format or "TEXT"
        else:
            resolved_format = resolved_format or "NONE"
    elif raw_payload is not None:
        if isinstance(raw_payload, (dict, list)):
            sanitized_json = sanitize_raw_value(raw_payload, settings=settings)
            raw_text = json.dumps(sanitized_json, ensure_ascii=False, separators=(",", ":"))
            resolved_format = resolved_format or "JSON"
            resolved_content_type = resolved_content_type or "application/json"
        else:
            text_val = str(raw_payload)
            try:
                parsed = json.loads(text_val)
                sanitized_json = sanitize_raw_value(parsed, settings=settings)
                raw_text = json.dumps(sanitized_json, ensure_ascii=False, separators=(",", ":"))
                resolved_format = resolved_format or "JSON"
            except (ValueError, TypeError):
                raw_text = sanitize_raw_text(text_val, settings=settings)
                resolved_format = resolved_format or "TEXT"
    else:
        resolved_format = resolved_format or "NONE"

    bounded_body, orig_size, stored_size, truncated = _truncate_utf8(raw_text, max_bytes)
    response_sha256 = hashlib.sha256(bounded_body.encode("utf-8")).hexdigest()

    safe_meta = sanitize_raw_value(request_metadata or {}, settings=settings)
    if resolved_status is not None and "http_status_code" not in safe_meta:
        safe_meta["http_status_code"] = resolved_status

    return RawResponseCapture(
        response_format=resolved_format,
        content_type=resolved_content_type[:128] if resolved_content_type else None,
        http_status_code=resolved_status,
        raw_body=bounded_body,
        response_sha256=response_sha256,
        original_byte_size=orig_size,
        stored_byte_size=stored_size,
        is_truncated=truncated,
        request_metadata=safe_meta if isinstance(safe_meta, dict) else {},
    )
