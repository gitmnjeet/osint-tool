from functools import lru_cache
from typing import List

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


_INSECURE_DEFAULT_SECRETS = {
    "",
    "dev-only-change-before-production",
    "replace-with-a-secure-random-secret-key",
    "changeme",
    "secret",
}


class Settings(BaseSettings):
    """Application settings loaded from environment variables and .env file."""

    app_name: str = Field(default="TraceSutra API", alias="APP_NAME")
    app_env: str = Field(default="development", alias="APP_ENV")
    app_version: str = Field(default="0.1.0", alias="APP_VERSION")
    debug: bool = Field(default=False, alias="DEBUG")
    database_url: str = Field(default="sqlite:///./tracesutra.db", alias="DATABASE_URL")
    secret_key: str = Field(default="dev-only-change-before-production", alias="SECRET_KEY")
    frontend_origin: str = Field(
        default="http://localhost:5173,http://127.0.0.1:5173,http://localhost:5174,http://127.0.0.1:5174",
        alias="FRONTEND_ORIGIN",
    )
    allowed_hosts: str = Field(default="*", alias="ALLOWED_HOSTS")
    enable_api_docs: bool | None = Field(default=None, alias="ENABLE_API_DOCS")
    max_request_body_bytes: int = Field(default=10_485_760, alias="MAX_REQUEST_BODY_BYTES")

    jwt_algorithm: str = Field(default="HS256", alias="JWT_ALGORITHM")
    jwt_issuer: str = Field(default="tracesutra", alias="JWT_ISSUER")
    jwt_audience: str = Field(default="tracesutra-api", alias="JWT_AUDIENCE")
    access_token_expire_minutes: int = Field(default=60, alias="ACCESS_TOKEN_EXPIRE_MINUTES")
    auth_cookie_name: str = Field(default="tracesutra_access_token", alias="AUTH_COOKIE_NAME")
    auth_cookie_secure: bool | None = Field(default=None, alias="AUTH_COOKIE_SECURE")

    field_encryption_key: str = Field(default="", alias="FIELD_ENCRYPTION_KEY")
    field_encryption_required: bool = Field(default=False, alias="FIELD_ENCRYPTION_REQUIRED")

    auth_rate_limit_max_attempts: int = Field(default=10, alias="AUTH_RATE_LIMIT_MAX_ATTEMPTS")
    auth_rate_limit_window_seconds: int = Field(default=60, alias="AUTH_RATE_LIMIT_WINDOW_SECONDS")
    identifier_rate_limit_max_attempts: int = Field(
        default=60, alias="IDENTIFIER_RATE_LIMIT_MAX_ATTEMPTS"
    )
    identifier_rate_limit_window_seconds: int = Field(
        default=60, alias="IDENTIFIER_RATE_LIMIT_WINDOW_SECONDS"
    )
    osint_rate_limit_max_attempts: int = Field(
        default=20, alias="OSINT_RATE_LIMIT_MAX_ATTEMPTS"
    )
    osint_rate_limit_window_seconds: int = Field(
        default=60, alias="OSINT_RATE_LIMIT_WINDOW_SECONDS"
    )
    github_token: str = Field(default="", alias="GITHUB_TOKEN")
    abuseipdb_api_key: str = Field(default="", alias="ABUSEIPDB_API_KEY")
    virustotal_api_key: str = Field(default="", alias="VIRUSTOTAL_API_KEY")
    osint_connect_timeout_seconds: float = Field(
        default=5.0, alias="OSINT_CONNECT_TIMEOUT_SECONDS"
    )
    osint_read_timeout_seconds: float = Field(
        default=10.0, alias="OSINT_READ_TIMEOUT_SECONDS"
    )
    osint_max_concurrency: int = Field(default=4, alias="OSINT_MAX_CONCURRENCY")
    osint_dedup_window_seconds: int = Field(default=300, alias="OSINT_DEDUP_WINDOW_SECONDS")
    osint_raw_response_max_bytes: int = Field(
        default=262_144, alias="OSINT_RAW_RESPONSE_MAX_BYTES"
    )
    apk_max_file_size_bytes: int = Field(default=52_428_800, alias="APK_MAX_FILE_SIZE_BYTES")
    apk_storage_dir: str = Field(default="storage/apks", alias="APK_STORAGE_DIR")
    apk_retain_uploaded_files: bool = Field(
        default=True, alias="APK_RETAIN_UPLOADED_FILES"
    )
    ai_provider: str = Field(default="none", alias="AI_PROVIDER")
    ai_api_key: str = Field(default="", alias="AI_API_KEY")
    ai_model: str = Field(default="gpt-4o-mini", alias="AI_MODEL")
    ai_base_url: str = Field(default="", alias="AI_BASE_URL")
    ai_timeout_seconds: float = Field(default=15.0, alias="AI_TIMEOUT_SECONDS")
    copilot_rate_limit_max_attempts: int = Field(
        default=20, alias="COPILOT_RATE_LIMIT_MAX_ATTEMPTS"
    )
    copilot_rate_limit_window_seconds: int = Field(
        default=60, alias="COPILOT_RATE_LIMIT_WINDOW_SECONDS"
    )
    copilot_max_message_chars: int = Field(
        default=2000, alias="COPILOT_MAX_MESSAGE_CHARS"
    )

    retention_archived_case_days: int = Field(default=365, alias="RETENTION_ARCHIVED_CASE_DAYS")
    retention_raw_osint_days: int = Field(default=180, alias="RETENTION_RAW_OSINT_DAYS")
    retention_revoked_tokens_days: int = Field(default=7, alias="RETENTION_REVOKED_TOKENS_DAYS")
    retention_rate_limit_days: int = Field(default=2, alias="RETENTION_RATE_LIMIT_DAYS")

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    @property
    def is_production(self) -> bool:
        return self.app_env.strip().lower() == "production"

    @property
    def docs_enabled(self) -> bool:
        if self.enable_api_docs is not None:
            return self.enable_api_docs
        return not self.is_production

    @property
    def cors_origins(self) -> List[str]:
        """Parse comma-separated CORS origins into a clean list."""
        origins = [origin.strip() for origin in self.frontend_origin.split(",") if origin.strip()]
        return origins or ["http://localhost:5173"]

    @property
    def trusted_hosts(self) -> List[str]:
        """Parse comma-separated allowed Host headers."""
        hosts = [h.strip() for h in self.allowed_hosts.split(",") if h.strip()]
        return hosts or ["*"]

    @property
    def database_backend(self) -> str:
        """Return the database dialect name inferred from DATABASE_URL."""
        return self.database_url.split(":", 1)[0].split("+", 1)[0].lower()

    @property
    def cookie_secure(self) -> bool:
        """Use Secure cookies in production unless explicitly overridden."""
        if self.auth_cookie_secure is not None:
            return self.auth_cookie_secure
        return self.is_production

    def validate_production_readiness(self) -> None:
        """Fail fast if unsafe defaults are used while APP_ENV=production."""
        if not self.is_production:
            return
        if self.debug:
            raise ValueError("DEBUG must be false when APP_ENV=production.")
        if self.secret_key.strip() in _INSECURE_DEFAULT_SECRETS or len(self.secret_key.strip()) < 32:
            raise ValueError(
                "SECRET_KEY must be at least 32 characters and non-default in production."
            )
        if "*" in self.trusted_hosts:
            raise ValueError("ALLOWED_HOSTS must not contain wildcard '*' in production.")
        if "*" in self.cors_origins:
            raise ValueError("FRONTEND_ORIGIN must not use wildcard '*' in production.")
        if self.field_encryption_required and not self.field_encryption_key.strip():
            raise ValueError(
                "FIELD_ENCRYPTION_KEY must be set when FIELD_ENCRYPTION_REQUIRED=true."
            )


@lru_cache
def get_settings() -> Settings:
    """Return a cached Settings instance."""
    return Settings()
