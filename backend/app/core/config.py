"""Environment-based settings for BLACKSIGNAL."""

from functools import lru_cache
from typing import Literal
from urllib.parse import urlsplit

from pydantic import Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Application settings loaded from environment variables or .env."""

    model_config = SettingsConfigDict(
        env_prefix="BLACKSIGNAL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "BLACKSIGNAL"
    environment: str = "development"
    auth_mode: Literal["local", "oidc"] = "local"
    service_role: Literal["api", "worker"] = "api"
    log_level: Literal["CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG"] = "INFO"

    mongodb_uri: SecretStr = SecretStr("mongodb://127.0.0.1:27017")
    mongodb_database: str = "blacksignal"
    jwt_secret: SecretStr = SecretStr("")
    jwt_expire_minutes: int = Field(default=60, ge=5, le=1440)
    collector_api_key: SecretStr = SecretStr("")
    cors_origins: str = "http://localhost:3000"
    openai_api_key: SecretStr = SecretStr("")
    oidc_discovery_url: str = ""
    oidc_issuer: str = ""
    oidc_client_id: str = ""
    oidc_client_secret: SecretStr = SecretStr("")
    oidc_callback_url: str = ""
    oidc_organization_slug: str = Field(
        default="default", min_length=1, max_length=63, pattern=r"^[a-z0-9][a-z0-9-]*[a-z0-9]$|^[a-z0-9]$"
    )
    oidc_state_secret: SecretStr = SecretStr("")
    ai_model: str = "gpt-6-luna"
    max_pending_events_per_tenant: int = Field(default=100_000, ge=1_000, le=10_000_000)
    event_worker_enabled: bool = True

    @property
    def allowed_origins(self) -> list[str]:
        """Parse the comma-separated browser origins allowed by CORS."""

        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def is_production(self) -> bool:
        return self.environment.strip().lower() in {"production", "prod"}

    @property
    def oidc_enabled(self) -> bool:
        return bool(
            self.oidc_discovery_url.strip()
            and self.oidc_client_id.strip()
            and self.oidc_client_secret.get_secret_value()
            and self.oidc_callback_url.strip()
            and self.oidc_state_secret.get_secret_value()
        )

    @model_validator(mode="after")
    def validate_deployment_security(self) -> "Settings":
        """Reject incomplete identity settings and unsafe production settings."""

        oidc_required_fields = (
            self.oidc_discovery_url.strip(),
            self.oidc_client_id.strip(),
            self.oidc_client_secret.get_secret_value(),
            self.oidc_callback_url.strip(),
            self.oidc_state_secret.get_secret_value(),
        )
        oidc_any_fields = (*oidc_required_fields, self.oidc_issuer.strip())
        if any(oidc_any_fields) and not all(oidc_required_fields):
            raise ValueError("OIDC requires discovery URL, client ID/secret, callback URL, and state secret")
        if self.auth_mode == "oidc" and not all(oidc_required_fields):
            raise ValueError("OIDC-only authentication requires a complete OIDC configuration")
        if self.oidc_enabled and not self.allowed_origins:
            raise ValueError("OIDC requires an explicit frontend origin in BLACKSIGNAL_CORS_ORIGINS")
        if not self.is_production:
            return self

        mongo_uri = urlsplit(self.mongodb_uri.get_secret_value())
        if mongo_uri.scheme not in {"mongodb", "mongodb+srv"} or not mongo_uri.hostname:
            raise ValueError("Production requires a valid MongoDB connection URI")
        if not mongo_uri.username or not mongo_uri.password:
            raise ValueError("Production MongoDB connections must use an authenticated account")
        if self.service_role == "worker":
            return self

        jwt_secret = self.jwt_secret.get_secret_value()
        if self.oidc_enabled:
            for name, value in (
                ("discovery URL", self.oidc_discovery_url),
                ("callback URL", self.oidc_callback_url),
            ):
                parsed = urlsplit(value)
                if (
                    parsed.scheme != "https"
                    or not parsed.netloc
                    or parsed.username
                    or parsed.password
                    or parsed.query
                    or parsed.fragment
                ):
                    raise ValueError(f"Production OIDC {name} must use HTTPS")
            if self.oidc_issuer:
                issuer = urlsplit(self.oidc_issuer)
                if (
                    issuer.scheme != "https"
                    or not issuer.netloc
                    or issuer.username
                    or issuer.password
                    or issuer.query
                    or issuer.fragment
                ):
                    raise ValueError("Production OIDC issuer must be an HTTPS origin")
            state_secret = self.oidc_state_secret.get_secret_value()
            if (
                len(state_secret) < 32
                or state_secret == jwt_secret
                or state_secret.lower().startswith(("replace-", "change-me", "your-"))
            ):
                raise ValueError("OIDC state secret must be at least 32 characters and differ from the JWT secret")

        collector_key = self.collector_api_key.get_secret_value()
        if len(jwt_secret) < 32:
            raise ValueError("Production requires a JWT secret of at least 32 characters")
        if collector_key and len(collector_key) < 32:
            raise ValueError("A configured legacy collector key must contain at least 32 characters")
        if any(
            value.lower().startswith(("replace-", "change-me", "your-"))
            for value in (jwt_secret, collector_key)
            if value
        ):
            raise ValueError("Production secrets must replace all example values")
        if collector_key and jwt_secret == collector_key:
            raise ValueError("Production JWT and collector secrets must be different")

        origins = self.allowed_origins
        if not origins:
            raise ValueError("Production requires at least one explicit HTTPS CORS origin")
        for origin in origins:
            parsed = urlsplit(origin)
            if (
                parsed.scheme != "https"
                or not parsed.netloc
                or parsed.path
                or parsed.query
                or parsed.fragment
                or parsed.username
                or parsed.password
                or parsed.hostname in {"localhost", "127.0.0.1", "::1"}
            ):
                raise ValueError("Production CORS origins must be explicit HTTPS origins")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return one cached settings instance for the running process."""

    return Settings()
