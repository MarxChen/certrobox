"""Application settings, read from environment variables (prefix ``CRX_``)."""

import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, SecretStr, field_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict
from sqlalchemy import URL

IPNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="CRX_", extra="ignore")

    log_level: str = "INFO"

    db_host: str = "postgres"
    db_port: int = 5432
    db_name: str = "certrobox"
    db_user: str = "certrobox"
    # SecretStr keeps the password out of repr/str and therefore out of logs.
    db_password: SecretStr = SecretStr("")

    valkey_host: str = "valkey"
    valkey_port: int = 6379
    valkey_db: int = 0

    # Peers allowed to set X-Real-IP (nginx on crx_ingress). Comma-separated CIDRs.
    # Empty means no proxy is trusted and the TCP peer address is always used.
    trusted_proxies: Annotated[tuple[IPNetwork, ...], NoDecode] = ()

    # File holding the vault master key (base64 of 32 random bytes). Never stored in the DB.
    master_key_file: Path | None = None

    session_idle_minutes: int = Field(default=30, ge=1)
    session_absolute_hours: int = Field(default=12, ge=1)
    session_cookie_secure: bool = True
    # M1c (SAML POST callback) may need "lax"; all cookie attributes live in app/auth/cookies.py.
    session_cookie_samesite: Literal["strict", "lax"] = "strict"

    login_max_failures: int = Field(default=5, ge=1)
    login_lockout_minutes: int = Field(default=15, ge=1)
    login_challenge_minutes: int = Field(default=5, ge=1)
    # How recent a TOTP re-verification must be for sensitive actions.
    reauth_max_age_minutes: int = Field(default=5, ge=1)

    # Upper bound on rows in one audit log CSV export; larger exports must narrow the filters.
    audit_export_max_rows: int = Field(default=100_000, ge=1)

    @field_validator("trusted_proxies", mode="before")
    @classmethod
    def _parse_networks(cls, value: object) -> object:
        if isinstance(value, str):
            items = [v.strip() for v in value.split(",") if v.strip()]
            return tuple(ipaddress.ip_network(v, strict=True) for v in items)
        return value

    @property
    def database_url(self) -> URL:
        """SQLAlchemy URL for asyncpg. ``URL`` masks the password when rendered."""
        return URL.create(
            drivername="postgresql+asyncpg",
            username=self.db_user,
            password=self.db_password.get_secret_value(),
            host=self.db_host,
            port=self.db_port,
            database=self.db_name,
        )


@lru_cache
def get_settings() -> Settings:
    return Settings()
