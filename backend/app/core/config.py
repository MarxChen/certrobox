"""Application settings, read from environment variables (prefix ``CRX_``)."""

import ipaddress
from functools import lru_cache
from pathlib import Path
from typing import Annotated, Literal
from urllib.parse import urlsplit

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

    # Idle logout is a system setting (session_idle_minutes) with per-tenant overrides; the
    # former CRX_SESSION_IDLE_MINUTES is no longer read (a warning is logged when it is set).
    session_absolute_hours: int = Field(default=12, ge=1)
    session_cookie_secure: bool = True
    # SSO callbacks hand over to the SPA with a one-time ticket, so "strict" works with SAML
    # and OIDC too. All cookie attributes live in app/auth/cookies.py.
    session_cookie_samesite: Literal["strict", "lax"] = "strict"

    # Public address of the management portal (behind nginx / Cloudflare), without a trailing
    # slash. SSO redirect URLs, the SAML Entity ID and the ACS URL are built from it.
    public_base_url: str = "https://localhost:8443"
    # Lab only: allow http:// OIDC issuers and endpoints (never in production).
    sso_allow_insecure_http: bool = False
    # How long an SSO round trip may take, and how long the callback's ticket stays valid.
    sso_state_minutes: int = Field(default=10, ge=1, le=60)
    sso_ticket_seconds: int = Field(default=60, ge=10, le=600)
    # Identifier lookups on the login page per source IP and minute.
    discover_rate_per_minute: int = Field(default=30, ge=1)

    # Whole Docker range (crx_ingress / internal / egress / edge); outbound calls never go there.
    docker_network: IPNetwork | None = None
    # Concurrent jobs of the worker's general queue and of its dedicated login queue.
    worker_max_jobs: int = Field(default=10, ge=1)
    auth_worker_max_jobs: int = Field(default=10, ge=1)
    # Outbound request timeout in the worker, and how long the API waits for the result.
    egress_timeout_seconds: float = Field(default=5.0, gt=0, le=60)
    egress_wait_seconds: float = Field(default=10.0, gt=0, le=120)

    # Lockout threshold and duration come from password policies (M1d), not from settings.
    login_challenge_minutes: int = Field(default=5, ge=1)
    # How recent a TOTP re-verification must be for sensitive actions.
    reauth_max_age_minutes: int = Field(default=5, ge=1)

    # Upper bound on rows in one audit log CSV export; larger exports must narrow the filters.
    audit_export_max_rows: int = Field(default=100_000, ge=1)

    # Private key upload (M2-Q13, decided 2026-12-04): off unless the deployment turns it on.
    # Counts as "enabled" only on a production deployment open to real users, which needs the
    # M2-Q13 gate first (mode A after the WP-3 checks; modes B / C stay off during M2).
    cert_key_upload_enabled: bool = False
    # Private key download: key, bundle and PFX, including the PFX download password (M2 WP-4).
    # Separate from upload; enabling it on a production deployment needs the M2-Q13c gate
    # (mode A after the WP-4 checks; modes B / C stay off during M2).
    cert_key_download_enabled: bool = False
    # Certificate parsing runs in a separate process per import, with these limits (M2 WP-3).
    cert_parse_workers: int = Field(default=2, ge=1, le=16)
    cert_parse_cpu_seconds: int = Field(default=30, ge=1, le=300)
    cert_parse_memory_mb: int = Field(default=1536, ge=256, le=8192)

    # Built-in crx-agent (mode A, M4 WP-2b). Device networks the agent may connect to, for
    # pushes and their checks (M4-Q11). Empty means no device at all (W2-f): a forgotten
    # setting blocks pushes instead of allowing any address. Comma-separated CIDRs.
    agent_device_networks: Annotated[tuple[IPNetwork, ...], NoDecode] = ()
    # Fault injection (W1-e, W2-g): lab only, off by default. The API never accepts faults;
    # only lab tests calling the worker's push function directly can ask for them.
    agent_fault_injection: bool = False

    @field_validator("trusted_proxies", "agent_device_networks", mode="before")
    @classmethod
    def _parse_networks(cls, value: object) -> object:
        if isinstance(value, str):
            items = [v.strip() for v in value.split(",") if v.strip()]
            return tuple(ipaddress.ip_network(v, strict=True) for v in items)
        return value

    @field_validator("public_base_url")
    @classmethod
    def _check_base_url(cls, value: str) -> str:
        value = value.rstrip("/")
        parsed = urlsplit(value)
        if parsed.scheme not in ("https", "http") or not parsed.netloc:
            raise ValueError("public_base_url must be an absolute http(s) URL")
        if parsed.path or parsed.query or parsed.fragment:
            raise ValueError("public_base_url must not have a path, query or fragment")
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
