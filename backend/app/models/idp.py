"""External account sources (``tenant_idp``) and the short-lived state of SSO logins.

One table for every source type: the type-specific settings are in ``config`` (JSONB,
validated per type by ``app.sso.config``), every secret of a source in ``secrets_enc`` (one
vault-encrypted JSON object). New types (LDAP, RADIUS) only add a ``ProviderType`` value and a
config model.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Integer,
    LargeBinary,
    PrimaryKeyConstraint,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CITEXT, INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.auth.client_ip import IPAddress
from app.db.base import Base, created_at, str_enum, uuid_pk
from app.models.enums import ProviderType, Role

# Roles an auto-created account may get without a mapping (tenant-wide, not administrators).
DEFAULT_ROLES = (Role.READONLY, Role.OPERATOR, Role.AUDITOR)
NAME_MAX = 200
METADATA_KINDS = ("oidc_discovery", "jwks")


class TenantIdp(Base):
    __tablename__ = "tenant_idp"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "name",
            name="uq_tenant_idp_tenant_name",
            postgresql_nulls_not_distinct=True,
        ),
        # System-level sources serve platform staff; their accounts are always created by hand.
        CheckConstraint("tenant_id IS NOT NULL OR NOT auto_create", name="system_no_auto_create"),
        CheckConstraint(
            "default_role IN ({})".format(", ".join(f"'{r.value}'" for r in DEFAULT_ROLES)),
            name="default_role",
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    # NULL = system level (platform accounts).
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("tenant.id", ondelete="CASCADE"), index=True
    )
    type: Mapped[ProviderType] = mapped_column(str_enum(ProviderType, "idp_type"))
    name: Mapped[str] = mapped_column(String(NAME_MAX))
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    config: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb"), default=dict
    )
    # vault.encrypt(json, purpose "tenant_idp.secrets:<id>"); never returned by the API.
    secrets_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    # Names of the secrets that are set (what the UI shows instead of the values).
    secrets_set: Mapped[list[str]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb"), default=list
    )
    auto_create: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    default_role: Mapped[str] = mapped_column(String(32), server_default=Role.READONLY.value)
    # [{source, match, value, role, site_id}] shared by every type (app.sso.config.RoleMapping).
    role_mappings: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb"), default=list
    )
    # Also require local TOTP after the external login.
    require_totp: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    # Earliest expiry of the SAML SP / IdP certificates (for expiry notifications).
    cert_not_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class TenantIdpDomain(Base):
    """Email domains of a source; a domain belongs to at most one source system-wide."""

    __tablename__ = "tenant_idp_domain"

    domain: Mapped[str] = mapped_column(CITEXT, primary_key=True)
    idp_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenant_idp.id", ondelete="CASCADE"), index=True
    )


class SsoLoginState(Base):
    """One SSO round trip, from /start to the callback. Bound to the browser by a cookie."""

    __tablename__ = "sso_login_state"

    id: Mapped[uuid.UUID] = uuid_pk()
    idp_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenant_idp.id", ondelete="CASCADE"), index=True
    )
    state_hash: Mapped[str] = mapped_column(String(64), unique=True)
    binding_hash: Mapped[str] = mapped_column(String(64))
    # SAML AuthnRequest ID (the response's InResponseTo must equal it).
    request_id: Mapped[str | None] = mapped_column(String(100))
    nonce: Mapped[str | None] = mapped_column(String(100))
    # PKCE verifier, vault-encrypted (purpose "sso_state.verifier:<id>").
    code_verifier_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    redirect: Mapped[str | None] = mapped_column(String(500))
    client_ip: Mapped[IPAddress | None] = mapped_column(INET)
    created_at: Mapped[datetime] = created_at()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    consumed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class SsoTicket(Base):
    """Verified identity waiting for the SPA to complete the login (one use, short-lived)."""

    __tablename__ = "sso_ticket"

    id: Mapped[uuid.UUID] = uuid_pk()
    state_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("sso_login_state.id", ondelete="CASCADE"), index=True
    )
    idp_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenant_idp.id", ondelete="CASCADE"), index=True
    )
    ticket_hash: Mapped[str] = mapped_column(String(64), unique=True)
    # app.sso.identity.ExternalIdentity as JSON (subject, email, names, attributes).
    identity: Mapped[dict[str, Any]] = mapped_column(JSONB)
    client_ip: Mapped[IPAddress | None] = mapped_column(INET)
    created_at: Mapped[datetime] = created_at()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class SamlAssertionSeen(Base):
    """Assertion IDs already accepted, kept until the assertion expires (replay protection)."""

    __tablename__ = "saml_assertion_seen"
    __table_args__ = (PrimaryKeyConstraint("idp_id", "assertion_id"),)

    idp_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant_idp.id", ondelete="CASCADE"))
    assertion_id: Mapped[str] = mapped_column(String(256))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class IdpMetadataCache(Base):
    """Documents fetched by the worker (OIDC discovery, JWKS), cached per Cache-Control."""

    __tablename__ = "idp_metadata_cache"
    __table_args__ = (
        PrimaryKeyConstraint("idp_id", "kind"),
        CheckConstraint(
            "kind IN ({})".format(", ".join(f"'{k}'" for k in METADATA_KINDS)), name="kind"
        ),
    )

    idp_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("tenant_idp.id", ondelete="CASCADE"))
    kind: Mapped[str] = mapped_column(String(32))
    document: Mapped[dict[str, Any]] = mapped_column(JSONB)
    fetched_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # Last refetch forced by an unknown key id (bounded to one per minute).
    last_forced_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class RateLimitCounter(Base):
    """Fixed-window counters (e.g. login-page identifier lookups per source IP)."""

    __tablename__ = "rate_limit_counter"
    __table_args__ = (PrimaryKeyConstraint("bucket", "window_start"),)

    bucket: Mapped[str] = mapped_column(String(100))
    window_start: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    count: Mapped[int] = mapped_column(Integer)
