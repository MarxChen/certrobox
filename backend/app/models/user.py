"""Accounts, role assignments, trusted source IPs and external identity bindings."""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import CIDR, CITEXT, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.core.config import IPNetwork
from app.db.base import Base, created_at, str_enum, uuid_pk
from app.models.enums import AccountType, ProviderType, Role


class User(Base):
    __tablename__ = "app_user"
    __table_args__ = (
        # Email is optional; when set it is unique within a tenant, and among platform accounts.
        Index(
            "uq_app_user_tenant_email",
            "tenant_id",
            "email",
            unique=True,
            postgresql_where=text("email IS NOT NULL AND tenant_id IS NOT NULL"),
        ),
        Index(
            "uq_app_user_platform_email",
            "email",
            unique=True,
            postgresql_where=text("email IS NOT NULL AND tenant_id IS NULL"),
        ),
        # External accounts have no local password; local accounts always have one.
        CheckConstraint(
            "(account_type = 'external') = (password_hash IS NULL)",
            name="account_type_password",
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    account_type: Mapped[AccountType] = mapped_column(
        str_enum(AccountType, "account_type"), server_default=AccountType.LOCAL.value
    )
    # NULL = platform account (system administrators, platform auditors). Immutable (trigger).
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("tenant.id", ondelete="RESTRICT"), index=True
    )
    username: Mapped[str] = mapped_column(CITEXT, unique=True)
    email: Mapped[str | None] = mapped_column(CITEXT)
    display_name: Mapped[str | None] = mapped_column(String(200))
    # NULL exactly for external accounts (CHECK account_type_password).
    password_hash: Mapped[str | None] = mapped_column(Text)
    # Vault-encrypted TOTP secrets; the pending one exists only during enrolment.
    totp_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    totp_pending_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    totp_enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    # Last accepted TOTP time step; codes at or before it are rejected (replay protection).
    totp_last_step: Mapped[int | None] = mapped_column(Integer)
    can_edit_own_trusted_ips: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    is_active: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    must_change_password: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    failed_login_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # NULL = inherit the tenant default, then the system default. The policy's tenant must be
    # NULL or this account's tenant (trigger).
    password_policy_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("password_policy.id", ondelete="RESTRICT"), index=True
    )
    password_changed_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now()
    )
    # Personal UI preferences (theme, table density); validated by app.api.schemas.UserPreferences.
    preferences: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb"), default=dict
    )
    created_at: Mapped[datetime] = created_at()


class UserIdentity(Base):
    """Binding between an external account and an identity at one source (SAML NameID /
    OIDC sub). A trigger requires the source's tenant and type to match the account's, and
    the account to be external."""

    __tablename__ = "user_identity"
    __table_args__ = (
        UniqueConstraint("provider_id", "subject", name="uq_user_identity_provider_subject"),
        UniqueConstraint("user_id", "provider_id", name="uq_user_identity_user_provider"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("app_user.id", ondelete="CASCADE"), index=True
    )
    provider_type: Mapped[ProviderType] = mapped_column(str_enum(ProviderType, "provider_type"))
    provider_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenant_idp.id", ondelete="CASCADE"), index=True
    )
    subject: Mapped[str] = mapped_column(Text)
    email: Mapped[str | None] = mapped_column(CITEXT)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = created_at()


# Scope rules per role; mirrored by app.auth.rbac.validate_assignment_scope and the DB trigger.
ROLE_SCOPE_CHECK = (
    "(role = 'system_admin' AND tenant_id IS NULL AND site_id IS NULL)"
    " OR (role = 'auditor' AND site_id IS NULL)"
    " OR (role = 'tenant_admin' AND tenant_id IS NOT NULL AND site_id IS NULL)"
    " OR (role = 'site_admin' AND tenant_id IS NOT NULL AND site_id IS NOT NULL)"
    " OR (role IN ('operator', 'readonly') AND tenant_id IS NOT NULL)"
)


class RoleAssignment(Base):
    __tablename__ = "role_assignment"
    __table_args__ = (
        CheckConstraint(ROLE_SCOPE_CHECK, name="role_scope"),
        # The site (when set) must belong to the assignment's tenant.
        ForeignKeyConstraint(
            ["site_id", "tenant_id"],
            ["site.id", "site.tenant_id"],
            name="fk_role_assignment_site_tenant",
            ondelete="CASCADE",
        ),
        UniqueConstraint(
            "user_id",
            "role",
            "tenant_id",
            "site_id",
            name="uq_role_assignment_grant",
            postgresql_nulls_not_distinct=True,
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("app_user.id", ondelete="CASCADE"), index=True
    )
    role: Mapped[Role] = mapped_column(str_enum(Role, "role"))
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("tenant.id", ondelete="CASCADE"), index=True
    )
    site_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = created_at()


class UserTrustedIP(Base):
    __tablename__ = "user_trusted_ip"
    __table_args__ = (
        UniqueConstraint("user_id", "network", name="uq_user_trusted_ip_user_network"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("app_user.id", ondelete="CASCADE"), index=True
    )
    network: Mapped[IPNetwork] = mapped_column(CIDR)
    note: Mapped[str | None] = mapped_column(String(200))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = created_at()
