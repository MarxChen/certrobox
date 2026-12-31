"""Push targets and bindings (M4 WP-2a).

Fields approved by the project owner with AUTH-WP-2 on 2026-12-08 (M4-Q03, ``docs/decisions.md``
"M4 WP-2a"). A target is one device or host in one Site; a binding is the smallest unit that is
pushed and checked: one service of a target and the certificate it should present.

Tenant consistency is enforced by composite foreign keys, as in the certificate library: a
target's Site belongs to its tenant, and a binding's target and certificate belong to the
binding's tenant.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CHAR,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.auth.client_ip import IPAddress
from app.db.base import Base, created_at, uuid_pk

NAME_MAX = 200
HOST_MAX = 253
KIND_MAX = 32
SERVICE_MAX = 32
CONFIRM_MAX = 300
# The agent protocol's limit of a name in ``used_by``.
SERVER_MAX = 200
LOCK_CODE_MAX = 64
CHECK_RESULT_MAX = 64
# Pinned management certificate fingerprints per target (the tls_pins_count check).
PINS_MAX = 10


class Target(Base):
    """A device or host certificates are pushed to (v5 "資料模型")."""

    __tablename__ = "target"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_target_tenant_id_name"),
        # Target of the composite foreign key from binding.
        UniqueConstraint("id", "tenant_id", name="uq_target_id_tenant_id"),
        ForeignKeyConstraint(
            ["site_id", "tenant_id"],
            ["site.id", "site.tenant_id"],
            name="fk_target_site_tenant",
            ondelete="RESTRICT",
        ),
        # Valid kinds are the registered device definitions (W2-a); the database only checks
        # the format, so a new kind of device needs no migration.
        CheckConstraint("kind ~ '^[a-z0-9_-]{1,32}$'", name="kind_format"),
        CheckConstraint("port BETWEEN 1 AND 65535", name="port_range"),
        CheckConstraint("jsonb_typeof(params) = 'object'", name="params_object"),
        CheckConstraint(
            "(credential_enc IS NULL) = (credential_set_at IS NULL)", name="credential_set_at"
        ),
        CheckConstraint("cardinality(tls_pins) <= 10", name="tls_pins_count"),
        CheckConstraint("jsonb_typeof(tls_pin_info) = 'object'", name="tls_pin_info_object"),
        CheckConstraint("(locked_at IS NULL) = (lock_code IS NULL)", name="lock_fields_together"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenant.id", ondelete="RESTRICT"), index=True
    )
    site_id: Mapped[uuid.UUID] = mapped_column(index=True)
    name: Mapped[str] = mapped_column(String(NAME_MAX))
    kind: Mapped[str] = mapped_column(String(KIND_MAX))
    # Management host name or address, and port.
    host: Mapped[str] = mapped_column(String(HOST_MAX))
    port: Mapped[int] = mapped_column(Integer)
    # Registered management address: when set, the agent connects to it only (M4-Q11).
    ip: Mapped[IPAddress | None] = mapped_column(INET)
    # Per-kind parameters (VDOM, node, destination path ...), validated by the definition.
    params: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb"), default=dict
    )
    # vault.encrypt(credential JSON, purpose "target.credential:<tenant>:<id>"). Write-only:
    # never returned by the API.
    credential_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    credential_set_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The credential's fields that are not secret (not SecretStr in the kind's definition, e.g.
    # the Proxmox VE token ID), in clear to show and prefill (WP-4c, decided 2026-12-09).
    credential_public: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # Pinned management certificate fingerprints (G-15; used from WP-5 / WP-6, M4-Q16).
    tls_pins: Mapped[list[str]] = mapped_column(
        ARRAY(CHAR(64)), server_default=text("'{}'"), default=list
    )
    # What each pinned certificate is, keyed by fingerprint (M5 WP-2c, P-a):
    # {"<fp>": {"subject", "issuer", "not_after" (ISO 8601 or null), "source": fetch|push|auto}}.
    # Written only from the worker's fetch result and from certificate versions, never from
    # the client; holds no more than the current pins and the last fetch's candidates.
    tls_pin_info: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb"), default=dict
    )
    # M5 WP-4t: when a job last pinned a new management certificate by itself (T-8, T-11; empty
    # once a person sets the pins), and that it may not, because the management address changed
    # since the pins were set: what is there may be another device (T-9).
    tls_pins_auto_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    tls_pins_hold: Mapped[bool] = mapped_column(
        Boolean, server_default=text("false"), default=False
    )
    # Remembered SSH host key (G-15; used from WP-3, M4-Q13).
    ssh_host_key: Mapped[str | None] = mapped_column(Text)
    # Locked after a failed rollback (G-16): every push is refused until unlocked.
    locked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    lock_code: Mapped[str | None] = mapped_column(String(LOCK_CODE_MAX))
    lock_job_id: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class Binding(Base):
    """One service of a target and the certificate it should present (v5 Binding)."""

    __tablename__ = "binding"
    __table_args__ = (
        # One binding per service and scope (M5-Q03, W1-b): JSONB compares by content, so the
        # order of the scope's keys does not matter.
        UniqueConstraint(
            "target_id", "service", "scope", name="uq_binding_target_id_service_scope"
        ),
        # For the composite foreign key of ``binding_check``.
        UniqueConstraint("id", "tenant_id", name="uq_binding_id_tenant_id"),
        CheckConstraint("jsonb_typeof(scope) = 'object'", name="scope_object"),
        ForeignKeyConstraint(
            ["target_id", "tenant_id"],
            ["target.id", "target.tenant_id"],
            name="fk_binding_target_tenant",
            ondelete="CASCADE",
        ),
        ForeignKeyConstraint(
            ["certificate_id", "tenant_id"],
            ["certificate.id", "certificate.tenant_id"],
            name="fk_binding_certificate_tenant",
            ondelete="RESTRICT",
        ),
        # The current version is one of the bound certificate's versions.
        ForeignKeyConstraint(
            ["current_version_id", "certificate_id"],
            ["cert_version.id", "cert_version.certificate_id"],
            name="fk_binding_current_version",
            ondelete="RESTRICT",
        ),
        CheckConstraint("service ~ '^[a-z0-9_-]{1,32}$'", name="service_format"),
        CheckConstraint(
            "observed_fingerprint IS NULL OR observed_fingerprint ~ '^[0-9a-f]{64}$'",
            name="observed_fingerprint_hex",
        ),
        CheckConstraint(
            "adds_entry IS NULL OR (scope -> adds_entry) IS NOT NULL", name="adds_entry_in_scope"
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(index=True)
    target_id: Mapped[uuid.UUID] = mapped_column(index=True)
    service: Mapped[str] = mapped_column(String(SERVICE_MAX))
    # Which of several same services of the device (M5-Q01, approved 2026-12-15), for example
    # a FortiGate VDOM; validated by the device definition's ``scopes``. Fixed once created
    # (W1-c): changing it would orphan what was pushed to the old place.
    scope: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb"), default=dict
    )
    # M5 WP-4k (migration 0024): the push adds the scope's entry beside those on the device
    # (FortiADC: another member of a certificate group, for SNI) and the removal deletes it. The
    # key of ``scope`` that numbers the entries (``DeviceDefinition.adds_entry``); NULL = the
    # push replaces the certificate of what the scope names. Fixed once created, like the scope.
    adds_entry: Mapped[str | None] = mapped_column(String(32))
    # M5 WP-4p (migration 0025): the certificate is kept where the whole device can use it
    # (FortiADC: ``global``) instead of in the scope's own place (its VDOM). Fixed once created.
    shared_store: Mapped[bool] = mapped_column(server_default=text("false"), default=False)
    certificate_id: Mapped[uuid.UUID] = mapped_column(index=True)
    # Confirmation address in app.probe's format; Linux targets may have none.
    confirm: Mapped[str | None] = mapped_column(String(CONFIRM_MAX))
    # The version last pushed and confirmed (v5 "目前版本").
    current_version_id: Mapped[uuid.UUID | None] = mapped_column()
    # Last measured leaf fingerprint (v5 "實測指紋"; also the drift scanner's, M7).
    observed_fingerprint: Mapped[str | None] = mapped_column(CHAR(64))
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Last SSL Check (a push's checks or "SSL Check now", WP-4c): "ok" or why nothing was
    # measured (app.probe result codes). The observed_* columns keep the last success.
    check_result: Mapped[str | None] = mapped_column(String(CHECK_RESULT_MAX))
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # The agent that runs this binding's jobs; NULL = the built-in agent. The agent table
    # arrives with M5, so there is no foreign key yet.
    agent_id: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class BindingCheck(Base):
    """The SSL Check of one server of a binding whose certificate several servers present
    (FortiADC virtual servers; M5 WP-4m, migration 0023). ``Binding.confirm`` is then empty.
    A server without a row, or with ``confirm`` empty, is not checked."""

    __tablename__ = "binding_check"
    __table_args__ = (
        ForeignKeyConstraint(
            ["binding_id", "tenant_id"],
            ["binding.id", "binding.tenant_id"],
            name="fk_binding_check_binding_tenant",
            ondelete="CASCADE",
        ),
        CheckConstraint(
            "observed_fingerprint IS NULL OR observed_fingerprint ~ '^[0-9a-f]{64}$'",
            name="observed_fingerprint_hex",
        ),
    )

    binding_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    # As the device's read names it in ``used_by``, with its VDOM when the group is global.
    server: Mapped[str] = mapped_column(String(SERVER_MAX), primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(index=True)
    # As ``Binding``: the address, the last measurement and the last check.
    confirm: Mapped[str | None] = mapped_column(String(CONFIRM_MAX))
    observed_fingerprint: Mapped[str | None] = mapped_column(CHAR(64))
    observed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    check_result: Mapped[str | None] = mapped_column(String(CHECK_RESULT_MAX))
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class TargetInventory(Base):
    """The last successful read of what a target offers (M5 WP-2b, W2b-c, migration 0021):
    its scope options and certificate objects, as ``app.agent.protocol.InventoryRecord``.
    Public names only. One row per target, replaced by each successful read; deleted with
    the target."""

    __tablename__ = "target_inventory"
    __table_args__ = (
        ForeignKeyConstraint(
            ["target_id", "tenant_id"],
            ["target.id", "target.tenant_id"],
            name="fk_target_inventory_target_tenant",
            ondelete="CASCADE",
        ),
        CheckConstraint("jsonb_typeof(data) = 'object'", name="data_object"),
    )

    target_id: Mapped[uuid.UUID] = mapped_column(primary_key=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column(index=True)
    data: Mapped[dict[str, Any]] = mapped_column(JSONB)
    read_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # No foreign key (audit_log style): the account may be deleted later. NULL = the system
    # (a removal job's read).
    read_by: Mapped[uuid.UUID | None] = mapped_column()
