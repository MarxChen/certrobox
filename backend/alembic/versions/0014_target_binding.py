"""Push targets and bindings (M4 WP-2a): target, binding.

Fields approved with AUTH-WP-2 (M4-Q03), 2026-12-08. A target belongs to one Site of its tenant;
a binding is one service of a target and the certificate it should present. Device credentials
are vault-sealed and never returned by the API.

Revision ID: 0014
Revises: 0013
Create Date: 2026-12-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0014"
down_revision: str | Sequence[str] | None = "0013"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _timestamps() -> list[sa.Column[object]]:
    return [
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
    ]


def upgrade() -> None:
    op.create_table(
        "target",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("host", sa.String(length=253), nullable=False),
        sa.Column("port", sa.Integer(), nullable=False),
        sa.Column("ip", postgresql.INET(), nullable=True),
        sa.Column(
            "params",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("credential_enc", sa.LargeBinary(), nullable=True),
        sa.Column("credential_set_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "tls_pins",
            postgresql.ARRAY(sa.CHAR(length=64)),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("ssh_host_key", sa.Text(), nullable=True),
        sa.Column("locked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("lock_code", sa.String(length=64), nullable=True),
        sa.Column("lock_job_id", sa.Uuid(), nullable=True),
        *_timestamps(),
        sa.CheckConstraint("kind ~ '^[a-z0-9_-]{1,32}$'", name=op.f("ck_target_kind_format")),
        sa.CheckConstraint("port BETWEEN 1 AND 65535", name=op.f("ck_target_port_range")),
        sa.CheckConstraint("jsonb_typeof(params) = 'object'", name=op.f("ck_target_params_object")),
        sa.CheckConstraint(
            "(credential_enc IS NULL) = (credential_set_at IS NULL)",
            name=op.f("ck_target_credential_set_at"),
        ),
        sa.CheckConstraint("cardinality(tls_pins) <= 10", name=op.f("ck_target_tls_pins_count")),
        sa.CheckConstraint(
            "(locked_at IS NULL) = (lock_code IS NULL)",
            name=op.f("ck_target_lock_fields_together"),
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenant.id"],
            name=op.f("fk_target_tenant_id_tenant"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["site_id", "tenant_id"],
            ["site.id", "site.tenant_id"],
            name="fk_target_site_tenant",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_target")),
        sa.UniqueConstraint("id", "tenant_id", name="uq_target_id_tenant_id"),
        sa.UniqueConstraint("tenant_id", "name", name="uq_target_tenant_id_name"),
    )
    op.create_index(op.f("ix_target_tenant_id"), "target", ["tenant_id"], unique=False)
    op.create_index(op.f("ix_target_site_id"), "target", ["site_id"], unique=False)

    op.create_table(
        "binding",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("service", sa.String(length=32), nullable=False),
        sa.Column("certificate_id", sa.Uuid(), nullable=False),
        sa.Column("confirm", sa.String(length=300), nullable=True),
        sa.Column("current_version_id", sa.Uuid(), nullable=True),
        sa.Column("observed_fingerprint", sa.CHAR(length=64), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("agent_id", sa.Uuid(), nullable=True),
        *_timestamps(),
        sa.CheckConstraint(
            "service ~ '^[a-z0-9_-]{1,32}$'", name=op.f("ck_binding_service_format")
        ),
        sa.CheckConstraint(
            "observed_fingerprint IS NULL OR observed_fingerprint ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_binding_observed_fingerprint_hex"),
        ),
        sa.ForeignKeyConstraint(
            ["target_id", "tenant_id"],
            ["target.id", "target.tenant_id"],
            name="fk_binding_target_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["certificate_id", "tenant_id"],
            ["certificate.id", "certificate.tenant_id"],
            name="fk_binding_certificate_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["current_version_id", "certificate_id"],
            ["cert_version.id", "cert_version.certificate_id"],
            name="fk_binding_current_version",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_binding")),
        sa.UniqueConstraint("target_id", "service", name="uq_binding_target_id_service"),
    )
    op.create_index(op.f("ix_binding_tenant_id"), "binding", ["tenant_id"], unique=False)
    op.create_index(op.f("ix_binding_target_id"), "binding", ["target_id"], unique=False)
    op.create_index(op.f("ix_binding_certificate_id"), "binding", ["certificate_id"], unique=False)


def downgrade() -> None:
    op.drop_index(op.f("ix_binding_certificate_id"), table_name="binding")
    op.drop_index(op.f("ix_binding_target_id"), table_name="binding")
    op.drop_index(op.f("ix_binding_tenant_id"), table_name="binding")
    op.drop_table("binding")
    op.drop_index(op.f("ix_target_site_id"), table_name="target")
    op.drop_index(op.f("ix_target_tenant_id"), table_name="target")
    op.drop_table("target")
