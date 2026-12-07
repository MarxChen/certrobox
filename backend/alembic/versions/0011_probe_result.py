"""Inspection results (M3 WP-4): probe_result.

Fields approved with AUTH-WP-4 (M3-Q06, M3-Q15), 2026-12-07. One row per inspected target, file
or library version; ``tenant_id`` NULL is a platform-level inspection. Deleting a Site or a
tenant deletes its results; the audit log keeps the record of every inspection.

Revision ID: 0011
Revises: 0010
Create Date: 2026-12-07
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0011"
down_revision: str | Sequence[str] | None = "0010"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=32)


def upgrade() -> None:
    op.create_table(
        "probe_result",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=True),
        sa.Column("site_id", sa.Uuid(), nullable=True),
        sa.Column("batch_id", sa.Uuid(), nullable=True),
        sa.Column("kind", _enum("inspection_kind", "online", "file", "version"), nullable=False),
        sa.Column("target", sa.String(length=300), nullable=True),
        sa.Column("certificate_id", sa.Uuid(), nullable=True),
        sa.Column("version_id", sa.Uuid(), nullable=True),
        sa.Column("input_der", postgresql.ARRAY(sa.LargeBinary()), nullable=True),
        sa.Column("key_pair_result", _enum("key_pair_result", "match", "mismatch"), nullable=True),
        sa.Column(
            "status",
            _enum("inspection_status", "queued", "running", "done", "failed"),
            nullable=False,
        ),
        sa.Column("verdict", _enum("inspection_verdict", "ok", "warning", "error"), nullable=True),
        sa.Column("error_code", sa.String(length=64), nullable=True),
        sa.Column("report", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "(kind = 'file') = (input_der IS NOT NULL)",
            name=op.f("ck_probe_result_input_only_for_file"),
        ),
        sa.CheckConstraint(
            "(kind = 'online') = (target IS NOT NULL)",
            name=op.f("ck_probe_result_target_only_for_online"),
        ),
        sa.CheckConstraint(
            "(kind = 'version') = (version_id IS NOT NULL AND certificate_id IS NOT NULL)",
            name=op.f("ck_probe_result_version_only_for_version"),
        ),
        sa.CheckConstraint(
            "(status = 'done') = (report IS NOT NULL AND verdict IS NOT NULL)",
            name=op.f("ck_probe_result_done_has_report"),
        ),
        sa.CheckConstraint(
            "(status = 'failed') = (error_code IS NOT NULL)",
            name=op.f("ck_probe_result_failed_has_code"),
        ),
        sa.CheckConstraint(
            "report IS NULL OR jsonb_typeof(report) = 'object'",
            name=op.f("ck_probe_result_report_object"),
        ),
        sa.CheckConstraint(
            "site_id IS NULL OR tenant_id IS NOT NULL",
            name=op.f("ck_probe_result_site_needs_tenant"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
            name=op.f("fk_probe_result_created_by_app_user"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["site_id", "tenant_id"],
            ["site.id", "site.tenant_id"],
            name="fk_probe_result_site_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenant.id"],
            name=op.f("fk_probe_result_tenant_id_tenant"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_probe_result")),
    )
    op.create_index(op.f("ix_probe_result_batch_id"), "probe_result", ["batch_id"], unique=False)
    op.create_index(op.f("ix_probe_result_site_id"), "probe_result", ["site_id"], unique=False)
    op.create_index(
        "ix_probe_result_status_created_at", "probe_result", ["status", "created_at"], unique=False
    )
    op.create_index(
        "ix_probe_result_tenant_id_created_at",
        "probe_result",
        ["tenant_id", sa.literal_column("created_at DESC")],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index("ix_probe_result_tenant_id_created_at", table_name="probe_result")
    op.drop_index("ix_probe_result_status_created_at", table_name="probe_result")
    op.drop_index(op.f("ix_probe_result_site_id"), table_name="probe_result")
    op.drop_index(op.f("ix_probe_result_batch_id"), table_name="probe_result")
    op.drop_table("probe_result")
