"""Push jobs (M4 WP-2b): push_job, push_job_step.

Fields approved with AUTH-WP-2 (M4-Q03), 2026-12-08; ``job_type`` (push / cleanup) decided
2026-12-08 13:39 for the delayed cleanup (M4-Q09). One queued or running job per target. Jobs
keep a snapshot of the target and have no foreign key to it or to the binding.

Revision ID: 0015
Revises: 0014
Create Date: 2026-12-08
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0015"
down_revision: str | Sequence[str] | None = "0014"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Copied on purpose: a migration must not change when application code does.
OUTCOMES = (
    "already_current",
    "success",
    "success_unverified_before",
    "rolled_back",
    "rollback_failed",
    "unconfirmed",
    "failed_unchanged",
    "failed_not_rolled_back",
    "written_unconfirmed",
    "rejected",
)


def _enum(name: str, *values: str) -> sa.Enum:
    return sa.Enum(*values, name=name, native_enum=False, create_constraint=True, length=32)


def upgrade() -> None:
    op.create_table(
        "push_job",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column(
            "job_type",
            _enum("push_job_type", "push", "cleanup"),
            server_default="push",
            nullable=False,
        ),
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("binding_id", sa.Uuid(), nullable=False),
        sa.Column("target_name", sa.String(length=200), nullable=False),
        sa.Column("target_kind", sa.String(length=32), nullable=False),
        sa.Column("service", sa.String(length=32), nullable=False),
        sa.Column("certificate_id", sa.Uuid(), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("status", _enum("push_status", "queued", "running", "done"), nullable=False),
        sa.Column("outcome", _enum("push_outcome", *OUTCOMES), nullable=True),
        sa.Column("code", sa.String(length=64), nullable=True),
        sa.Column("trigger", _enum("push_trigger", "manual", "retry", "schedule"), nullable=False),
        sa.Column("requested_by", sa.Uuid(), nullable=True),
        sa.Column("retry_of", sa.Uuid(), nullable=True),
        sa.Column("attempt", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("trace_id", sa.String(length=64), nullable=True),
        sa.Column("pre_fingerprint", sa.CHAR(length=64), nullable=True),
        sa.Column("post_fingerprint", sa.CHAR(length=64), nullable=True),
        sa.Column("result", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("next_retry_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint("attempt >= 1", name=op.f("ck_push_job_attempt")),
        sa.CheckConstraint(
            "(status = 'done') = (outcome IS NOT NULL)",
            name=op.f("ck_push_job_outcome_when_done"),
        ),
        sa.CheckConstraint(
            "pre_fingerprint IS NULL OR pre_fingerprint ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_push_job_pre_fingerprint_hex"),
        ),
        sa.CheckConstraint(
            "post_fingerprint IS NULL OR post_fingerprint ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_push_job_post_fingerprint_hex"),
        ),
        sa.ForeignKeyConstraint(
            ["certificate_id", "tenant_id"],
            ["certificate.id", "certificate.tenant_id"],
            name="fk_push_job_certificate_tenant",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["version_id", "certificate_id"],
            ["cert_version.id", "cert_version.certificate_id"],
            name="fk_push_job_version_certificate",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_push_job")),
    )
    op.create_index(op.f("ix_push_job_tenant_id"), "push_job", ["tenant_id"], unique=False)
    op.create_index(op.f("ix_push_job_site_id"), "push_job", ["site_id"], unique=False)
    op.create_index(op.f("ix_push_job_target_id"), "push_job", ["target_id"], unique=False)
    op.create_index(
        op.f("ix_push_job_certificate_id"), "push_job", ["certificate_id"], unique=False
    )
    op.create_index(
        "ix_push_job_binding_id_created_at",
        "push_job",
        ["binding_id", "created_at"],
        unique=False,
    )
    op.create_index(
        "ix_push_job_next_retry_at",
        "push_job",
        ["next_retry_at"],
        unique=False,
        postgresql_where=sa.text("next_retry_at IS NOT NULL"),
    )
    op.create_index(
        "uq_push_job_target_active",
        "push_job",
        ["target_id"],
        unique=True,
        postgresql_where=sa.text("status IN ('queued', 'running')"),
    )

    op.create_table(
        "push_job_step",
        sa.Column("job_id", sa.Uuid(), nullable=False),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("step", sa.String(length=32), nullable=False),
        sa.Column("started_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("ok", sa.Boolean(), nullable=False),
        sa.Column("code", sa.String(length=64), nullable=True),
        sa.Column("detail", sa.String(length=200), nullable=True),
        sa.ForeignKeyConstraint(
            ["job_id"],
            ["push_job.id"],
            name=op.f("fk_push_job_step_job_id_push_job"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("job_id", "seq", name=op.f("pk_push_job_step")),
    )


def downgrade() -> None:
    op.drop_table("push_job_step")
    op.drop_index("uq_push_job_target_active", table_name="push_job")
    op.drop_index("ix_push_job_next_retry_at", table_name="push_job")
    op.drop_index("ix_push_job_binding_id_created_at", table_name="push_job")
    op.drop_index(op.f("ix_push_job_certificate_id"), table_name="push_job")
    op.drop_index(op.f("ix_push_job_target_id"), table_name="push_job")
    op.drop_index(op.f("ix_push_job_site_id"), table_name="push_job")
    op.drop_index(op.f("ix_push_job_tenant_id"), table_name="push_job")
    op.drop_table("push_job")
