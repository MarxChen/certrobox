"""Replacement policies (M3 WP-5): replacement_policy.

Fields approved with AUTH-WP-5 (M3-Q07, M3-Q20), 2026-12-07. ``tenant_id`` NULL is a platform
policy; names are unique per level. Certificates are public CA certificates (DER).

Revision ID: 0012
Revises: 0011
Create Date: 2026-12-07
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0012"
down_revision: str | Sequence[str] | None = "0011"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "replacement_policy",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.String(length=2000), nullable=True),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("new_intermediates", postgresql.ARRAY(sa.LargeBinary()), nullable=False),
        sa.Column(
            "old_intermediates",
            postgresql.ARRAY(sa.LargeBinary()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("expected_chain", postgresql.ARRAY(sa.LargeBinary()), nullable=True),
        sa.Column("issued_after", sa.DateTime(timezone=True), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "cardinality(new_intermediates) BETWEEN 1 AND 10",
            name=op.f("ck_replacement_policy_new_intermediates_count"),
        ),
        sa.CheckConstraint(
            "cardinality(old_intermediates) <= 10",
            name=op.f("ck_replacement_policy_old_intermediates_count"),
        ),
        sa.CheckConstraint(
            "expected_chain IS NULL OR cardinality(expected_chain) BETWEEN 1 AND 10",
            name=op.f("ck_replacement_policy_expected_chain_count"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
            name=op.f("fk_replacement_policy_created_by_app_user"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenant.id"],
            name=op.f("fk_replacement_policy_tenant_id_tenant"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_replacement_policy")),
        sa.UniqueConstraint(
            "tenant_id",
            "name",
            name="uq_replacement_policy_tenant_name",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(
        op.f("ix_replacement_policy_tenant_id"),
        "replacement_policy",
        ["tenant_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_replacement_policy_tenant_id"), table_name="replacement_policy")
    op.drop_table("replacement_policy")
