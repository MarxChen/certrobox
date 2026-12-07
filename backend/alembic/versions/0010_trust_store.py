"""Trust stores (M3 WP-1): trust_root, trust_store_version, trust_store_entry, trust_store_status.

M3-Q02 P1 (five platforms), M3-Q03 S1 (CCADB / AOSP sources, weekly update and upload) and the
fields approved with AUTH-WP-1 (M3-Q06), 2026-12-07. Platform-wide data: no tenant columns.

Revision ID: 0010
Revises: 0009
Create Date: 2026-12-07
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0010"
down_revision: str | Sequence[str] | None = "0009"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

PLATFORMS = ("microsoft", "apple", "chrome", "mozilla", "android")


def _platform() -> sa.Enum:
    return sa.Enum(
        *PLATFORMS, name="trust_platform", native_enum=False, create_constraint=True, length=32
    )


def upgrade() -> None:
    op.create_table(
        "trust_root",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("der", sa.LargeBinary(), nullable=False),
        sa.Column("subject", sa.Text(), nullable=False),
        sa.Column("issuer", sa.Text(), nullable=False),
        sa.Column("not_before", sa.DateTime(timezone=True), nullable=False),
        sa.Column("not_after", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_trust_root_sha256_hex")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_trust_root")),
        sa.UniqueConstraint("sha256", name=op.f("uq_trust_root_sha256")),
    )
    op.create_table(
        "trust_store_version",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("platform", _platform(), nullable=False),
        sa.Column(
            "source",
            sa.Enum(
                "online",
                "upload",
                name="trust_store_source",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("source_ref", sa.String(length=512), nullable=False),
        sa.Column("content_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("root_count", sa.Integer(), nullable=False),
        sa.Column("skipped_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("invalid_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.CheckConstraint(
            "content_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_trust_store_version_content_sha256_hex"),
        ),
        sa.CheckConstraint(
            "root_count > 0", name=op.f("ck_trust_store_version_root_count_positive")
        ),
        sa.CheckConstraint(
            "skipped_count >= 0 AND invalid_count >= 0",
            name=op.f("ck_trust_store_version_counts_non_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
            name=op.f("fk_trust_store_version_created_by_app_user"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_trust_store_version")),
    )
    op.create_index(
        "uq_trust_store_version_active",
        "trust_store_version",
        ["platform"],
        unique=True,
        postgresql_where=sa.text("is_active"),
    )
    op.create_index(
        "ix_trust_store_version_platform_created_at",
        "trust_store_version",
        ["platform", "created_at"],
        unique=False,
    )
    op.create_table(
        "trust_store_entry",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("version_id", sa.Uuid(), nullable=False),
        sa.Column("root_id", sa.Uuid(), nullable=False),
        sa.Column(
            "attrs",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "jsonb_typeof(attrs) = 'object'", name=op.f("ck_trust_store_entry_attrs_object")
        ),
        sa.ForeignKeyConstraint(
            ["version_id"],
            ["trust_store_version.id"],
            name=op.f("fk_trust_store_entry_version_id_trust_store_version"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["root_id"],
            ["trust_root.id"],
            name=op.f("fk_trust_store_entry_root_id_trust_root"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_trust_store_entry")),
        sa.UniqueConstraint(
            "version_id", "root_id", name="uq_trust_store_entry_version_id_root_id"
        ),
    )
    op.create_index(
        op.f("ix_trust_store_entry_root_id"), "trust_store_entry", ["root_id"], unique=False
    )
    op.create_table(
        "trust_store_status",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("platform", _platform(), nullable=False),
        sa.Column("refresh_requested_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "last_result",
            sa.Enum(
                "created",
                "unchanged",
                "failed",
                name="trust_refresh_result",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=True,
        ),
        sa.Column("last_error_code", sa.String(length=64), nullable=True),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_trust_store_status")),
        sa.UniqueConstraint("platform", name=op.f("uq_trust_store_status_platform")),
    )


def downgrade() -> None:
    op.drop_table("trust_store_status")
    op.drop_index(op.f("ix_trust_store_entry_root_id"), table_name="trust_store_entry")
    op.drop_table("trust_store_entry")
    op.drop_index("ix_trust_store_version_platform_created_at", table_name="trust_store_version")
    op.drop_index("uq_trust_store_version_active", table_name="trust_store_version")
    op.drop_table("trust_store_version")
    op.drop_table("trust_root")
