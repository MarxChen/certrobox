"""target_inventory: the last read of what a target offers (M5 WP-2b, approved 2026-12-18).

The agent reads a device's scope options (FortiWeb server policies, SNI entries) and its
certificate objects with their references (``Connector.inventory``, W2b-a). The console keeps
the last successful read per target (W2b-c) for the binding dialog's lists and for checking,
before a removal, whether anything on the device still uses the certificate (W2b-b). Public
names only; deleted with the target.

Revision ID: 0021
Revises: 0020
Create Date: 2026-12-18
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0021"
down_revision: str | Sequence[str] | None = "0020"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "target_inventory",
        sa.Column("target_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("data", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("read_by", sa.Uuid(), nullable=True),
        sa.CheckConstraint(
            "jsonb_typeof(data) = 'object'", name=op.f("ck_target_inventory_data_object")
        ),
        sa.ForeignKeyConstraint(
            ["target_id", "tenant_id"],
            ["target.id", "target.tenant_id"],
            name="fk_target_inventory_target_tenant",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("target_id", name=op.f("pk_target_inventory")),
    )
    op.create_index(
        op.f("ix_target_inventory_tenant_id"), "target_inventory", ["tenant_id"], unique=False
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_target_inventory_tenant_id"), table_name="target_inventory")
    op.drop_table("target_inventory")
