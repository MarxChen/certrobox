"""tenant.session_idle_minutes: per-customer idle logout (approved 2026-12-10 15:17).

Sessions end after this many idle minutes. NULL (the default, and every existing tenant)
follows the platform default, the system setting ``session_idle_minutes`` (30 unless changed).
Platform accounts (no tenant) always follow the platform default. Sites have no override.

Revision ID: 0019
Revises: 0018
Create Date: 2026-12-11
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0019"
down_revision: str | Sequence[str] | None = "0018"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("tenant", sa.Column("session_idle_minutes", sa.Integer(), nullable=True))
    op.create_check_constraint(
        op.f("ck_tenant_session_idle_minutes"),
        "tenant",
        "session_idle_minutes BETWEEN 1 AND 480",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_tenant_session_idle_minutes"), "tenant", type_="check")
    op.drop_column("tenant", "session_idle_minutes")
