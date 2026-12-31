"""push_job.force and automatic pin updates (M5 WP-4t, approved 2026-12-31).

* ``push_job.force``: the person pushed with "force push": the SSL Check is reported, but neither
  stops nor rolls back the push. False for every job there is.
* ``target.tls_pins_auto_at``: when a job last pinned a new management certificate by itself; the
  notification bell shows it until a person sets the pins.
* ``target.tls_pins_hold``: the management address changed since the pins were set, so what is
  there now may be another device: no automatic update until a person sets the pins.

Revision ID: 0026
Revises: 0025
Create Date: 2026-12-31
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0026"
down_revision: str | Sequence[str] | None = "0025"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "push_job",
        sa.Column("force", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )
    op.add_column("target", sa.Column("tls_pins_auto_at", sa.DateTime(timezone=True)))
    op.add_column(
        "target",
        sa.Column("tls_pins_hold", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )


def downgrade() -> None:
    op.drop_column("target", "tls_pins_hold")
    op.drop_column("target", "tls_pins_auto_at")
    op.drop_column("push_job", "force")
