"""push_job.accept_no_rollback (M4 WP-5a, M4-Q15 decided 2026-12-08 15:14).

The person ticked "accept no rollback" when asking for the push: the agent may push to a device
that cannot bind its current certificate again although the console has no copy of it. The
automatic retry keeps the choice.

Revision ID: 0016
Revises: 0015
Create Date: 2026-12-08
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0016"
down_revision: str | Sequence[str] | None = "0015"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "push_job",
        sa.Column(
            "accept_no_rollback", sa.Boolean(), server_default=sa.text("false"), nullable=False
        ),
    )


def downgrade() -> None:
    op.drop_column("push_job", "accept_no_rollback")
