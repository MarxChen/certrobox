"""binding.shared_store: where the certificate is kept (M5 WP-4p, approved 2026-12-30).

A FortiADC certificate is kept in one VDOM, or in ``global``, where every VDOM can use it. Until
now the scope decided; a binding in a VDOM may now also keep its certificate in ``global``.
False for every binding there is: they keep theirs in the place of their scope.

Revision ID: 0025
Revises: 0024
Create Date: 2026-12-30
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0025"
down_revision: str | Sequence[str] | None = "0024"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "binding",
        sa.Column("shared_store", sa.Boolean(), server_default=sa.text("false"), nullable=False),
    )


def downgrade() -> None:
    # Without the column a cleanup or removal would look for the certificate in the wrong place.
    bind = op.get_bind()
    count = bind.execute(sa.text("SELECT count(*) FROM binding WHERE shared_store")).scalar()
    if count:
        raise RuntimeError("bindings with a shared certificate exist; downgrade would lose that")
    op.drop_column("binding", "shared_store")
