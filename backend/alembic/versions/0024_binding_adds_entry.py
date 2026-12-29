"""binding.adds_entry: the push adds an entry of its own (M5 WP-4k, approved 2026-12-29).

A FortiADC certificate group may hold several certificates, picked by the name the client asks for
(SNI). A binding can now add another member to the group instead of replacing the certificate of
one that is there. ``adds_entry`` names the key of ``scope`` that numbers the entries
(``member``); a rollback of the first push and a removal then delete that entry only. NULL for
every binding there is: they replace.

Revision ID: 0024
Revises: 0023
Create Date: 2026-12-29
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0024"
down_revision: str | Sequence[str] | None = "0023"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("binding", sa.Column("adds_entry", sa.String(length=32), nullable=True))
    op.create_check_constraint(
        op.f("ck_binding_adds_entry_in_scope"),
        "binding",
        "adds_entry IS NULL OR (scope -> adds_entry) IS NOT NULL",
    )


def downgrade() -> None:
    # Without the column a removal would try to put back a certificate that was never there.
    bind = op.get_bind()
    count = bind.execute(
        sa.text("SELECT count(*) FROM binding WHERE adds_entry IS NOT NULL")
    ).scalar()
    if count:
        raise RuntimeError("bindings that add an entry exist; downgrade would lose that")
    op.drop_constraint(op.f("ck_binding_adds_entry_in_scope"), "binding", type_="check")
    op.drop_column("binding", "adds_entry")
