"""cert_version.private_key_enc becomes required (M2-Q10 (a), M2 WP-2).

A new certificate must come with its private key; an update without one reuses the previous
version's key (key_reused), so every version has one. No import path exists before this
revision (WP-3), so no rows can lack a key; if any do, the upgrade fails instead of guessing.

Revision ID: 0006
Revises: 0005
Create Date: 2026-12-04
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0006"
down_revision: str | Sequence[str] | None = "0005"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.alter_column(
        "cert_version", "private_key_enc", existing_type=sa.LargeBinary(), nullable=False
    )


def downgrade() -> None:
    op.alter_column(
        "cert_version", "private_key_enc", existing_type=sa.LargeBinary(), nullable=True
    )
