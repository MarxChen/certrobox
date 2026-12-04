"""user_session.password_reauth_at: password re-verification for private key download (M2 WP-4).

M2-Q03 (option C): a local account without TOTP re-verifies with its login password before a
private key download. Kept apart from ``totp_verified_at`` so that a password re-verification
never satisfies the other sensitive actions, which still require TOTP.

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-04
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0007"
down_revision: str | Sequence[str] | None = "0006"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "user_session", sa.Column("password_reauth_at", sa.DateTime(timezone=True), nullable=True)
    )


def downgrade() -> None:
    op.drop_column("user_session", "password_reauth_at")
