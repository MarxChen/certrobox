"""target.tls_pin_info: what each pinned management certificate is (M5 WP-2c, 2026-12-21).

The pins are SHA-256 fingerprints only. To show subject, issuer and expiry beside each pin, the
console stores them when it learns them: from the worker's fetch result and from the
certificate version a push pins (P-a, P-b). Keyed by fingerprint; never taken from the client.

Revision ID: 0022
Revises: 0021
Create Date: 2026-12-21
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0022"
down_revision: str | Sequence[str] | None = "0021"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "target",
        sa.Column(
            "tls_pin_info",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
    op.create_check_constraint(
        op.f("ck_target_tls_pin_info_object"), "target", "jsonb_typeof(tls_pin_info) = 'object'"
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_target_tls_pin_info_object"), "target", type_="check")
    op.drop_column("target", "tls_pin_info")
