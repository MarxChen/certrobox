"""tenant.expiry_urgent_days: when a certificate counts as "urgent" (M2 WP-7, Q-27 E2).

The certificate list colours remaining days in two steps: "expiring soon" within the expiry
threshold (the certificate's own ``expiry_notify_days``, else the tenant's
``expiry_threshold_days``) and "urgent" within the tenant's ``expiry_urgent_days`` (default 7,
DS v1.3). Existing tenants get 7, or their threshold when that is smaller, so the CHECK holds.

Revision ID: 0009
Revises: 0008
Create Date: 2026-12-05
"""

from collections.abc import Sequence

import sqlalchemy as sa

from alembic import op

revision: str = "0009"
down_revision: str | Sequence[str] | None = "0008"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "tenant",
        sa.Column("expiry_urgent_days", sa.Integer(), server_default=sa.text("7"), nullable=False),
    )
    op.execute(
        "UPDATE tenant SET expiry_urgent_days = LEAST(expiry_urgent_days, expiry_threshold_days)"
    )
    op.create_check_constraint(
        op.f("ck_tenant_expiry_urgent_days"),
        "tenant",
        "expiry_urgent_days BETWEEN 1 AND 365 AND expiry_urgent_days <= expiry_threshold_days",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_tenant_expiry_urgent_days"), "tenant", type_="check")
    op.drop_column("tenant", "expiry_urgent_days")
