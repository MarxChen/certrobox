"""binding.check_result / checked_at and target.credential_public (M4 WP-4c, 2026-12-09).

- ``binding.check_result`` / ``checked_at``: the last SSL Check of the binding (a push's checks
  or "SSL Check now"): ``ok`` or the reason it could not measure (``app.probe`` result codes).
  ``observed_fingerprint`` / ``observed_at`` stay the last successful measurement.
- ``target.credential_public``: the credential fields that are not secret (Proxmox VE: the API
  token ID), kept in clear to show and prefill (decided 2026-12-09 10:32). Secret fields stay
  only in ``credential_enc`` (vault).

Revision ID: 0017
Revises: 0016
Create Date: 2026-12-09
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0017"
down_revision: str | Sequence[str] | None = "0016"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("binding", sa.Column("check_result", sa.String(64), nullable=True))
    op.add_column("binding", sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("target", sa.Column("credential_public", postgresql.JSONB(), nullable=True))


def downgrade() -> None:
    op.drop_column("target", "credential_public")
    op.drop_column("binding", "checked_at")
    op.drop_column("binding", "check_result")
