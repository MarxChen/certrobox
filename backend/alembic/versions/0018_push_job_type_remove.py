"""push_job.job_type gains ``remove`` (M4 WP-7, approved 2026-12-09 11:05).

Deleting a binding may also take its certificate off the device (decided 2026-12-09 10:32):
that is a job too, sharing the one-job-per-target rule, the step log and the audit records.
``job_type`` is VARCHAR + CHECK, so only the CHECK constraint changes.

Revision ID: 0018
Revises: 0017
Create Date: 2026-12-09
"""

from collections.abc import Sequence

from alembic import op

revision: str = "0018"
down_revision: str | Sequence[str] | None = "0017"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

CONSTRAINT = "ck_push_job_push_job_type"


def upgrade() -> None:
    op.drop_constraint(op.f(CONSTRAINT), "push_job", type_="check")
    op.create_check_constraint(
        op.f(CONSTRAINT), "push_job", "job_type IN ('push', 'cleanup', 'remove')"
    )


def downgrade() -> None:
    # Remove jobs cannot be expressed before 0018, and the push history is not rewritten:
    # refuse while any exist.
    count = (
        op.get_bind()
        .exec_driver_sql("SELECT count(*) FROM push_job WHERE job_type = 'remove'")
        .scalar()
    )
    if count:
        raise RuntimeError("push_job has remove jobs; downgrade below 0018 would lose them")
    op.drop_constraint(op.f(CONSTRAINT), "push_job", type_="check")
    op.create_check_constraint(op.f(CONSTRAINT), "push_job", "job_type IN ('push', 'cleanup')")
