"""binding.scope and push_job.scope: a binding's scope (M5 WP-1, approved 2026-12-15).

One device may have several of the same service: a FortiGate's SSL VPN in each VDOM, a
FortiWeb's server policies. The scope tells them apart (M5-Q01: on the binding, not on the
target), so the unique key becomes (target, service, scope) (M5-Q03; JSONB compares by content).
Existing bindings get ``{}``: Proxmox VE and FortiGate management have no scope. ``push_job``
keeps the scope with its snapshot of the binding (W1-d).

Revision ID: 0020
Revises: 0019
Create Date: 2026-12-15
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0020"
down_revision: str | Sequence[str] | None = "0019"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _scope_column() -> sa.Column[dict[str, object]]:
    return sa.Column(
        "scope",
        postgresql.JSONB(astext_type=sa.Text()),
        server_default=sa.text("'{}'::jsonb"),
        nullable=False,
    )


def upgrade() -> None:
    op.add_column("binding", _scope_column())
    op.create_check_constraint(
        op.f("ck_binding_scope_object"), "binding", "jsonb_typeof(scope) = 'object'"
    )
    op.drop_constraint("uq_binding_target_id_service", "binding", type_="unique")
    op.create_unique_constraint(
        "uq_binding_target_id_service_scope", "binding", ["target_id", "service", "scope"]
    )
    op.add_column("push_job", _scope_column())


def downgrade() -> None:
    # Before 0020 a target had one binding per service: refuse while any binding has a scope
    # rather than delete bindings or merge them.
    count = (
        op.get_bind().exec_driver_sql("SELECT count(*) FROM binding WHERE scope <> '{}'").scalar()
    )
    if count:
        raise RuntimeError("binding has scoped rows; downgrade below 0020 would lose them")
    op.drop_column("push_job", "scope")
    op.drop_constraint("uq_binding_target_id_service_scope", "binding", type_="unique")
    op.create_unique_constraint("uq_binding_target_id_service", "binding", ["target_id", "service"])
    op.drop_constraint(op.f("ck_binding_scope_object"), "binding", type_="check")
    op.drop_column("binding", "scope")
