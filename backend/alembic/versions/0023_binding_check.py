"""binding_check: an SSL Check per server of a shared certificate (M5 WP-4m, 2026-12-26).

FortiADC virtual servers of one certificate group present the same certificate, each on its own
address. A binding of such a group now has an address, a last measurement and a last check for
each of them. The address a binding already has moves to the virtual server that listens there,
according to the target's last device read, or to the group's only one; where the read does not
tell, it stays on the binding and works as before.

Also the push outcome ``partly_confirmed``: the new certificate was confirmed on some of the
servers and stays.

Revision ID: 0023
Revises: 0022
Create Date: 2026-12-26
"""

import ipaddress
from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB

from alembic import op

revision: str = "0023"
down_revision: str | Sequence[str] | None = "0022"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

OUTCOME = "ck_push_job_push_outcome"
OUTCOMES = (
    "already_current",
    "success",
    "success_unverified_before",
    "rolled_back",
    "rollback_failed",
    "unconfirmed",
    "failed_unchanged",
    "failed_not_rolled_back",
    "written_unconfirmed",
    "rejected",
)
NEW_OUTCOME = "partly_confirmed"
# The only service with a certificate shared like this so far (FortiADC).
SERVICE = "cert_group"
# How the read ends a list it had to cut, and the most names it lists.
CUT = "..."
USED_BY_MAX = 20


def _outcomes(values: Sequence[str]) -> None:
    op.drop_constraint(op.f(OUTCOME), "push_job", type_="check")
    listed = ", ".join(f"'{value}'" for value in values)
    op.create_check_constraint(op.f(OUTCOME), "push_job", f"outcome IN ({listed})")


def _connects_to(confirm: str) -> tuple[str, int] | None:
    """The IP and port of an SSL Check address; None when it only has a host name."""
    text = confirm.removeprefix("https://").split("/", 1)[0].rpartition("@")[2]
    host, port = text, "443"
    if text.startswith("["):
        host, _, rest = text[1:].partition("]")
        port = rest.removeprefix(":") or port
    elif text.count(":") == 1:
        host, port = text.split(":")
    try:
        return str(ipaddress.ip_address(host)), int(port)
    except ValueError:
        return None


def _listens(segment: str, where: tuple[str, int]) -> bool:
    """``segment`` is ``<ip>:<ports>``, ports and ranges as the device writes them."""
    host, _, ports = segment.rpartition(":")
    try:
        if str(ipaddress.ip_address(host.strip("[]"))) != where[0]:
            return False
        ranges = [part.partition("-") for part in ports.split()]
        return any(int(first) <= where[1] <= int(last or first) for first, _, last in ranges)
    except ValueError:
        return False


def server_of(confirm: str, scope: dict[str, Any], options: Sequence[Any]) -> str | None:
    """The virtual server ``confirm`` checks, from the options of the target's last read."""
    option = next((o for o in options if isinstance(o, dict) and o.get("scope") == scope), None)
    if option is None:
        return None
    names = option.get("used_by") or []
    if len(names) == 1:
        return str(names[0])
    where = _connects_to(confirm)
    if where is None:
        return None
    segments = str((option.get("details") or {}).get("addresses", "")).split(";")
    matching = [
        str(name)
        for name, segment in zip(names, segments, strict=False)
        if segment != CUT and _listens(segment, where)
    ]
    return matching[0] if len(matching) == 1 else None


def _move_addresses() -> None:
    bind = op.get_bind()
    rows = bind.execute(
        sa.text(
            "SELECT b.id, b.confirm, b.scope, i.data #> '{scopes,cert_group}' AS options"
            " FROM binding b JOIN target_inventory i"
            " ON i.target_id = b.target_id AND i.tenant_id = b.tenant_id"
            " WHERE b.service = :service AND b.confirm IS NOT NULL"
        ).columns(id=sa.Uuid(), confirm=sa.String(), scope=JSONB(), options=JSONB()),
        {"service": SERVICE},
    ).all()
    for row in rows:
        options = row.options if isinstance(row.options, list) else []
        server = server_of(row.confirm, row.scope, options)
        if server is None:
            continue
        bind.execute(
            sa.text(
                "INSERT INTO binding_check (binding_id, server, tenant_id, confirm,"
                " observed_fingerprint, observed_at, check_result, checked_at)"
                " SELECT id, :server, tenant_id, confirm, observed_fingerprint, observed_at,"
                " check_result, checked_at FROM binding WHERE id = :id"
            ),
            {"server": server, "id": row.id},
        )
        bind.execute(sa.text("UPDATE binding SET confirm = NULL WHERE id = :id"), {"id": row.id})


def upgrade() -> None:
    op.create_unique_constraint("uq_binding_id_tenant_id", "binding", ["id", "tenant_id"])
    op.create_table(
        "binding_check",
        sa.Column("binding_id", sa.Uuid(), nullable=False),
        sa.Column("server", sa.String(length=200), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("confirm", sa.String(length=300), nullable=True),
        sa.Column("observed_fingerprint", sa.CHAR(length=64), nullable=True),
        sa.Column("observed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("check_result", sa.String(length=64), nullable=True),
        sa.Column("checked_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "observed_fingerprint IS NULL OR observed_fingerprint ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_binding_check_observed_fingerprint_hex"),
        ),
        sa.ForeignKeyConstraint(
            ["binding_id", "tenant_id"],
            ["binding.id", "binding.tenant_id"],
            name="fk_binding_check_binding_tenant",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("binding_id", "server", name=op.f("pk_binding_check")),
    )
    op.create_index(
        op.f("ix_binding_check_tenant_id"), "binding_check", ["tenant_id"], unique=False
    )
    _outcomes([*OUTCOMES, NEW_OUTCOME])
    _move_addresses()


def downgrade() -> None:
    # The push history is not rewritten: refuse while a job has the new outcome.
    bind = op.get_bind()
    count = bind.execute(
        sa.text("SELECT count(*) FROM push_job WHERE outcome = :outcome"),
        {"outcome": NEW_OUTCOME},
    ).scalar()
    if count:
        raise RuntimeError("push_job has partly_confirmed jobs; downgrade would lose them")
    _outcomes(OUTCOMES)
    # A binding has one address again: the first server's.
    bind.execute(
        sa.text(
            "UPDATE binding b SET confirm = (SELECT c.confirm FROM binding_check c"
            " WHERE c.binding_id = b.id AND c.confirm IS NOT NULL ORDER BY c.server LIMIT 1)"
            " WHERE b.confirm IS NULL AND EXISTS (SELECT 1 FROM binding_check c"
            " WHERE c.binding_id = b.id)"
        )
    )
    op.drop_index(op.f("ix_binding_check_tenant_id"), table_name="binding_check")
    op.drop_table("binding_check")
    op.drop_constraint("uq_binding_id_tenant_id", "binding", type_="unique")
