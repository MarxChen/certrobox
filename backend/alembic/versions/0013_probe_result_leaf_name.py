"""Leaf name of an inspection result (M3 WP-6b): probe_result.leaf_name.

Approved 2026-12-07 23:16: file and version inspections have no target, so lists showed only
"uploaded file" / "library version". The worker now stores the leaf's common name (else its
first DNS or IP SAN); existing results are filled in from their stored reports.

The rule is copied from ``app.checker.certs.leaf_name`` on purpose: a migration must not change
when application code does.

Revision ID: 0013
Revises: 0012
Create Date: 2026-12-07
"""

import base64
from collections.abc import Sequence
from typing import Any

import sqlalchemy as sa
from cryptography import x509
from cryptography.x509.oid import NameOID

from alembic import op

revision: str = "0013"
down_revision: str | Sequence[str] | None = "0012"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

LEAF_NAME_MAX = 255
BATCH = 200


def _common_name(der_b64: str) -> str | None:
    try:
        cert = x509.load_der_x509_certificate(base64.b64decode(der_b64))
        attributes = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    except ValueError:
        return None
    value = attributes[0].value if attributes else None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not value:
        return None
    return value.strip() or None


def _leaf_name(report: dict[str, Any]) -> str | None:
    addresses = report.get("addresses") or []
    leaf: dict[str, Any] | None = None
    for address in addresses:
        chain = address.get("expected_chain") or []
        if chain:
            sha = chain[0].get("sha256")
            leaf = next(
                (c for c in address.get("certificates") or [] if c.get("sha256") == sha), None
            )
            if leaf is not None:
                break
    if leaf is None:
        leaf = next(
            (c for a in addresses for c in a.get("certificates") or [] if not c.get("is_ca")),
            None,
        )
    if leaf is None:
        return None
    name = _common_name(leaf.get("der_b64") or "") or next(
        iter([*(leaf.get("san_dns") or []), *(leaf.get("san_ip") or [])]), None
    )
    return name[:LEAF_NAME_MAX] if name else None


def upgrade() -> None:
    op.add_column(
        "probe_result", sa.Column("leaf_name", sa.String(length=LEAF_NAME_MAX), nullable=True)
    )
    conn = op.get_bind()
    ids = [
        row[0]
        for row in conn.execute(
            sa.text("SELECT id FROM probe_result WHERE report IS NOT NULL ORDER BY id")
        )
    ]
    for start in range(0, len(ids), BATCH):
        chunk = ids[start : start + BATCH]
        rows = conn.execute(
            sa.text("SELECT id, report FROM probe_result WHERE id = ANY(:ids)"), {"ids": chunk}
        )
        for row_id, report in rows:
            name = _leaf_name(report) if isinstance(report, dict) else None
            if name is not None:
                conn.execute(
                    sa.text("UPDATE probe_result SET leaf_name = :name WHERE id = :id"),
                    {"name": name, "id": row_id},
                )


def downgrade() -> None:
    op.drop_column("probe_result", "leaf_name")
