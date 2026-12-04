"""csr_request: CSRs waiting for the CA's signed certificate (M2 WP-6).

M2-Q12a R1 (2026-12-05): a CSR always belongs to one certificate, at most one is pending per
certificate, and its key moves into the version created from the signed certificate.

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-05
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0008"
down_revision: str | Sequence[str] | None = "0007"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_table(
        "csr_request",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("certificate_id", sa.Uuid(), nullable=False),
        sa.Column(
            "algorithm",
            sa.Enum(
                "rsa2048",
                "rsa3072",
                "rsa4096",
                "ec_p256",
                "ec_p384",
                name="csr_algorithm",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("subject_dn", sa.Text(), nullable=False),
        sa.Column("san", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("csr_der", sa.LargeBinary(), nullable=False),
        sa.Column("public_key_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("private_key_enc", sa.LargeBinary(), nullable=True),
        sa.Column(
            "status",
            sa.Enum(
                "pending",
                "completed",
                "cancelled",
                name="csr_status",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("version_id", sa.Uuid(), nullable=True),
        sa.Column("created_by", sa.Uuid(), nullable=True),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "public_key_sha256 ~ '^[0-9a-f]{64}$'",
            name=op.f("ck_csr_request_public_key_sha256_hex"),
        ),
        sa.CheckConstraint("jsonb_typeof(san) = 'array'", name=op.f("ck_csr_request_san_array")),
        sa.CheckConstraint(
            "(status = 'pending') = (private_key_enc IS NOT NULL)",
            name=op.f("ck_csr_request_key_while_pending"),
        ),
        sa.CheckConstraint(
            "(status = 'completed') = (version_id IS NOT NULL)",
            name=op.f("ck_csr_request_version_when_completed"),
        ),
        sa.CheckConstraint(
            "(status = 'pending') = (closed_at IS NULL)",
            name=op.f("ck_csr_request_closed_unless_pending"),
        ),
        sa.ForeignKeyConstraint(
            ["certificate_id", "tenant_id"],
            ["certificate.id", "certificate.tenant_id"],
            name="fk_csr_request_certificate_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["version_id", "certificate_id"],
            ["cert_version.id", "cert_version.certificate_id"],
            name="fk_csr_request_version_certificate",
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["app_user.id"],
            name=op.f("fk_csr_request_created_by_app_user"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_csr_request")),
    )
    op.create_index(
        op.f("ix_csr_request_certificate_id"), "csr_request", ["certificate_id"], unique=False
    )
    op.create_index(
        "ix_csr_request_tenant_id_public_key_sha256",
        "csr_request",
        ["tenant_id", "public_key_sha256"],
        unique=False,
    )
    op.create_index(
        "uq_csr_request_pending",
        "csr_request",
        ["certificate_id"],
        unique=True,
        postgresql_where=sa.text("status = 'pending'"),
    )


def downgrade() -> None:
    op.drop_index("uq_csr_request_pending", table_name="csr_request")
    op.drop_index("ix_csr_request_tenant_id_public_key_sha256", table_name="csr_request")
    op.drop_index(op.f("ix_csr_request_certificate_id"), table_name="csr_request")
    op.drop_table("csr_request")
