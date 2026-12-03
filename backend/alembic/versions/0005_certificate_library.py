"""Certificate library (M2 WP-1): certificate, certificate_site, cert_version.

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-03
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0005"
down_revision: str | Sequence[str] | None = "0004"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def _ts(name: str, *, nullable: bool = False, now: bool = False) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        server_default=sa.func.now() if now else None,
        nullable=nullable,
    )


def upgrade() -> None:
    op.create_table(
        "certificate",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column(
            "tags",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("expiry_notify_days", sa.Integer(), nullable=True),
        sa.Column("current_version_id", sa.Uuid(), nullable=True),
        _ts("created_at", now=True),
        _ts("updated_at", now=True),
        sa.CheckConstraint(
            "expiry_notify_days IS NULL OR expiry_notify_days > 0",
            name=op.f("ck_certificate_expiry_notify_days"),
        ),
        sa.CheckConstraint("jsonb_typeof(tags) = 'array'", name=op.f("ck_certificate_tags_array")),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenant.id"],
            name=op.f("fk_certificate_tenant_id_tenant"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_certificate")),
        sa.UniqueConstraint("tenant_id", "name", name="uq_certificate_tenant_id_name"),
        sa.UniqueConstraint("id", "tenant_id", name="uq_certificate_id_tenant_id"),
    )
    op.create_index(op.f("ix_certificate_tenant_id"), "certificate", ["tenant_id"], unique=False)

    op.create_table(
        "certificate_site",
        sa.Column("certificate_id", sa.Uuid(), nullable=False),
        sa.Column("site_id", sa.Uuid(), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        _ts("created_at", now=True),
        sa.ForeignKeyConstraint(
            ["certificate_id", "tenant_id"],
            ["certificate.id", "certificate.tenant_id"],
            name="fk_certificate_site_certificate_tenant",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["site_id", "tenant_id"],
            ["site.id", "site.tenant_id"],
            name="fk_certificate_site_site_tenant",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("certificate_id", "site_id", name=op.f("pk_certificate_site")),
    )
    op.create_index(
        op.f("ix_certificate_site_site_id"), "certificate_site", ["site_id"], unique=False
    )

    op.create_table(
        "cert_version",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=False),
        sa.Column("certificate_id", sa.Uuid(), nullable=False),
        sa.Column("version_no", sa.Integer(), nullable=False),
        sa.Column("leaf_der", sa.LargeBinary(), nullable=False),
        sa.Column(
            "chain_der",
            postgresql.ARRAY(sa.LargeBinary()),
            server_default=sa.text("'{}'::bytea[]"),
            nullable=False,
        ),
        sa.Column("private_key_enc", sa.LargeBinary(), nullable=True),
        sa.Column("fingerprint_sha256", sa.CHAR(length=64), nullable=False),
        sa.Column("subject_dn", sa.Text(), nullable=False),
        sa.Column("issuer_dn", sa.Text(), nullable=False),
        sa.Column("serial_number", sa.String(length=64), nullable=False),
        _ts("not_before"),
        _ts("not_after"),
        sa.Column(
            "san",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "source",
            sa.Enum(
                "upload",
                "self_signed",
                "csr",
                name="cert_source",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("key_reused", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        _ts("created_at", now=True),
        sa.CheckConstraint("version_no >= 1", name=op.f("ck_cert_version_version_no")),
        sa.CheckConstraint(
            "fingerprint_sha256 ~ '^[0-9a-f]{64}$'", name=op.f("ck_cert_version_fingerprint_hex")
        ),
        sa.CheckConstraint(
            "serial_number ~ '^[0-9a-f]{1,64}$'", name=op.f("ck_cert_version_serial_hex")
        ),
        sa.CheckConstraint("jsonb_typeof(san) = 'array'", name=op.f("ck_cert_version_san_array")),
        sa.ForeignKeyConstraint(
            ["certificate_id", "tenant_id"],
            ["certificate.id", "certificate.tenant_id"],
            name="fk_cert_version_certificate_tenant",
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_cert_version")),
        sa.UniqueConstraint("id", "certificate_id", name="uq_cert_version_id_certificate_id"),
        sa.UniqueConstraint(
            "certificate_id", "version_no", name="uq_cert_version_certificate_id_version_no"
        ),
        sa.UniqueConstraint(
            "certificate_id",
            "fingerprint_sha256",
            name="uq_cert_version_certificate_id_fingerprint",
        ),
    )
    op.create_index(op.f("ix_cert_version_tenant_id"), "cert_version", ["tenant_id"], unique=False)
    op.create_index(
        op.f("ix_cert_version_certificate_id"), "cert_version", ["certificate_id"], unique=False
    )
    op.create_index(op.f("ix_cert_version_issuer_dn"), "cert_version", ["issuer_dn"], unique=False)
    op.create_index(op.f("ix_cert_version_not_after"), "cert_version", ["not_after"], unique=False)

    # The current version must belong to the same certificate; deferred so a certificate and
    # its first version can be created in one transaction.
    op.create_foreign_key(
        "fk_certificate_current_version",
        "certificate",
        "cert_version",
        ["current_version_id", "id"],
        ["id", "certificate_id"],
        deferrable=True,
        initially="DEFERRED",
    )


def downgrade() -> None:
    op.drop_constraint("fk_certificate_current_version", "certificate", type_="foreignkey")
    op.drop_index(op.f("ix_cert_version_not_after"), table_name="cert_version")
    op.drop_index(op.f("ix_cert_version_issuer_dn"), table_name="cert_version")
    op.drop_index(op.f("ix_cert_version_certificate_id"), table_name="cert_version")
    op.drop_index(op.f("ix_cert_version_tenant_id"), table_name="cert_version")
    op.drop_table("cert_version")
    op.drop_index(op.f("ix_certificate_site_site_id"), table_name="certificate_site")
    op.drop_table("certificate_site")
    op.drop_index(op.f("ix_certificate_tenant_id"), table_name="certificate")
    op.drop_table("certificate")
