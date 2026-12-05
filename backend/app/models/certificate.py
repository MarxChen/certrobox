"""Certificate library (M2): logical certificates, their Sites and their versions.

Field definitions were approved by the project owner on 2026-12-03 (M2 WP-1, see
``docs/decisions.md``). Tenant consistency is enforced by composite foreign keys: a certificate
can only be linked to Sites of its own tenant, a version always carries its certificate's
tenant, and the current version always belongs to the same certificate.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CHAR,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    PrimaryKeyConstraint,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.certs.issue import KeyAlgorithm
from app.db.base import Base, created_at, str_enum, uuid_pk
from app.models.enums import CertSource, CsrStatus

NAME_MAX = 200


class Certificate(Base):
    """A logical certificate (for example ``*.example.com``); every renewal is a new version.

    Linked to any number of Sites through ``certificate_site``; no Site means the whole tenant
    shares it.
    """

    __tablename__ = "certificate"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_certificate_tenant_id_name"),
        # Target of the composite foreign keys from certificate_site and cert_version.
        UniqueConstraint("id", "tenant_id", name="uq_certificate_id_tenant_id"),
        CheckConstraint(
            "expiry_notify_days IS NULL OR expiry_notify_days > 0", name="expiry_notify_days"
        ),
        CheckConstraint("jsonb_typeof(tags) = 'array'", name="tags_array"),
        # The current version must be one of this certificate's versions. Deferred, so a
        # certificate and its first version can be created in one transaction.
        ForeignKeyConstraint(
            ["current_version_id", "id"],
            ["cert_version.id", "cert_version.certificate_id"],
            name="fk_certificate_current_version",
            use_alter=True,
            deferrable=True,
            initially="DEFERRED",
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenant.id", ondelete="RESTRICT"), index=True
    )
    name: Mapped[str] = mapped_column(String(NAME_MAX))
    tags: Mapped[list[str]] = mapped_column(JSONB, server_default=text("'[]'::jsonb"), default=list)
    # NULL = use the tenant / Site expiry threshold.
    expiry_notify_days: Mapped[int | None] = mapped_column(Integer)
    # Chosen by the user (M2-Q11); the first version becomes current automatically.
    current_version_id: Mapped[uuid.UUID | None] = mapped_column()
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class CertificateSite(Base):
    """Links a certificate to a Site of the same tenant (M2-Q08: a certificate may have many)."""

    __tablename__ = "certificate_site"
    __table_args__ = (
        PrimaryKeyConstraint("certificate_id", "site_id"),
        ForeignKeyConstraint(
            ["certificate_id", "tenant_id"],
            ["certificate.id", "certificate.tenant_id"],
            name="fk_certificate_site_certificate_tenant",
            ondelete="CASCADE",
        ),
        # Deleting a Site only removes the link; the certificate stays.
        ForeignKeyConstraint(
            ["site_id", "tenant_id"],
            ["site.id", "site.tenant_id"],
            name="fk_certificate_site_site_tenant",
            ondelete="CASCADE",
        ),
    )

    certificate_id: Mapped[uuid.UUID] = mapped_column()
    site_id: Mapped[uuid.UUID] = mapped_column(index=True)
    tenant_id: Mapped[uuid.UUID] = mapped_column()
    created_at: Mapped[datetime] = created_at()


class CertVersion(Base):
    """One version of a certificate. Append-only: a renewal adds a version, never edits one."""

    __tablename__ = "cert_version"
    __table_args__ = (
        ForeignKeyConstraint(
            ["certificate_id", "tenant_id"],
            ["certificate.id", "certificate.tenant_id"],
            name="fk_cert_version_certificate_tenant",
            ondelete="RESTRICT",
        ),
        # Target of certificate.current_version_id.
        UniqueConstraint("id", "certificate_id", name="uq_cert_version_id_certificate_id"),
        UniqueConstraint(
            "certificate_id", "version_no", name="uq_cert_version_certificate_id_version_no"
        ),
        # Same fingerprint as any existing version of this certificate: no new version.
        UniqueConstraint(
            "certificate_id",
            "fingerprint_sha256",
            name="uq_cert_version_certificate_id_fingerprint",
        ),
        CheckConstraint("version_no >= 1", name="version_no"),
        CheckConstraint("fingerprint_sha256 ~ '^[0-9a-f]{64}$'", name="fingerprint_hex"),
        CheckConstraint("serial_number ~ '^[0-9a-f]{1,64}$'", name="serial_hex"),
        CheckConstraint("jsonb_typeof(san) = 'array'", name="san_array"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(index=True)
    certificate_id: Mapped[uuid.UUID] = mapped_column(index=True)
    version_no: Mapped[int] = mapped_column(Integer)
    leaf_der: Mapped[bytes] = mapped_column(LargeBinary)
    # Intermediates, ordered from the leaf upwards.
    chain_der: Mapped[list[bytes]] = mapped_column(
        ARRAY(LargeBinary), server_default=text("'{}'::bytea[]"), default=list
    )
    # app.vault.cert_keys blob (purpose bound to tenant and version). Required (M2-Q10 (a)):
    # a new certificate must come with its private key; an update without one reuses the
    # previous version's key (key_reused).
    private_key_enc: Mapped[bytes] = mapped_column(LargeBinary)
    # Lowercase hex.
    fingerprint_sha256: Mapped[str] = mapped_column(CHAR(64))
    subject_dn: Mapped[str] = mapped_column(Text)
    issuer_dn: Mapped[str] = mapped_column(Text, index=True)
    # Lowercase hex, no separators.
    serial_number: Mapped[str] = mapped_column(String(64))
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    # [{"type": "dns" | "ip" | ..., "value": ...}]
    san: Mapped[list[dict[str, Any]]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb"), default=list
    )
    source: Mapped[CertSource] = mapped_column(str_enum(CertSource, "cert_source"))
    key_reused: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    created_at: Mapped[datetime] = created_at()


class CsrRequest(Base):
    """A CSR generated by the platform, waiting for the CA's signed certificate (M2 WP-6).

    M2-Q12a R1: always belongs to one certificate (a new certificate without versions, or a
    renewal). At most one is pending per certificate. When the signed certificate is uploaded
    as a new version with the same public key, the key moves into that version and is cleared
    here; a cancelled CSR's key is cleared too.
    """

    __tablename__ = "csr_request"
    __table_args__ = (
        ForeignKeyConstraint(
            ["certificate_id", "tenant_id"],
            ["certificate.id", "certificate.tenant_id"],
            name="fk_csr_request_certificate_tenant",
            ondelete="CASCADE",
        ),
        # The version created from this CSR belongs to the same certificate.
        ForeignKeyConstraint(
            ["version_id", "certificate_id"],
            ["cert_version.id", "cert_version.certificate_id"],
            name="fk_csr_request_version_certificate",
            ondelete="RESTRICT",
        ),
        Index(
            "uq_csr_request_pending",
            "certificate_id",
            unique=True,
            postgresql_where=text("status = 'pending'"),
        ),
        Index("ix_csr_request_tenant_id_public_key_sha256", "tenant_id", "public_key_sha256"),
        CheckConstraint("public_key_sha256 ~ '^[0-9a-f]{64}$'", name="public_key_sha256_hex"),
        CheckConstraint("jsonb_typeof(san) = 'array'", name="san_array"),
        # Only a pending CSR holds a key; only a completed one has a version; only an open one
        # has no closing time.
        CheckConstraint(
            "(status = 'pending') = (private_key_enc IS NOT NULL)", name="key_while_pending"
        ),
        CheckConstraint(
            "(status = 'completed') = (version_id IS NOT NULL)", name="version_when_completed"
        ),
        CheckConstraint("(status = 'pending') = (closed_at IS NULL)", name="closed_unless_pending"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column()
    certificate_id: Mapped[uuid.UUID] = mapped_column(index=True)
    # Not "key_type": audit details mask every key containing the word "key" (M1d).
    algorithm: Mapped[KeyAlgorithm] = mapped_column(str_enum(KeyAlgorithm, "csr_algorithm"))
    subject_dn: Mapped[str] = mapped_column(Text)
    # [{"type": "dns" | "ip", "value": ...}] (same as cert_version.san)
    san: Mapped[list[dict[str, Any]]] = mapped_column(JSONB)
    csr_der: Mapped[bytes] = mapped_column(LargeBinary)
    # SHA-256 of the SubjectPublicKeyInfo, lowercase hex: pairs the signed certificate without
    # decrypting the key.
    public_key_sha256: Mapped[str] = mapped_column(CHAR(64))
    # app.vault.cert_keys blob (CsrKeyRef); NULL once completed or cancelled.
    private_key_enc: Mapped[bytes | None] = mapped_column(LargeBinary)
    status: Mapped[CsrStatus] = mapped_column(str_enum(CsrStatus, "csr_status"))
    version_id: Mapped[uuid.UUID | None] = mapped_column()
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = created_at()
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
