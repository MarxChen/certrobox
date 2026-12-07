"""Trust stores (M3 WP-1): versioned root certificate lists per platform.

Field definitions were approved by the project owner with AUTH-WP-1 on 2026-12-07 (M3-Q06,
``docs/decisions.md`` "M3 WP-1"). Design v5's ``trust_store`` (platform, version date, list of
root fingerprints) is split into the root certificates themselves (``trust_root``, one row per
certificate however many stores list it), the versions and their entries. Trust stores are
shared by the whole platform: no tenant column.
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
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, created_at, str_enum, uuid_pk
from app.models.enums import TrustPlatform, TrustRefreshResult, TrustStoreSource

SOURCE_REF_MAX = 512
ERROR_CODE_MAX = 64


class TrustRoot(Base):
    """One root certificate (stored once, shared by every store version that lists it)."""

    __tablename__ = "trust_root"
    __table_args__ = (CheckConstraint("sha256 ~ '^[0-9a-f]{64}$'", name="sha256_hex"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    # SHA-256 of the DER, lower-case hex.
    sha256: Mapped[str] = mapped_column(CHAR(64), unique=True)
    der: Mapped[bytes] = mapped_column(LargeBinary)
    subject: Mapped[str] = mapped_column(Text)
    issuer: Mapped[str] = mapped_column(Text)
    not_before: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    not_after: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = created_at()


class TrustStoreVersion(Base):
    """One stored content of a platform's trust store; exactly one version per platform is
    active. Versions are never deleted in M3."""

    __tablename__ = "trust_store_version"
    __table_args__ = (
        CheckConstraint("content_sha256 ~ '^[0-9a-f]{64}$'", name="content_sha256_hex"),
        CheckConstraint("root_count > 0", name="root_count_positive"),
        CheckConstraint("skipped_count >= 0 AND invalid_count >= 0", name="counts_non_negative"),
        Index(
            "uq_trust_store_version_active",
            "platform",
            unique=True,
            postgresql_where=text("is_active"),
        ),
        Index("ix_trust_store_version_platform_created_at", "platform", "created_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    platform: Mapped[TrustPlatform] = mapped_column(str_enum(TrustPlatform, "trust_platform"))
    source: Mapped[TrustStoreSource] = mapped_column(
        str_enum(TrustStoreSource, "trust_store_source")
    )
    # The download URL, or "upload"; never a file name or anything a user typed.
    source_ref: Mapped[str] = mapped_column(String(SOURCE_REF_MAX))
    # Hash of the normalised content (roots and their attributes), not of the raw file.
    content_sha256: Mapped[str] = mapped_column(CHAR(64))
    root_count: Mapped[int] = mapped_column(Integer)
    # Source rows not counted: not "Included" (skipped) or unusable (invalid).
    skipped_count: Mapped[int] = mapped_column(Integer, server_default=text("0"), default=0)
    invalid_count: Mapped[int] = mapped_column(Integer, server_default=text("0"), default=0)
    is_active: Mapped[bool] = mapped_column(Boolean, server_default=text("false"), default=False)
    # NULL for scheduled updates (the system).
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = created_at()


class TrustStoreEntry(Base):
    """A root certificate listed by a version (design v5: "根憑證指紋清單")."""

    __tablename__ = "trust_store_entry"
    __table_args__ = (
        UniqueConstraint("version_id", "root_id", name="uq_trust_store_entry_version_id_root_id"),
        CheckConstraint("jsonb_typeof(attrs) = 'object'", name="attrs_object"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    version_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("trust_store_version.id", ondelete="CASCADE")
    )
    root_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("trust_root.id", ondelete="RESTRICT"), index=True
    )
    # The source's own status and constraint columns, as published (for example "Distrust for
    # TLS After Date"); interpreted by the rule engine (M3 WP-3), not here.
    attrs: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb"), default=dict
    )


class TrustStoreStatus(Base):
    """The latest update attempt per platform (one row per platform, created on first use)."""

    __tablename__ = "trust_store_status"

    id: Mapped[uuid.UUID] = uuid_pk()
    platform: Mapped[TrustPlatform] = mapped_column(
        str_enum(TrustPlatform, "trust_platform"), unique=True
    )
    # Set when an administrator asks for an update; the update is pending while this is later
    # than last_checked_at.
    refresh_requested_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_result: Mapped[TrustRefreshResult | None] = mapped_column(
        str_enum(TrustRefreshResult, "trust_refresh_result")
    )
    # An error code (never a response body or exception text).
    last_error_code: Mapped[str | None] = mapped_column(String(ERROR_CODE_MAX))
