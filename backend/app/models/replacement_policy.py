"""Replacement policies ("本次更換政策", M3 WP-5, 02 §5.3, 01 G-09).

Fields approved by the project owner with AUTH-WP-5 on 2026-12-07 (``docs/decisions.md``
"M3 WP-5"). A policy names the new intermediates a certificate should now be issued by, the
old ones it replaces (which make the policy apply), optionally the chain above the new
intermediate and an earliest issue date. ``tenant_id`` NULL is a platform policy, applied to
every tenant's inspections and managed by system administrators only (M3-Q07).

Certificates are stored whole (public DER, CA certificates only), so the screens can show
their subjects and validity; matching uses their SHA-256 fingerprints.
"""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    LargeBinary,
    String,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, created_at, uuid_pk

NAME_MAX = 200
DESCRIPTION_MAX = 2000
# Certificates per list (new, old, expected chain).
CERTS_MAX = 10


class ReplacementPolicy(Base):
    __tablename__ = "replacement_policy"
    __table_args__ = (
        UniqueConstraint(
            "tenant_id",
            "name",
            name="uq_replacement_policy_tenant_name",
            postgresql_nulls_not_distinct=True,
        ),
        CheckConstraint(
            f"cardinality(new_intermediates) BETWEEN 1 AND {CERTS_MAX}",
            name="new_intermediates_count",
        ),
        CheckConstraint(
            f"cardinality(old_intermediates) <= {CERTS_MAX}", name="old_intermediates_count"
        ),
        CheckConstraint(
            f"expected_chain IS NULL OR cardinality(expected_chain) BETWEEN 1 AND {CERTS_MAX}",
            name="expected_chain_count",
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    # NULL = platform policy (every tenant; system administrators only).
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("tenant.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(NAME_MAX))
    description: Mapped[str | None] = mapped_column(String(DESCRIPTION_MAX))
    enabled: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    new_intermediates: Mapped[list[bytes]] = mapped_column(ARRAY(LargeBinary))
    old_intermediates: Mapped[list[bytes]] = mapped_column(
        ARRAY(LargeBinary), server_default=text("'{}'")
    )
    # The chain above the leaf: the new intermediate first, up to the root. NULL: not checked.
    expected_chain: Mapped[list[bytes] | None] = mapped_column(ARRAY(LargeBinary))
    # The leaf's notBefore must be later than this.
    issued_after: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )
