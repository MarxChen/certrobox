"""Tenant (customer; the isolation boundary) and Site (datacenter / location / unit)."""

import uuid
from datetime import datetime

from sqlalchemy import CheckConstraint, ForeignKey, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, created_at, str_enum, uuid_pk
from app.models.enums import SiteKind


class Tenant(Base):
    __tablename__ = "tenant"
    __table_args__ = (
        # Q-27 E2 (M2 WP-7): "urgent" never starts before "expiring soon".
        CheckConstraint(
            "expiry_urgent_days BETWEEN 1 AND 365 AND expiry_urgent_days <= expiry_threshold_days",
            name="expiry_urgent_days",
        ),
        CheckConstraint("session_idle_minutes BETWEEN 1 AND 480", name="session_idle_minutes"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200), unique=True)
    contact: Mapped[str | None] = mapped_column(Text)
    # A certificate counts as "expiring soon" within this many days (unless it has its own
    # expiry_notify_days) and as "urgent" within expiry_urgent_days (Q-27 E2).
    expiry_threshold_days: Mapped[int] = mapped_column(Integer, server_default=text("30"))
    expiry_urgent_days: Mapped[int] = mapped_column(Integer, server_default=text("7"))
    # Idle logout for this customer's accounts; NULL follows the platform default (system
    # setting session_idle_minutes). No site-level override.
    session_idle_minutes: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = created_at()


class Site(Base):
    __tablename__ = "site"
    __table_args__ = (
        UniqueConstraint("tenant_id", "name", name="uq_site_tenant_id_name"),
        # Target of the composite FK from role_assignment (site must belong to the same tenant).
        UniqueConstraint("id", "tenant_id", name="uq_site_id_tenant_id"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("tenant.id", ondelete="RESTRICT"), index=True
    )
    name: Mapped[str] = mapped_column(String(200))
    kind: Mapped[SiteKind] = mapped_column(str_enum(SiteKind, "site_kind"))
    description: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = created_at()
