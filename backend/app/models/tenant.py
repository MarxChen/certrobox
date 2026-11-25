"""Tenant (customer; the isolation boundary) and Site (datacenter / location / unit)."""

import uuid
from datetime import datetime

from sqlalchemy import ForeignKey, Integer, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, created_at, str_enum, uuid_pk
from app.models.enums import SiteKind


class Tenant(Base):
    __tablename__ = "tenant"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(200), unique=True)
    contact: Mapped[str | None] = mapped_column(Text)
    expiry_threshold_days: Mapped[int] = mapped_column(Integer, server_default=text("30"))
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
