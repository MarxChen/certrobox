"""The authenticated caller and the tenant / site filters every query must apply.

Scope semantics for an assignment that grants permission ``p``:

* platform assignment (tenant NULL): every tenant and site;
* tenant-wide assignment: everything in that tenant;
* site assignment: that site, plus tenant-level objects of its tenant (e.g. reading the tenant).

Routes never ``select()`` tenant-owned tables without one of these filters. Objects outside the
caller's scope are reported as 404 so their existence is not revealed.
"""

import uuid
from dataclasses import dataclass, field
from typing import Any

from sqlalchemy import ColumnElement, false, or_, true
from sqlalchemy.orm import InstrumentedAttribute

from app.auth.rbac import ROLE_PERMISSIONS, Permission
from app.models import Role, User, UserSession

Column = InstrumentedAttribute[Any]


@dataclass(frozen=True)
class Grant:
    role: Role
    tenant_id: uuid.UUID | None
    site_id: uuid.UUID | None

    @property
    def is_platform(self) -> bool:
        return self.tenant_id is None

    def allows(self, perm: Permission) -> bool:
        return perm in ROLE_PERMISSIONS[self.role]


@dataclass
class Principal:
    user: User
    session: UserSession | None
    grants: tuple[Grant, ...] = field(default_factory=tuple)

    @property
    def user_id(self) -> uuid.UUID:
        return self.user.id

    @property
    def roles(self) -> frozenset[Role]:
        return frozenset(g.role for g in self.grants)

    def _grants_for(self, perm: Permission) -> list[Grant]:
        return [g for g in self.grants if g.allows(perm)]

    def is_platform_for(self, perm: Permission) -> bool:
        return any(g.is_platform for g in self._grants_for(perm))

    def tenant_ids_for(self, perm: Permission) -> set[uuid.UUID]:
        """Tenants where ``perm`` applies to tenant-level objects (site grants included)."""
        return {g.tenant_id for g in self._grants_for(perm) if g.tenant_id is not None}

    def tenant_wide_ids_for(self, perm: Permission) -> set[uuid.UUID]:
        """Tenants where ``perm`` applies to every site."""
        return {
            g.tenant_id
            for g in self._grants_for(perm)
            if g.tenant_id is not None and g.site_id is None
        }

    def site_ids_for(self, perm: Permission) -> set[uuid.UUID]:
        return {g.site_id for g in self._grants_for(perm) if g.site_id is not None}

    def permissions(self) -> set[Permission]:
        return {p for g in self.grants for p in ROLE_PERMISSIONS[g.role]}

    # --- checks on concrete objects ----------------------------------------------------

    def can_platform(self, perm: Permission) -> bool:
        return self.is_platform_for(perm)

    def can_tenant(self, perm: Permission, tenant_id: uuid.UUID | None) -> bool:
        """``tenant_id`` None means a platform-level object (e.g. a platform account)."""
        if self.is_platform_for(perm):
            return True
        return tenant_id is not None and tenant_id in self.tenant_ids_for(perm)

    def can_site(self, perm: Permission, tenant_id: uuid.UUID, site_id: uuid.UUID) -> bool:
        if self.is_platform_for(perm):
            return True
        return tenant_id in self.tenant_wide_ids_for(perm) or site_id in self.site_ids_for(perm)

    # --- SQL filters ---------------------------------------------------------------------

    def tenant_filter(self, perm: Permission, tenant_col: Column) -> ColumnElement[bool]:
        if self.is_platform_for(perm):
            return true()
        ids = self.tenant_ids_for(perm)
        return tenant_col.in_(ids) if ids else false()

    def site_filter(
        self,
        perm: Permission,
        tenant_col: Column,
        site_col: Column,
    ) -> ColumnElement[bool]:
        if self.is_platform_for(perm):
            return true()
        tenants = self.tenant_wide_ids_for(perm)
        sites = self.site_ids_for(perm)
        clauses = []
        if tenants:
            clauses.append(tenant_col.in_(tenants))
        if sites:
            clauses.append(site_col.in_(sites))
        return or_(*clauses) if clauses else false()
