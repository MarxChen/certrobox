"""Which certificates a caller may read or change (M2-Q02 and M2-Q08 C-1, decided 2026-12-04).

A certificate belongs to one tenant and to any number of that tenant's Sites; none means the
whole tenant shares it. For a permission ``p``:

* platform scope: every certificate;
* tenant-wide scope: every certificate of that tenant;
* Site scope: **read** certificates linked to at least one of the caller's Sites, plus the
  tenant's shared certificates; **change** (write, private key download) only certificates whose
  Sites are *all* within the caller's Sites (rule A). Shared certificates can only be changed
  with tenant-wide scope, so a Site administrator cannot create one either.

Callers answer 404 for certificates outside the read filter (as if they did not exist) and 403
for certificates they can read but not change.
"""

import uuid
from collections.abc import Collection

from sqlalchemy import ColumnElement, and_, exists, false, or_, select, true

from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.models import Certificate, CertificateSite


def _has_site_in(site_ids: Collection[uuid.UUID]) -> ColumnElement[bool]:
    return exists(
        select(CertificateSite.certificate_id).where(
            CertificateSite.certificate_id == Certificate.id,
            CertificateSite.site_id.in_(site_ids),
        )
    )


def _shared() -> ColumnElement[bool]:
    return ~exists(
        select(CertificateSite.certificate_id).where(
            CertificateSite.certificate_id == Certificate.id
        )
    )


def read_filter(
    principal: Principal, perm: Permission = Permission.CERT_READ
) -> ColumnElement[bool]:
    """SQL condition on ``Certificate`` for the certificates ``perm`` lets the caller see."""
    if principal.is_platform_for(perm):
        return true()
    tenant_wide = principal.tenant_wide_ids_for(perm)
    sites = principal.site_ids_for(perm)
    clauses: list[ColumnElement[bool]] = []
    if tenant_wide:
        clauses.append(Certificate.tenant_id.in_(tenant_wide))
    if sites:
        clauses.append(_has_site_in(sites))
        # Tenants of the caller's Site assignments (tenant-wide ones are already covered).
        site_tenants = principal.tenant_ids_for(perm) - tenant_wide
        if site_tenants:
            clauses.append(and_(Certificate.tenant_id.in_(site_tenants), _shared()))
    return or_(*clauses) if clauses else false()


def can_change(
    principal: Principal,
    perm: Permission,
    tenant_id: uuid.UUID,
    site_ids: Collection[uuid.UUID],
) -> bool:
    """Whether ``perm`` covers a certificate of ``tenant_id`` linked to exactly ``site_ids``.

    ``site_ids`` must already be known to belong to ``tenant_id`` (they come from the
    certificate's links, or were checked against the tenant's Sites).
    """
    if principal.is_platform_for(perm) or tenant_id in principal.tenant_wide_ids_for(perm):
        return True
    return bool(site_ids) and set(site_ids) <= principal.site_ids_for(perm)
