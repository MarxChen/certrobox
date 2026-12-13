"""Global search (UI v2 WP-5, W5-Q1 A, approved 2026-12-14): one read-only request for the top
bar's grouped results.

Each group reuses the scope and the search condition of its own list, so the search never shows
what the list would not: certificates through ``read_filter`` and the certificate list's search
(name, subject, SAN, fingerprint, serial number), push targets through their Site
(``site_filter``) and the target list's search (name, host, IP address), tenants and Sites
through ``tenant_filter`` / ``site_filter``. The tenant and Site group is for platform accounts
only (DS GlobalSearch, W5-Q2 A). Without ``cert.read`` the certificate and target groups are
empty. Reads are not audited (M1a).
"""

import uuid
from collections.abc import Collection
from typing import Annotated

from fastapi import APIRouter, Query
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, CurrentPrincipal, unprocessable
from app.api.routes.targets import _readable as target_readable
from app.api.routes.targets import target_search
from app.api.search_schemas import (
    CertificateHits,
    OrganizationHits,
    SearchCertificate,
    SearchOrganization,
    SearchResult,
    SearchTarget,
    TargetHits,
)
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.models import Site, Target, Tenant
from app.services import cert_list

router = APIRouter(prefix="/api/search", tags=["search"])

P = Permission

# Items per group (DS GlobalSearch); "view all" opens the group's list with the same words.
GROUP_LIMIT = 5
MIN_QUERY = 2


async def _tenant_names(db: AsyncSession, ids: Collection[uuid.UUID]) -> dict[uuid.UUID, str]:
    if not ids:
        return {}
    rows = await db.execute(select(Tenant.id, Tenant.name).where(Tenant.id.in_(ids)))
    return {tenant_id: name for tenant_id, name in rows}


async def _certificates(db: AsyncSession, principal: Principal, q: str) -> CertificateHits:
    rows, total = await cert_list.page(
        db,
        principal,
        cert_list.ListFilter(q=q),
        sort=cert_list.Sort.NAME,
        limit=GROUP_LIMIT,
        offset=0,
    )
    names = await _tenant_names(db, {cert.tenant_id for cert, _, _ in rows})
    return CertificateHits(
        items=[
            SearchCertificate(
                id=cert.id,
                name=cert.name,
                tenant_id=cert.tenant_id,
                tenant_name=names.get(cert.tenant_id, ""),
                subject_dn=None if version is None else version.subject_dn,
                expiry_status=expiry.status,
                days_remaining=expiry.days_remaining,
            )
            for cert, version, expiry in rows
        ],
        total=total,
    )


async def _targets(db: AsyncSession, principal: Principal, q: str) -> TargetHits:
    where = (target_readable(principal), target_search(q))
    total = await db.scalar(select(func.count(Target.id)).where(*where)) or 0
    rows = await db.execute(
        select(Target, Site.name, Tenant.name)
        .join(Site, Site.id == Target.site_id)
        .join(Tenant, Tenant.id == Target.tenant_id)
        .where(*where)
        .order_by(Target.name, Target.id)
        .limit(GROUP_LIMIT)
    )
    return TargetHits(
        items=[
            SearchTarget(
                id=target.id,
                name=target.name,
                kind=target.kind,
                host=target.host,
                port=target.port,
                tenant_id=target.tenant_id,
                tenant_name=tenant_name,
                site_id=target.site_id,
                site_name=site_name,
            )
            for target, site_name, tenant_name in rows
        ],
        total=total,
    )


async def _organizations(db: AsyncSession, principal: Principal, q: str) -> OrganizationHits:
    """Tenants first, then Sites, by name; at most GROUP_LIMIT together."""
    tenant_where = (
        principal.tenant_filter(P.TENANT_READ, Tenant.id),
        Tenant.name.icontains(q, autoescape=True),
    )
    site_where = (
        principal.site_filter(P.SITE_READ, Site.tenant_id, Site.id),
        Site.name.icontains(q, autoescape=True),
    )
    tenant_total = await db.scalar(select(func.count(Tenant.id)).where(*tenant_where)) or 0
    site_total = await db.scalar(select(func.count(Site.id)).where(*site_where)) or 0
    tenants = list(
        await db.scalars(
            select(Tenant).where(*tenant_where).order_by(Tenant.name).limit(GROUP_LIMIT)
        )
    )
    items = [
        SearchOrganization(kind="tenant", id=t.id, name=t.name, tenant_id=t.id, tenant_name=None)
        for t in tenants
    ]
    room = GROUP_LIMIT - len(items)
    if room > 0:
        rows = await db.execute(
            select(Site, Tenant.name)
            .join(Tenant, Tenant.id == Site.tenant_id)
            .where(*site_where)
            .order_by(Site.name, Tenant.name, Site.id)
            .limit(room)
        )
        items += [
            SearchOrganization(
                kind="site", id=site.id, name=site.name, tenant_id=site.tenant_id, tenant_name=name
            )
            for site, name in rows
        ]
    return OrganizationHits(items=items, total=tenant_total + site_total)


@router.get("", response_model=SearchResult)
async def search(
    principal: CurrentPrincipal,
    db: DB,
    q: Annotated[str, Query(max_length=200)],
) -> SearchResult:
    words = q.strip()
    if len(words) < MIN_QUERY:
        raise unprocessable("query_too_short")
    return SearchResult(
        q=words,
        limit=GROUP_LIMIT,
        certificates=await _certificates(db, principal, words),
        targets=await _targets(db, principal, words),
        organizations=(
            await _organizations(db, principal, words) if principal.user.tenant_id is None else None
        ),
    )
