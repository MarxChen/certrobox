"""Tenants (customers) and their sites. Every query is filtered by the caller's scope."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Query, status
from sqlalchemy import ColumnElement, exists, func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, Ctx, CurrentPrincipal, conflict, forbidden, not_found, unprocessable
from app.api.schemas import (
    SiteCreate,
    SiteOut,
    SiteUpdate,
    TenantCreate,
    TenantOut,
    TenantUpdate,
)
from app.audit.auditor import Auditor
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.certs.expiry import default_urgent_days
from app.models import Site, Target, Tenant, User

router = APIRouter(prefix="/api", tags=["tenants"])
P = Permission


async def load_tenant(db: AsyncSession, principal: Principal, tenant_id: uuid.UUID) -> Tenant:
    """404 unless the caller may at least read the tenant."""
    tenant = await db.scalar(
        select(Tenant).where(
            Tenant.id == tenant_id, principal.tenant_filter(P.TENANT_READ, Tenant.id)
        )
    )
    if tenant is None:
        raise not_found()
    return tenant


async def load_site(db: AsyncSession, principal: Principal, site_id: uuid.UUID) -> Site:
    """404 unless the caller may at least read the site."""
    site = await db.scalar(
        select(Site).where(
            Site.id == site_id, principal.site_filter(P.SITE_READ, Site.tenant_id, Site.id)
        )
    )
    if site is None:
        raise not_found()
    return site


def _check_expiry_days(threshold_days: int, urgent_days: int) -> None:
    """The urgent band must not start before "expiring soon" (Q-27 E2; also a CHECK)."""
    if urgent_days > threshold_days:
        raise unprocessable("urgent_days_above_threshold")


def _changes(obj: object, updates: dict[str, object]) -> dict[str, dict[str, object]]:
    diff: dict[str, dict[str, object]] = {}
    for key, value in updates.items():
        old = getattr(obj, key)
        if old != value:
            diff[key] = {"old": old, "new": value}
            setattr(obj, key, value)
    return diff


# --- tenants ---------------------------------------------------------------------------


def tenant_search(principal: Principal, q: str) -> ColumnElement[bool]:
    """The tenant's name, or the name of one of its Sites the caller can read, contains ``q``
    (the list's search box and the global search, UI v2 WP-5)."""
    site_match = (
        select(Site.id)
        .where(
            Site.tenant_id == Tenant.id,
            Site.name.icontains(q, autoescape=True),
            principal.site_filter(P.SITE_READ, Site.tenant_id, Site.id),
        )
        .correlate(Tenant)
    )
    return or_(Tenant.name.icontains(q, autoescape=True), exists(site_match))


@router.get("/tenants", response_model=list[TenantOut])
async def list_tenants(
    principal: CurrentPrincipal,
    db: DB,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> list[Tenant]:
    query = select(Tenant).where(principal.tenant_filter(P.TENANT_READ, Tenant.id))
    if q and q.strip():
        query = query.where(tenant_search(principal, q.strip()))
    rows = await db.scalars(query.order_by(Tenant.name))
    return list(rows)


@router.post("/tenants", response_model=TenantOut, status_code=status.HTTP_201_CREATED)
async def create_tenant(
    body: TenantCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> Tenant:
    async with Auditor(ctx, principal).action(db, "tenant.create", object_type="tenant") as rec:
        if not principal.can_platform(P.TENANT_CREATE):
            raise forbidden()
        data = body.model_dump()
        if data["expiry_urgent_days"] is None:
            data["expiry_urgent_days"] = default_urgent_days(body.expiry_threshold_days)
        _check_expiry_days(data["expiry_threshold_days"], data["expiry_urgent_days"])
        if await db.scalar(select(Tenant.id).where(Tenant.name == body.name)):
            raise conflict("tenant_name_taken")
        tenant = Tenant(**data)
        db.add(tenant)
        await db.flush()
        rec.tenant_id = tenant.id
        rec.object_id = tenant.id
        rec.details = data
    return tenant


@router.get("/tenants/{tenant_id}", response_model=TenantOut)
async def get_tenant(tenant_id: uuid.UUID, principal: CurrentPrincipal, db: DB) -> Tenant:
    return await load_tenant(db, principal, tenant_id)


@router.patch("/tenants/{tenant_id}", response_model=TenantOut)
async def update_tenant(
    tenant_id: uuid.UUID, body: TenantUpdate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> Tenant:
    async with Auditor(ctx, principal).action(
        db, "tenant.update", object_type="tenant", object_id=tenant_id
    ) as rec:
        tenant = await load_tenant(db, principal, tenant_id)
        rec.tenant_id = tenant.id
        if not principal.can_tenant(P.TENANT_UPDATE, tenant.id):
            raise forbidden()
        updates = body.model_dump(exclude_unset=True)
        for field in ("expiry_threshold_days", "expiry_urgent_days"):
            # Both columns are NOT NULL; null means "unchanged".
            if updates.get(field, 0) is None:
                del updates[field]
        _check_expiry_days(
            updates.get("expiry_threshold_days", tenant.expiry_threshold_days),
            updates.get("expiry_urgent_days", tenant.expiry_urgent_days),
        )
        new_name = updates.get("name")
        renamed = new_name is not None and new_name != tenant.name
        if renamed and await db.scalar(select(Tenant.id).where(Tenant.name == new_name)):
            raise conflict("tenant_name_taken")
        rec.details = {"changes": _changes(tenant, updates)}
    return tenant


@router.delete("/tenants/{tenant_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_tenant(
    tenant_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> None:
    async with Auditor(ctx, principal).action(
        db, "tenant.delete", object_type="tenant", object_id=tenant_id
    ) as rec:
        tenant = await load_tenant(db, principal, tenant_id)
        rec.tenant_id = tenant.id
        if not principal.can_platform(P.TENANT_DELETE):
            raise forbidden()
        sites = await db.scalar(select(func.count()).where(Site.tenant_id == tenant.id))
        users = await db.scalar(select(func.count()).where(User.tenant_id == tenant.id))
        if sites or users:
            raise conflict("tenant_not_empty")
        rec.details = {"name": tenant.name}
        await db.delete(tenant)


# --- sites -----------------------------------------------------------------------------


@router.get("/sites", response_model=list[SiteOut])
async def list_sites(
    principal: CurrentPrincipal, db: DB, tenant_id: uuid.UUID | None = None
) -> list[Site]:
    query = select(Site).where(principal.site_filter(P.SITE_READ, Site.tenant_id, Site.id))
    if tenant_id is not None:
        query = query.where(Site.tenant_id == tenant_id)
    return list(await db.scalars(query.order_by(Site.tenant_id, Site.name)))


@router.get("/tenants/{tenant_id}/sites", response_model=list[SiteOut])
async def list_tenant_sites(
    tenant_id: uuid.UUID, principal: CurrentPrincipal, db: DB
) -> list[Site]:
    await load_tenant(db, principal, tenant_id)
    return await list_sites(principal, db, tenant_id)


@router.post(
    "/tenants/{tenant_id}/sites", response_model=SiteOut, status_code=status.HTTP_201_CREATED
)
async def create_site(
    tenant_id: uuid.UUID, body: SiteCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> Site:
    async with Auditor(ctx, principal).action(db, "site.create", object_type="site") as rec:
        tenant = await load_tenant(db, principal, tenant_id)
        rec.tenant_id = tenant.id
        if not principal.can_tenant(P.SITE_CREATE, tenant.id):
            raise forbidden()
        if await db.scalar(
            select(Site.id).where(Site.tenant_id == tenant.id, Site.name == body.name)
        ):
            raise conflict("site_name_taken")
        site = Site(tenant_id=tenant.id, **body.model_dump())
        db.add(site)
        await db.flush()
        rec.site_id = rec.object_id = site.id
        rec.details = body.model_dump()
    return site


@router.get("/sites/{site_id}", response_model=SiteOut)
async def get_site(site_id: uuid.UUID, principal: CurrentPrincipal, db: DB) -> Site:
    return await load_site(db, principal, site_id)


@router.patch("/sites/{site_id}", response_model=SiteOut)
async def update_site(
    site_id: uuid.UUID, body: SiteUpdate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> Site:
    async with Auditor(ctx, principal).action(
        db, "site.update", object_type="site", object_id=site_id
    ) as rec:
        site = await load_site(db, principal, site_id)
        rec.tenant_id, rec.site_id = site.tenant_id, site.id
        if not principal.can_site(P.SITE_UPDATE, site.tenant_id, site.id):
            raise forbidden()
        updates = body.model_dump(exclude_unset=True)
        if "name" in updates and updates["name"] != site.name:
            taken = await db.scalar(
                select(Site.id).where(
                    Site.tenant_id == site.tenant_id, Site.name == updates["name"]
                )
            )
            if taken:
                raise conflict("site_name_taken")
        rec.details = {"changes": _changes(site, updates)}
    return site


@router.delete("/sites/{site_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_site(site_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> None:
    async with Auditor(ctx, principal).action(
        db, "site.delete", object_type="site", object_id=site_id
    ) as rec:
        site = await load_site(db, principal, site_id)
        rec.tenant_id, rec.site_id = site.tenant_id, site.id
        if not principal.can_tenant(P.SITE_DELETE, site.tenant_id):
            raise forbidden()
        rec.details = {"name": site.name}
        # Push targets belong to exactly one Site (M4 WP-2a): move or delete them first.
        if await db.scalar(select(Target.id).where(Target.site_id == site.id).limit(1)):
            raise conflict("site_has_targets")
        await db.delete(site)
