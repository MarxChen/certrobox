"""Cached OIDC documents on the API side: served from ``idp_metadata_cache`` while fresh,
fetched through the worker (``app.egress``) otherwise. A JWKS refetch forced by an unknown key
ID happens at most once a minute per source."""

import datetime as dt
from typing import Any

from sqlalchemy.ext.asyncio import AsyncSession

from app.core.context import RequestContext
from app.egress.jobs import PURPOSE_DISCOVERY, PURPOSE_JWKS
from app.egress.targets import cached_document
from app.models import TenantIdp

FORCED_REFRESH_INTERVAL = dt.timedelta(seconds=60)


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


async def discovery(
    db: AsyncSession, ctx: RequestContext, idp: TenantIdp, *, refresh: bool = False
) -> dict[str, Any]:
    cached = await cached_document(db, idp.id, "oidc_discovery")
    if cached is not None and not refresh and cached.expires_at > _now():
        return cached.document
    result = await ctx.egress.call({"idp_id": str(idp.id), "purpose": PURPOSE_DISCOVERY})
    document: dict[str, Any] = result["document"]
    return document


async def jwks(
    db: AsyncSession, ctx: RequestContext, idp: TenantIdp, *, unknown_key: bool = False
) -> dict[str, Any] | None:
    """The JWKS; with ``unknown_key`` a refetch (None when one was forced less than a minute
    ago, so a token with a bogus key ID cannot make every login hit the provider)."""
    cached = await cached_document(db, idp.id, "jwks")
    now = _now()
    if cached is not None and not unknown_key and cached.expires_at > now:
        return cached.document
    if (
        unknown_key
        and cached is not None
        and cached.last_forced_at is not None
        and now - cached.last_forced_at < FORCED_REFRESH_INTERVAL
    ):
        return None
    params = {"forced": "1"} if unknown_key else {}
    result = await ctx.egress.call(
        {"idp_id": str(idp.id), "purpose": PURPOSE_JWKS, "params": params}
    )
    document: dict[str, Any] = result["document"]
    return document
