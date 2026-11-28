"""Where the worker may connect: an allowlist derived from the configured sources.

Each source type contributes its targets from its configuration and cached documents
(``TARGET_BUILDERS``). A request is refused unless its target is exactly one of them.
"""

import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Literal
from urllib.parse import urlsplit

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import IdpMetadataCache, ProviderType, TenantIdp
from app.sso.config import oidc_config

TargetKind = Literal["http", "tcp", "udp"]  # tcp: LDAP, udp: RADIUS (future)

WELL_KNOWN = "/.well-known/openid-configuration"


@dataclass(frozen=True)
class EgressTarget:
    kind: TargetKind
    host: str
    port: int
    # HTTP only.
    scheme: str | None = None
    path: str | None = None

    @classmethod
    def http(cls, url: str) -> "EgressTarget":
        parts = urlsplit(url)
        if parts.scheme not in ("https", "http") or not parts.hostname:
            raise ValueError("not an http(s) URL")
        if parts.username or parts.password or parts.fragment:
            raise ValueError("URL must not carry credentials or a fragment")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return cls("http", parts.hostname.lower(), port, parts.scheme, parts.path or "/")


def discovery_url(issuer: str) -> str:
    return issuer.rstrip("/") + WELL_KNOWN


async def cached_document(
    db: AsyncSession, idp_id: uuid.UUID, kind: str
) -> IdpMetadataCache | None:
    return await db.scalar(
        select(IdpMetadataCache).where(
            IdpMetadataCache.idp_id == idp_id, IdpMetadataCache.kind == kind
        )
    )


async def _oidc_targets(db: AsyncSession, idp: TenantIdp) -> set[EgressTarget]:
    config = oidc_config(idp.config)
    if not config.issuer:
        return set()
    targets = {EgressTarget.http(discovery_url(config.issuer))}
    cached = await cached_document(db, idp.id, "oidc_discovery")
    if cached is not None:
        for name in ("token_endpoint", "jwks_uri"):
            value = cached.document.get(name)
            if isinstance(value, str):
                try:
                    targets.add(EgressTarget.http(value))
                except ValueError:
                    continue
    return targets


TARGET_BUILDERS: dict[
    ProviderType, Callable[[AsyncSession, TenantIdp], Awaitable[set[EgressTarget]]]
] = {
    ProviderType.OIDC: _oidc_targets,
}


async def allowed_targets(db: AsyncSession, idp: TenantIdp) -> set[EgressTarget]:
    builder = TARGET_BUILDERS.get(idp.type)
    return await builder(db, idp) if builder else set()
