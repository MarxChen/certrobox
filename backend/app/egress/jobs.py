"""Worker side of outbound requests: one handler per (source type, purpose).

The request names a source and a purpose; the handler derives the URL from that source's
stored configuration and cached discovery document, so the API can never make the worker
connect to an arbitrary address. Secrets (the OIDC client secret) are read from the vault here
and never travel over the queue; only the ID Token goes back (access / refresh tokens are
dropped).

Chain completion (M2 WP-5) works the same way on the general queue: the API sends a certificate
version id, the worker reads that version's stored chain and follows AIA from its top
(``app.egress.aia``). TLS probes (M3 WP-2) too: the API sends the target text, the worker
parses it and connects through ``app.probe`` with the same address guard.
"""

import datetime as dt
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from typing import Any

from cryptography import x509
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.core.config import Settings
from app.egress import aia, http
from app.egress.errors import EGRESS_IDP_ERROR, EGRESS_NOT_ALLOWED, EgressError
from app.egress.guard import Resolver, system_resolver
from app.egress.targets import allowed_targets, cached_document, discovery_url
from app.models import CertVersion, IdpMetadataCache, ProviderType, TenantIdp
from app.probe import parse_target, probe
from app.probe.target import TARGET_MAX
from app.sso.config import OidcSecrets, oidc_config
from app.sso.oidc import OidcError, check_discovery
from app.sso.secrets import SecretsUnavailableError, open_secrets
from app.vault import Vault, VaultError

PURPOSE_DISCOVERY = "oidc_discovery"
PURPOSE_JWKS = "oidc_jwks"
PURPOSE_TOKEN = "oidc_token"  # noqa: S105 - a purpose name

# Code exchange failures that say "this login is not valid" rather than "IdP is down".
TOKEN_REJECTED = "oidc_token_rejected"  # noqa: S105 - an audit code


class EgressRequest(BaseModel):
    """What the API sends over the queue: never a URL, never a secret."""

    idp_id: uuid.UUID
    purpose: str = Field(max_length=32)
    params: dict[str, str] = Field(default_factory=dict)


@dataclass(frozen=True)
class EgressDeps:
    sessionmaker: async_sessionmaker[AsyncSession]
    vault: Vault | None
    settings: Settings
    resolver: Resolver = system_resolver


async def _store(
    db: AsyncSession, idp_id: uuid.UUID, kind: str, document: dict[str, Any], ttl: int, forced: bool
) -> None:
    now = dt.datetime.now(dt.UTC)
    values: dict[str, Any] = {
        "idp_id": idp_id,
        "kind": kind,
        "document": document,
        "fetched_at": now,
        "expires_at": now + dt.timedelta(seconds=ttl),
    }
    if forced:
        values["last_forced_at"] = now
    stmt = insert(IdpMetadataCache).values(**values)
    update = {k: stmt.excluded[k] for k in values if k not in ("idp_id", "kind")}
    await db.execute(stmt.on_conflict_do_update(index_elements=["idp_id", "kind"], set_=update))
    await db.commit()


async def _get_json(
    deps: EgressDeps, db: AsyncSession, idp: TenantIdp, url: str
) -> tuple[dict[str, Any], int]:
    result = await http.request(
        "GET",
        url,
        settings=deps.settings,
        resolver=deps.resolver,
        allowed=await allowed_targets(db, idp),
    )
    if result.status != 200:
        raise EgressError(EGRESS_IDP_ERROR)
    document = result.json()
    if not isinstance(document, dict):
        raise EgressError(EGRESS_IDP_ERROR)
    return document, http.cache_ttl(result.headers)


async def _discovery(
    deps: EgressDeps, db: AsyncSession, idp: TenantIdp, req: EgressRequest
) -> dict[str, Any]:
    config = oidc_config(idp.config)
    if not config.issuer:
        raise EgressError(EGRESS_NOT_ALLOWED)
    document, ttl = await _get_json(deps, db, idp, discovery_url(config.issuer))
    try:
        check_discovery(document, config, deps.settings.sso_allow_insecure_http)
    except OidcError as exc:
        raise EgressError(exc.reason) from None
    await _store(db, idp.id, "oidc_discovery", document, ttl, forced=False)
    return {"document": document}


async def _discovery_doc(db: AsyncSession, idp: TenantIdp) -> dict[str, Any]:
    cached = await cached_document(db, idp.id, "oidc_discovery")
    if cached is None:
        raise EgressError(EGRESS_NOT_ALLOWED)
    return cached.document


async def _jwks(
    deps: EgressDeps, db: AsyncSession, idp: TenantIdp, req: EgressRequest
) -> dict[str, Any]:
    url = (await _discovery_doc(db, idp)).get("jwks_uri")
    if not isinstance(url, str):
        raise EgressError(EGRESS_NOT_ALLOWED)
    document, ttl = await _get_json(deps, db, idp, url)
    if not isinstance(document.get("keys"), list):
        raise EgressError(EGRESS_IDP_ERROR)
    await _store(db, idp.id, "jwks", document, ttl, forced=req.params.get("forced") == "1")
    return {"document": document}


async def _token(
    deps: EgressDeps, db: AsyncSession, idp: TenantIdp, req: EgressRequest
) -> dict[str, Any]:
    config = oidc_config(idp.config)
    discovery = await _discovery_doc(db, idp)
    url = discovery.get("token_endpoint")
    if not isinstance(url, str) or not config.client_id:
        raise EgressError(EGRESS_NOT_ALLOWED)
    try:
        secrets = open_secrets(deps.vault, idp)
    except (SecretsUnavailableError, VaultError):
        raise EgressError(EGRESS_IDP_ERROR) from None
    secret = secrets.client_secret if isinstance(secrets, OidcSecrets) else None
    if not secret:
        raise EgressError(EGRESS_NOT_ALLOWED)
    form = {
        "grant_type": "authorization_code",
        "code": req.params.get("code", ""),
        "redirect_uri": req.params.get("redirect_uri", ""),
        "code_verifier": req.params.get("code_verifier", ""),
    }
    auth: tuple[str, str] | None = None
    if config.token_auth_method == "client_secret_post":  # noqa: S105 - a method name
        form |= {"client_id": config.client_id, "client_secret": secret}
    else:
        auth = (config.client_id, secret)
    result = await http.request(
        "POST",
        url,
        settings=deps.settings,
        resolver=deps.resolver,
        allowed=await allowed_targets(db, idp),
        data=form,
        auth=auth,
    )
    if 400 <= result.status < 500:
        raise EgressError(TOKEN_REJECTED)
    if result.status != 200:
        raise EgressError(EGRESS_IDP_ERROR)
    body = result.json()
    id_token = body.get("id_token") if isinstance(body, dict) else None
    if not isinstance(id_token, str) or not id_token:
        raise EgressError(EGRESS_IDP_ERROR)
    return {"id_token": id_token}


Handler = Callable[[EgressDeps, AsyncSession, TenantIdp, EgressRequest], Awaitable[dict[str, Any]]]
HANDLERS: dict[tuple[ProviderType, str], Handler] = {
    (ProviderType.OIDC, PURPOSE_DISCOVERY): _discovery,
    (ProviderType.OIDC, PURPOSE_JWKS): _jwks,
    (ProviderType.OIDC, PURPOSE_TOKEN): _token,
}


class AiaFetchRequest(BaseModel):
    """Chain completion (M2 WP-5): the API sends a version id, never a URL."""

    model_config = ConfigDict(extra="forbid")

    version_id: uuid.UUID


async def run_aia_fetch(deps: EgressDeps, payload: dict[str, Any]) -> dict[str, Any]:
    """Follow AIA upwards from the top of a version's stored chain. Reads, never writes, the
    database, and holds no session while connecting out. Raises EgressError(code)."""
    try:
        req = AiaFetchRequest.model_validate(payload)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    async with deps.sessionmaker() as db:
        version = await db.get(CertVersion, req.version_id)
        if version is None:
            raise EgressError(EGRESS_NOT_ALLOWED)
        top = version.chain_der[-1] if version.chain_der else version.leaf_der
    start = x509.load_der_x509_certificate(top)
    result = await aia.fetch_issuers(start, settings=deps.settings, resolver=deps.resolver)
    return result.to_payload()


class ProbeRequest(BaseModel):
    """TLS probe (M3 WP-2): the text of one target. The API checks who may probe what (WP-4);
    the worker parses it again and applies the address guard to every address."""

    model_config = ConfigDict(extra="forbid")

    target: str = Field(max_length=TARGET_MAX)


async def run_probe(deps: EgressDeps, payload: dict[str, Any]) -> dict[str, Any]:
    """Probe one target; returns ``ProbeResult`` as JSON. No database access."""
    try:
        req = ProbeRequest.model_validate(payload)
        target = parse_target(req.target)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    result = await probe(
        target,
        resolver=deps.resolver,
        blocked=lambda ip: aia.address_blocked(ip, deps.settings),
        connect_timeout=deps.settings.egress_timeout_seconds,
    )
    return result.to_payload()


async def run_request(deps: EgressDeps, payload: dict[str, Any]) -> dict[str, Any]:
    """Execute one request from the queue. Raises EgressError(code)."""
    try:
        req = EgressRequest.model_validate(payload)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    async with deps.sessionmaker() as db:
        idp = await db.get(TenantIdp, req.idp_id)
        if idp is None:
            raise EgressError(EGRESS_NOT_ALLOWED)
        handler = HANDLERS.get((idp.type, req.purpose))
        if handler is None:
            raise EgressError(EGRESS_NOT_ALLOWED)
        return await handler(deps, db, idp, req)
