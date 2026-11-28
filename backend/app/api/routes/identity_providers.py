"""External account sources (``tenant_idp``): list, create, configure, enable, delete.

``idp.manage`` on the source's tenant; system-level sources (tenant NULL) need platform
scope, as do the email domains (a domain decides which tenant an email signs in to). Anything
out of scope is 404. Secrets (OIDC client secret, SAML SP key) are write-only: responses only
say which are set, and the audit log records that they changed, never their values.
"""

import datetime as dt
import uuid
from typing import Annotated, Any, Literal

from cryptography import x509
from fastapi import APIRouter, HTTPException, Query, status
from pydantic import ValidationError
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, Ctx, CurrentPrincipal, conflict, forbidden, not_found, unprocessable
from app.api.routes.tenants import load_tenant
from app.api.schemas import (
    IdpCertInfo,
    IdpCreate,
    IdpDocumentStatus,
    IdpOut,
    IdpRedirectUrls,
    IdpUpdate,
)
from app.audit.auditor import ActionRecord, Auditor
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.auth.sessions import utcnow
from app.core.config import Settings
from app.core.context import RequestContext
from app.egress.errors import EgressError
from app.egress.targets import cached_document
from app.models import (
    IdpMetadataCache,
    ProviderType,
    Site,
    Tenant,
    TenantIdp,
    TenantIdpDomain,
    UserSession,
)
from app.services.system_settings import load_settings
from app.sso import documents, saml
from app.sso.config import (
    REQUIRED_SECRETS,
    OidcSecrets,
    SamlConfig,
    SamlSecrets,
    normalize_domain,
    parse_config,
    parse_mappings,
    saml_config,
)
from app.sso.flow import is_configured
from app.sso.secrets import SecretsUnavailableError, seal_secrets
from app.sso.urls import redirect_urls
from app.vault import VaultError

router = APIRouter(prefix="/api/identity-providers", tags=["identity-providers"])
P = Permission
# Settings the API manages itself (never taken from a request's ``config``).
MANAGED_CONFIG_KEYS = frozenset({"sp_cert"})


def vault_unavailable() -> HTTPException:
    return HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "vault_unavailable")


def _can_manage(principal: Principal, tenant_id: uuid.UUID | None) -> bool:
    if principal.can_platform(P.IDP_MANAGE):
        return True
    return tenant_id is not None and tenant_id in principal.tenant_wide_ids_for(P.IDP_MANAGE)


async def load_idp(
    db: AsyncSession, principal: Principal, idp_id: uuid.UUID, rec: ActionRecord | None = None
) -> TenantIdp:
    idp = await db.get(TenantIdp, idp_id)
    if idp is None or not _can_manage(principal, idp.tenant_id):
        raise not_found()
    if rec is not None:
        rec.tenant_id = idp.tenant_id
    return idp


def _cert_info(pem: str) -> IdpCertInfo:
    cert = x509.load_pem_x509_certificate(pem.encode())
    return IdpCertInfo(subject=cert.subject.rfc4514_string(), not_after=cert.not_valid_after_utc)


def _missing(idp: TenantIdp) -> list[str]:
    missing = parse_config(idp.type, idp.config).missing()
    missing += [s for s in REQUIRED_SECRETS[idp.type] if s not in idp.secrets_set]
    return missing


def _earliest_cert(config: SamlConfig) -> dt.datetime | None:
    dates = [saml.cert_not_after(c) for c in [*config.idp_certs, config.sp_cert or ""] if c]
    return min(dates) if dates else None


async def _out(db: AsyncSession, settings: Settings, idp: TenantIdp) -> IdpOut:
    tenant_name = await db.scalar(select(Tenant.name).where(Tenant.id == idp.tenant_id))
    domains = sorted(
        await db.scalars(select(TenantIdpDomain.domain).where(TenantIdpDomain.idp_id == idp.id))
    )
    urls = redirect_urls(settings, idp.type, idp.id)
    out = IdpOut(
        id=idp.id,
        tenant_id=idp.tenant_id,
        tenant_name=tenant_name,
        type=idp.type,
        name=idp.name,
        enabled=idp.enabled,
        configured=is_configured(idp),
        missing=_missing(idp),
        config=idp.config,
        secrets_set=list(idp.secrets_set),
        domains=domains,
        auto_create=idp.auto_create,
        default_role=idp.default_role,
        role_mappings=idp.role_mappings,
        require_totp=idp.require_totp,
        cert_not_after=idp.cert_not_after,
        created_at=idp.created_at,
        updated_at=idp.updated_at,
        redirect_urls=IdpRedirectUrls(**urls.__dict__),
        login_url=f"{settings.public_base_url}/api/auth/sso/{idp.id}/start",
    )
    if idp.type is ProviderType.SAML:
        config = saml_config(idp.config)
        out.sp_cert = _cert_info(config.sp_cert) if config.sp_cert else None
        out.idp_certs = [_cert_info(c) for c in config.idp_certs]
    else:
        cached = await cached_document(db, idp.id, "oidc_discovery")
        if cached is not None:
            out.discovery = IdpDocumentStatus(
                fetched_at=cached.fetched_at, expires_at=cached.expires_at
            )
    return out


@router.get("", response_model=list[IdpOut])
async def list_idps(
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    tenant_id: uuid.UUID | None = None,
    level: Annotated[Literal["system", "tenant"] | None, Query()] = None,
) -> list[IdpOut]:
    query = select(TenantIdp).where(principal.tenant_filter(P.IDP_MANAGE, TenantIdp.tenant_id))
    if not principal.can_platform(P.IDP_MANAGE):
        query = query.where(TenantIdp.tenant_id.in_(principal.tenant_wide_ids_for(P.IDP_MANAGE)))
    if tenant_id is not None:
        query = query.where(TenantIdp.tenant_id == tenant_id)
    if level == "system":
        query = query.where(TenantIdp.tenant_id.is_(None))
    elif level == "tenant":
        query = query.where(TenantIdp.tenant_id.is_not(None))
    rows = await db.scalars(query.order_by(TenantIdp.tenant_id.nulls_first(), TenantIdp.name))
    return [await _out(db, ctx.settings, idp) for idp in rows]


async def _name_taken(
    db: AsyncSession, tenant_id: uuid.UUID | None, name: str, exclude: uuid.UUID | None = None
) -> bool:
    query = select(TenantIdp.id).where(
        TenantIdp.tenant_id.is_not_distinct_from(tenant_id), TenantIdp.name == name
    )
    if exclude is not None:
        query = query.where(TenantIdp.id != exclude)
    return await db.scalar(query) is not None


def _new_sp_key(ctx: RequestContext, idp: TenantIdp) -> None:
    """Generate the SP signing key (vault) and certificate (config) of a SAML source."""
    pair = saml.generate_sp_keypair(idp.id)
    config = saml_config(idp.config)
    config.sp_cert = pair.cert_pem
    idp.config = config.model_dump(mode="json")
    try:
        seal_secrets(ctx.vault, idp, SamlSecrets(sp_private_key=pair.key_pem))
    except (SecretsUnavailableError, VaultError):
        raise vault_unavailable() from None
    idp.cert_not_after = _earliest_cert(config)


@router.post("", response_model=IdpOut, status_code=status.HTTP_201_CREATED)
async def create_idp(body: IdpCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> IdpOut:
    async with Auditor(ctx, principal).action(db, "idp.create", object_type="idp") as rec:
        rec.tenant_id = body.tenant_id
        rec.details = {"type": body.type.value, "name": body.name}
        if body.tenant_id is not None:
            await load_tenant(db, principal, body.tenant_id)
        if not _can_manage(principal, body.tenant_id):
            raise forbidden()
        if await _name_taken(db, body.tenant_id, body.name):
            raise conflict("idp_name_taken")
        idp = TenantIdp(
            tenant_id=body.tenant_id,
            type=body.type,
            name=body.name,
            config=parse_config(body.type, {}).model_dump(mode="json"),
            secrets_set=[],
            role_mappings=[],
        )
        db.add(idp)
        await db.flush()  # the id is part of the SP certificate and the vault purpose
        if body.type is ProviderType.SAML:
            _new_sp_key(ctx, idp)
            await db.flush()
        await db.refresh(idp)
        rec.object_id = idp.id
    return await _out(db, ctx.settings, idp)


@router.get("/{idp_id}", response_model=IdpOut)
async def get_idp(idp_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> IdpOut:
    return await _out(db, ctx.settings, await load_idp(db, principal, idp_id))


async def _set_domains(
    db: AsyncSession, idp: TenantIdp, domains: list[str], rec: ActionRecord
) -> None:
    try:
        wanted = sorted({normalize_domain(d) for d in domains})
    except ValueError:
        raise unprocessable("invalid_domain") from None
    # Public mail domains (system settings) can never route to one customer's source.
    public = set((await load_settings(db)).public_email_domains)
    shared = [d for d in wanted if d in public]
    if shared:
        rec.details["domains_public"] = shared
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, {"code": "idp_domain_public", "domains": shared}
        )
    owners = await db.execute(
        select(TenantIdpDomain.domain).where(
            TenantIdpDomain.domain.in_(wanted), TenantIdpDomain.idp_id != idp.id
        )
    )
    taken = sorted(d for (d,) in owners)
    if taken:
        rec.details["domains_taken"] = taken
        raise HTTPException(
            status.HTTP_409_CONFLICT, {"code": "idp_domain_taken", "domains": taken}
        )
    current = set(
        await db.scalars(select(TenantIdpDomain.domain).where(TenantIdpDomain.idp_id == idp.id))
    )
    if set(wanted) != {d.lower() for d in current}:
        rec.details.setdefault("changes", {})["domains"] = {"old": sorted(current), "new": wanted}
    await db.execute(delete(TenantIdpDomain).where(TenantIdpDomain.idp_id == idp.id))
    for domain in wanted:
        db.add(TenantIdpDomain(domain=domain, idp_id=idp.id))


async def _check_mappings(
    db: AsyncSession, idp: TenantIdp, raw: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    try:
        mappings = parse_mappings(raw)
    except ValidationError:
        raise unprocessable("invalid_role_mapping") from None
    if mappings and idp.tenant_id is None:
        # Mappings apply when accounts are created, which system-level sources never do.
        raise unprocessable("idp_system_no_auto_create")
    for mapping in mappings:
        if mapping.site_id is not None:
            site = await db.get(Site, mapping.site_id)
            if site is None or site.tenant_id != idp.tenant_id:
                raise unprocessable("site_not_in_idp_tenant")
        elif mapping.role.value == "site_admin":
            raise unprocessable("site_admin_requires_site")
    return [m.model_dump(mode="json") for m in mappings]


def _apply_config(idp: TenantIdp, body: IdpUpdate, rec: ActionRecord) -> bool:
    """Merge config changes (and SAML metadata). Returns True when the OIDC issuer changed."""
    if body.config is None and body.saml_metadata_xml is None:
        return False
    old = dict(idp.config)
    incoming = {k: v for k, v in (body.config or {}).items() if k not in MANAGED_CONFIG_KEYS}
    merged = {**old, **incoming}
    if body.saml_metadata_xml is not None:
        if idp.type is not ProviderType.SAML:
            raise unprocessable("saml_metadata_not_applicable")
        try:
            meta = saml.parse_idp_metadata(body.saml_metadata_xml)
        except ValueError:
            raise unprocessable("invalid_idp_metadata") from None
        merged |= {
            "idp_entity_id": meta.entity_id,
            "idp_sso_url": meta.sso_url,
            "idp_certs": meta.certs,
        }
    if idp.type is ProviderType.SAML and "idp_certs" in merged:
        try:
            merged["idp_certs"] = [saml.normalize_cert(c) for c in merged["idp_certs"] or []]
        except (ValueError, TypeError):
            raise unprocessable("invalid_certificate") from None
    try:
        config = parse_config(idp.type, merged)
    except ValidationError as exc:
        fields = sorted({str(e["loc"][0]) for e in exc.errors() if e.get("loc")})
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT, {"code": "invalid_config", "fields": fields}
        ) from None
    new = config.model_dump(mode="json")
    changes = {
        k: {"old": old.get(k), "new": v}
        for k, v in new.items()
        if old.get(k) != v and k not in ("idp_certs", "sp_cert")
    }
    if old.get("idp_certs") != new.get("idp_certs"):
        # Certificates are long; the count is enough for the audit trail.
        changes["idp_certs"] = {
            "old": len(old.get("idp_certs") or []),
            "new": len(new.get("idp_certs") or []),
        }
    if changes:
        rec.details.setdefault("changes", {}).update(changes)
    idp.config = new
    if isinstance(config, SamlConfig):
        idp.cert_not_after = _earliest_cert(config)
    return idp.type is ProviderType.OIDC and old.get("issuer") != new.get("issuer")


def _apply_secret(ctx: RequestContext, idp: TenantIdp, body: IdpUpdate, rec: ActionRecord) -> None:
    if body.client_secret is None:
        return
    if idp.type is not ProviderType.OIDC:
        raise unprocessable("client_secret_not_applicable")
    try:
        seal_secrets(ctx.vault, idp, OidcSecrets(client_secret=body.client_secret or None))
    except (SecretsUnavailableError, VaultError):
        raise vault_unavailable() from None
    # Names only; the value never reaches the audit log.
    rec.details["secrets_changed"] = ["client_secret"]


async def _revoke_idp_sessions(db: AsyncSession, idp_id: uuid.UUID, reason: str) -> int:
    result = await db.execute(
        update(UserSession)
        .where(UserSession.login_idp_id == idp_id, UserSession.revoked_at.is_(None))
        .values(revoked_at=utcnow(), revoked_reason=reason)
    )
    return int(result.rowcount or 0)  # type: ignore[attr-defined]


@router.patch("/{idp_id}", response_model=IdpOut)
async def update_idp(
    idp_id: uuid.UUID, body: IdpUpdate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> IdpOut:
    async with Auditor(ctx, principal).action(
        db, "idp.update", object_type="idp", object_id=idp_id
    ) as rec:
        idp = await load_idp(db, principal, idp_id, rec)
        rec.details = {"name": idp.name, "type": idp.type.value}
        changes: dict[str, Any] = {}
        if body.name is not None and body.name != idp.name:
            if await _name_taken(db, idp.tenant_id, body.name, exclude=idp.id):
                raise conflict("idp_name_taken")
            changes["name"] = {"old": idp.name, "new": body.name}
            idp.name = body.name
        if body.domains is not None:
            if not principal.can_platform(P.IDP_MANAGE):
                raise forbidden("idp_domains_platform_only")
            await _set_domains(db, idp, body.domains, rec)
        if body.role_mappings is not None:
            mappings = await _check_mappings(db, idp, body.role_mappings)
            if mappings != idp.role_mappings:
                changes["role_mappings"] = {"old": idp.role_mappings, "new": mappings}
                idp.role_mappings = mappings
        for field in ("auto_create", "default_role", "require_totp"):
            value = getattr(body, field)
            if value is not None and value != getattr(idp, field):
                changes[field] = {"old": getattr(idp, field), "new": value}
                setattr(idp, field, value)
        if idp.auto_create and idp.tenant_id is None:
            raise unprocessable("idp_system_no_auto_create")
        issuer_changed = _apply_config(idp, body, rec)
        _apply_secret(ctx, idp, body, rec)
        if issuer_changed:
            await db.execute(delete(IdpMetadataCache).where(IdpMetadataCache.idp_id == idp.id))
        if body.enabled is not None and body.enabled != idp.enabled:
            if body.enabled and not is_configured(idp):
                rec.details["missing"] = _missing(idp)
                raise HTTPException(
                    status.HTTP_422_UNPROCESSABLE_CONTENT,
                    {"code": "idp_not_configured", "fields": _missing(idp)},
                )
            changes["enabled"] = {"old": idp.enabled, "new": body.enabled}
            idp.enabled = body.enabled
            if not body.enabled:
                rec.details["sessions_revoked"] = await _revoke_idp_sessions(
                    db, idp.id, "idp_disabled"
                )
        if changes:
            rec.details.setdefault("changes", {}).update(changes)
        idp.updated_at = utcnow()
        await db.flush()
        await db.refresh(idp)
    return await _out(db, ctx.settings, idp)


@router.delete("/{idp_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_idp(idp_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> None:
    """Deleting a source removes its bindings and ends the sessions it signed in."""
    async with Auditor(ctx, principal).action(
        db, "idp.delete", object_type="idp", object_id=idp_id
    ) as rec:
        idp = await load_idp(db, principal, idp_id, rec)
        rec.details = {
            "name": idp.name,
            "type": idp.type.value,
            "sessions_revoked": await _revoke_idp_sessions(db, idp.id, "idp_deleted"),
        }
        await db.delete(idp)


@router.post("/{idp_id}/sp-key/rotate", response_model=IdpOut)
async def rotate_sp_key(idp_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> IdpOut:
    """New SP signing key and certificate; the IdP must import the new SP metadata."""
    async with Auditor(ctx, principal).action(
        db, "idp.sp_key_rotate", object_type="idp", object_id=idp_id
    ) as rec:
        idp = await load_idp(db, principal, idp_id, rec)
        if idp.type is not ProviderType.SAML:
            raise unprocessable("sp_key_not_applicable")
        _new_sp_key(ctx, idp)
        config = saml_config(idp.config)
        rec.details = {"name": idp.name, "not_after": _cert_info(config.sp_cert or "").not_after}
        idp.updated_at = utcnow()
        await db.flush()
        await db.refresh(idp)
    return await _out(db, ctx.settings, idp)


@router.post("/{idp_id}/refresh", response_model=IdpOut)
async def refresh_idp(idp_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> IdpOut:
    """OIDC: fetch the discovery document again (through the worker)."""
    async with Auditor(ctx, principal).action(
        db, "idp.refresh", object_type="idp", object_id=idp_id
    ) as rec:
        idp = await load_idp(db, principal, idp_id, rec)
        rec.details = {"name": idp.name}
        if idp.type is not ProviderType.OIDC:
            raise unprocessable("refresh_not_applicable")
        if parse_config(idp.type, idp.config).missing():
            raise unprocessable("idp_not_configured")
        try:
            await documents.discovery(db, ctx, idp, refresh=True)
        except EgressError as exc:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, exc.code) from None
    return await _out(db, ctx.settings, idp)
