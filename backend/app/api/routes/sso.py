"""Public SSO endpoints: login-page options and identifier discovery, the SSO round trip
(start, SAML ACS, OIDC callback, completion) and the SP metadata. See ``app.sso.flow``."""

import uuid
from typing import Annotated
from urllib.parse import parse_qs, quote

from fastapi import APIRouter, HTTPException, Query, Request, Response, status
from fastapi.responses import RedirectResponse

from app.api.deps import DB, Ctx, not_found
from app.api.routes.auth import LOGIN_FAILED
from app.api.schemas import (
    AuthOptions,
    DiscoverRequest,
    DiscoverResponse,
    IdpChoice,
    LoginResponse,
    SsoCompleteRequest,
)
from app.audit.auditor import Auditor
from app.auth.cookies import SSO_COOKIE
from app.auth.login_flow import LoginFailedError
from app.egress.errors import VISIBLE_CODES
from app.models import AuditResult, ProviderType, TenantIdp
from app.sso import discovery, flow, saml
from app.sso.config import saml_config
from app.sso.secrets import SecretsUnavailableError, open_secrets
from app.sso.urls import login_url
from app.vault import VaultError

router = APIRouter(prefix="/api/auth", tags=["sso"])

MAX_ACS_BODY = 1024 * 1024
LOGIN_PATH = "/login"
COMPLETE_PATH = "/login/sso"


@router.get("/options", response_model=AuthOptions)
async def options(db: DB) -> AuthOptions:
    return AuthOptions(sso_enabled=await discovery.sso_enabled(db))


@router.post("/discover", response_model=DiscoverResponse)
async def discover(body: DiscoverRequest, db: DB, ctx: Ctx) -> DiscoverResponse:
    """Which method an identifier leads to. Rate limited per source IP; not audited, except
    once per window when the limit is exceeded. Never counts towards an account lockout."""
    bucket = f"discover:{ctx.client_ip}"
    decision = await discovery.hit(db, bucket, ctx.settings.discover_rate_per_minute)
    if not decision.allowed:
        if decision.first_rejection:
            await Auditor(ctx).record_independent(
                "auth.discover.rate_limited",
                AuditResult.FAILURE,
                actor_label="(anonymous)",
                reason="rate_limited",
                details={"limit_per_minute": ctx.settings.discover_rate_per_minute},
            )
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "rate_limited")
    found = await discovery.discover(db, body.identifier)
    if not found.idps:
        return DiscoverResponse(next="password")
    if len(found.idps) == 1:
        idp = found.idps[0]
        return DiscoverResponse(next="sso", idp_id=idp.id, idp_name=idp.name, idp_type=idp.type)
    return DiscoverResponse(
        next="sso_choice",
        idps=[IdpChoice(idp_id=i.id, idp_name=i.name, idp_type=i.type) for i in found.idps],
    )


def _login_error(ctx: Ctx, reason: str) -> RedirectResponse:
    code = reason if reason in VISIBLE_CODES else LOGIN_FAILED
    return RedirectResponse(
        login_url(ctx.settings, f"{LOGIN_PATH}?sso_error={quote(code)}"),
        status_code=status.HTTP_303_SEE_OTHER,
    )


@router.get("/sso/{idp_id}/start")
async def start(
    idp_id: uuid.UUID,
    db: DB,
    ctx: Ctx,
    login_hint: Annotated[str | None, Query(max_length=320)] = None,
    redirect: Annotated[str | None, Query(max_length=500)] = None,
) -> Response:
    idp = await db.get(TenantIdp, idp_id)
    try:
        if idp is None:
            raise flow.SsoError("idp_unknown")
        started = await flow.start(db, ctx, idp, login_hint=login_hint, redirect=redirect)
    except flow.SsoError as exc:
        await flow.audit_failure(db, ctx, idp, exc.reason)
        return _login_error(ctx, exc.reason)
    response = RedirectResponse(started.redirect_url, status_code=status.HTTP_302_FOUND)
    ctx.cookies.set_sso_binding(
        response, started.binding_token, ctx.settings.sso_state_minutes * 60
    )
    return response


def _to_ticket(ctx: Ctx, ticket: str) -> RedirectResponse:
    return RedirectResponse(
        login_url(ctx.settings, f"{COMPLETE_PATH}#ticket={quote(ticket)}"),
        status_code=status.HTTP_303_SEE_OTHER,
    )


async def _idp_of(db: DB, idp_id: uuid.UUID, kind: ProviderType) -> TenantIdp | None:
    idp = await db.get(TenantIdp, idp_id)
    return idp if idp is not None and idp.type is kind else None


def _field(form: dict[str, list[str]], name: str) -> str | None:
    values = form.get(name)
    return values[0] if values else None


@router.post("/sso/saml/{idp_id}/acs")
async def saml_acs(idp_id: uuid.UUID, request: Request, db: DB, ctx: Ctx) -> Response:
    """SAML HTTP-POST binding (a cross-site form post from the IdP; no session involved)."""
    idp = await _idp_of(db, idp_id, ProviderType.SAML)
    body = await request.body()
    form = parse_qs(body[:MAX_ACS_BODY].decode("ascii", "replace")) if body else {}
    try:
        if idp is None:
            raise flow.SsoError("idp_unknown")
        if len(body) > MAX_ACS_BODY:
            raise flow.SsoError("saml_response_too_large")
        ticket = await flow.saml_callback(
            db,
            ctx,
            idp,
            saml_response=_field(form, "SAMLResponse"),
            relay_state=_field(form, "RelayState"),
        )
    except flow.SsoError as exc:
        await flow.audit_failure(db, ctx, idp, exc.reason)
        return _login_error(ctx, exc.reason)
    return _to_ticket(ctx, ticket)


@router.get("/sso/oidc/{idp_id}/callback")
async def oidc_callback(
    idp_id: uuid.UUID,
    db: DB,
    ctx: Ctx,
    code: Annotated[str | None, Query(max_length=4096)] = None,
    state: Annotated[str | None, Query(max_length=200)] = None,
    iss: Annotated[str | None, Query(max_length=2048)] = None,
    error: Annotated[str | None, Query(max_length=200)] = None,
) -> Response:
    idp = await _idp_of(db, idp_id, ProviderType.OIDC)
    try:
        if idp is None:
            raise flow.SsoError("idp_unknown")
        ticket = await flow.oidc_callback(
            db, ctx, idp, code=code, state_token=state, issuer=iss, error=error
        )
    except flow.SsoError as exc:
        await flow.audit_failure(db, ctx, idp, exc.reason)
        return _login_error(ctx, exc.reason)
    return _to_ticket(ctx, ticket)


@router.post("/sso/complete", response_model=LoginResponse)
async def complete(
    body: SsoCompleteRequest, request: Request, response: Response, db: DB, ctx: Ctx
) -> LoginResponse:
    try:
        done = await flow.complete(db, ctx, body.ticket, request.cookies.get(SSO_COOKIE))
    except LoginFailedError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, LOGIN_FAILED) from None
    finally:
        ctx.cookies.clear_sso_binding(response)
    result = done.result
    if result.issued is not None:
        ctx.cookies.set_session(response, result.issued.token, result.issued.csrf_token)
    return LoginResponse(
        status=result.status, challenge_token=result.challenge_token, redirect=done.redirect
    )


@router.get("/sso/saml/{idp_id}/metadata")
async def saml_metadata(idp_id: uuid.UUID, db: DB, ctx: Ctx) -> Response:
    """SP metadata to import at the IdP (public, like any SP metadata)."""
    idp = await _idp_of(db, idp_id, ProviderType.SAML)
    if idp is None:
        raise not_found()
    config = saml_config(idp.config)
    try:
        secrets = open_secrets(ctx.vault, idp)
    except (SecretsUnavailableError, VaultError):
        raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "vault_unavailable") from None
    key = getattr(secrets, "sp_private_key", None)
    if not config.sp_cert or not key:
        raise not_found()
    xml = saml.sp_metadata(ctx.settings, idp.id, config, key)
    return Response(
        xml,
        media_type="application/samlmetadata+xml",
        headers={"Content-Disposition": f'inline; filename="certrobox-sp-{idp.id}.xml"'},
    )
