"""The SSO round trip, protocol-independent around the SAML / OIDC specifics.

1. ``start``: a login state (random state token in the DB as a hash, PKCE verifier and nonce
   for OIDC, the AuthnRequest ID for SAML) bound to the browser by the ``crx_sso`` cookie;
   redirect to the provider.
2. Callback (SAML ACS / OIDC redirect URI, a cross-site navigation): verify the response, mark
   the state used, store the verified identity under a one-time ticket, send the browser to
   ``/login/sso#ticket=...`` (a fragment never reaches logs or Referer headers).
3. ``complete``: the SPA posts the ticket from our own origin; the ``crx_sso`` cookie must
   match the state (login CSRF: a ticket obtained by someone else's browser is useless), the
   source IP must be the same. Then the shared login flow runs (account mapping, trusted IP,
   TOTP, session), so the session cookie stays SameSite=Strict.

Failures are audited as ``auth.login`` with the source and reason; the browser only learns
"login failed", or that the provider could not be reached.
"""

import datetime as dt
import hmac
from dataclasses import dataclass
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.audit.auditor import Auditor
from app.auth.login_flow import ACTION_LOGIN, LoginFailedError, LoginResult, complete_primary_auth
from app.auth.providers.external import ExternalSourceProvider, audit_details
from app.auth.tokens import new_token, token_hash
from app.core.context import RequestContext
from app.egress.errors import EgressError
from app.egress.jobs import PURPOSE_TOKEN
from app.models import (
    AuditResult,
    ProviderType,
    SamlAssertionSeen,
    SsoLoginState,
    SsoTicket,
    TenantIdp,
)
from app.sso import documents, oidc, saml
from app.sso.config import REQUIRED_SECRETS, SamlSecrets, oidc_config, parse_config, saml_config
from app.sso.identity import ExternalIdentity
from app.sso.secrets import SecretsUnavailableError, open_secrets
from app.sso.urls import oidc_redirect_uri
from app.vault import VaultError

MAX_REDIRECT = 500


class SsoError(Exception):
    """A failed SSO step; ``reason`` is audited, ``visible`` codes are shown to the user."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def _now() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def safe_redirect(value: str | None) -> str | None:
    """Only same-origin paths ("/x", never "//host" or "/\\host")."""
    if not value or len(value) > MAX_REDIRECT:
        return None
    if not value.startswith("/") or value.startswith(("//", "/\\")):
        return None
    return value


def is_configured(idp: TenantIdp) -> bool:
    if parse_config(idp.type, idp.config).missing():
        return False
    return all(name in idp.secrets_set for name in REQUIRED_SECRETS[idp.type])


async def audit_failure(
    db: AsyncSession,
    ctx: RequestContext,
    idp: TenantIdp | None,
    reason: str,
    subject: str | None = None,
) -> None:
    """``auth.login`` failure before an account is known (callback / ticket problems)."""
    # Read everything first: the rollback expires ORM objects.
    details: dict[str, Any] = {"provider": idp.type.value if idp else "sso"}
    label, tenant_id = "(sso)", None
    if idp is not None:
        details |= audit_details(idp, subject)
        label = f"{idp.name}:{subject or '(unknown)'}"[:200]
        tenant_id = idp.tenant_id
    await db.rollback()
    await Auditor(ctx).record_independent(
        ACTION_LOGIN,
        AuditResult.FAILURE,
        actor_label=label,
        tenant_id=tenant_id,
        object_type="user",
        reason=reason,
        details=details,
    )


def _sp_key(ctx: RequestContext, idp: TenantIdp) -> str:
    try:
        secrets = open_secrets(ctx.vault, idp)
    except (SecretsUnavailableError, VaultError):
        raise SsoError("vault_unavailable") from None
    key = secrets.sp_private_key if isinstance(secrets, SamlSecrets) else None
    if not key:
        raise SsoError("idp_not_configured")
    return key


def _verifier_purpose(state_hash: str) -> str:
    return f"sso_state.verifier:{state_hash}"


@dataclass(frozen=True)
class Started:
    redirect_url: str
    binding_token: str


async def start(
    db: AsyncSession,
    ctx: RequestContext,
    idp: TenantIdp,
    *,
    login_hint: str | None,
    redirect: str | None,
) -> Started:
    if not idp.enabled or not is_configured(idp):
        raise SsoError("idp_unavailable")
    state, binding = new_token(), new_token()
    row = SsoLoginState(
        idp_id=idp.id,
        state_hash=token_hash(state),
        binding_hash=token_hash(binding),
        redirect=safe_redirect(redirect),
        client_ip=ctx.client_ip,
        expires_at=_now() + dt.timedelta(minutes=ctx.settings.sso_state_minutes),
    )
    if idp.type is ProviderType.SAML:
        config = saml_config(idp.config)
        url, request_id = saml.authn_request_url(
            ctx.settings, idp.id, config, _sp_key(ctx, idp), relay_state=state
        )
        row.request_id = request_id
    else:
        config_o = oidc_config(idp.config)
        try:
            discovery = await documents.discovery(db, ctx, idp)
        except EgressError as exc:
            raise SsoError(exc.code) from None
        if ctx.vault is None:
            raise SsoError("vault_unavailable")
        verifier, challenge = oidc.new_pkce()
        nonce = new_token()
        row.nonce = nonce
        row.code_verifier_enc = ctx.vault.encrypt(
            verifier.encode(), _verifier_purpose(row.state_hash)
        )
        try:
            url = oidc.authorization_url(
                discovery,
                config_o,
                redirect_uri=oidc_redirect_uri(ctx.settings, idp.id),
                state=state,
                nonce=nonce,
                code_challenge=challenge,
                login_hint=login_hint,
            )
        except oidc.OidcError as exc:
            raise SsoError(exc.reason) from None
    db.add(row)
    await db.commit()
    return Started(url, binding)


async def _consume_state(
    db: AsyncSession, ctx: RequestContext, idp: TenantIdp, state: str | None
) -> SsoLoginState:
    if not state:
        raise SsoError("sso_state_missing")
    row = await db.scalar(
        select(SsoLoginState)
        .where(SsoLoginState.state_hash == token_hash(state))
        .with_for_update()
    )
    if row is None or row.idp_id != idp.id:
        raise SsoError("sso_state_invalid")
    if row.consumed_at is not None:
        raise SsoError("sso_state_reused")
    if row.expires_at <= _now():
        raise SsoError("sso_state_expired")
    if row.client_ip != ctx.client_ip:
        raise SsoError("sso_state_ip_mismatch")
    row.consumed_at = _now()
    return row


async def _issue_ticket(
    db: AsyncSession,
    ctx: RequestContext,
    idp: TenantIdp,
    state: SsoLoginState,
    identity: ExternalIdentity,
) -> str:
    ticket = new_token()
    db.add(
        SsoTicket(
            state_id=state.id,
            idp_id=idp.id,
            ticket_hash=token_hash(ticket),
            identity=identity.model_dump(mode="json"),
            client_ip=ctx.client_ip,
            expires_at=_now() + dt.timedelta(seconds=ctx.settings.sso_ticket_seconds),
        )
    )
    await db.commit()
    return ticket


async def saml_callback(
    db: AsyncSession,
    ctx: RequestContext,
    idp: TenantIdp,
    *,
    saml_response: str | None,
    relay_state: str | None,
) -> str:
    """Verify a posted SAMLResponse; returns the one-time ticket. Raises SsoError."""
    if not idp.enabled:
        raise SsoError("idp_disabled")
    if not saml_response:
        raise SsoError("saml_response_missing")
    state = await _consume_state(db, ctx, idp, relay_state)
    config = saml_config(idp.config)
    try:
        assertion = saml.validate_response(
            ctx.settings, idp.id, config, _sp_key(ctx, idp), saml_response, state.request_id or ""
        )
    except saml.SamlError as exc:
        await db.commit()  # the state stays used
        raise SsoError(exc.reason) from None
    now = _now()
    await db.execute(delete(SamlAssertionSeen).where(SamlAssertionSeen.expires_at < now))
    inserted = await db.scalar(
        insert(SamlAssertionSeen)
        .values(
            idp_id=idp.id, assertion_id=assertion.assertion_id, expires_at=assertion.expires_at
        )
        .on_conflict_do_nothing()
        .returning(SamlAssertionSeen.assertion_id)
    )
    if inserted is None:
        await db.commit()
        raise SsoError("saml_replay")
    return await _issue_ticket(db, ctx, idp, state, assertion.identity)


async def oidc_callback(
    db: AsyncSession,
    ctx: RequestContext,
    idp: TenantIdp,
    *,
    code: str | None,
    state_token: str | None,
    issuer: str | None,
    error: str | None,
) -> str:
    """Exchange the code (through the worker) and verify the ID Token; returns the ticket."""
    if not idp.enabled:
        raise SsoError("idp_disabled")
    config = oidc_config(idp.config)
    state = await _consume_state(db, ctx, idp, state_token)
    await db.commit()  # a state is used once, whatever happens next
    if error:
        raise SsoError("oidc_error_response")
    # RFC 9207: when the provider names itself in the response, it must be ours (mix-up).
    if issuer is not None and issuer != config.issuer:
        raise SsoError("oidc_iss_mismatch")
    if not code or ctx.vault is None or state.code_verifier_enc is None or not state.nonce:
        raise SsoError("oidc_code_missing")
    try:
        verifier = ctx.vault.decrypt(
            state.code_verifier_enc, _verifier_purpose(state.state_hash)
        ).decode()
    except VaultError:
        raise SsoError("vault_unavailable") from None
    try:
        discovery = await documents.discovery(db, ctx, idp)
        token = await ctx.egress.call(
            {
                "idp_id": str(idp.id),
                "purpose": PURPOSE_TOKEN,
                "params": {
                    "code": code,
                    "code_verifier": verifier,
                    "redirect_uri": oidc_redirect_uri(ctx.settings, idp.id),
                },
            }
        )
        keys = await documents.jwks(db, ctx, idp)
        id_token = str(token["id_token"])
        try:
            identity = oidc.validate_id_token(
                id_token, discovery=discovery, jwks=keys or {}, config=config, nonce=state.nonce
            )
        except oidc.UnknownKeyError:
            # The provider may have rotated its keys: refetch once, then try again.
            keys = await documents.jwks(db, ctx, idp, unknown_key=True)
            if keys is None:
                raise SsoError("oidc_unknown_key") from None
            identity = oidc.validate_id_token(
                id_token, discovery=discovery, jwks=keys, config=config, nonce=state.nonce
            )
    except EgressError as exc:
        raise SsoError(exc.code) from None
    except oidc.OidcError as exc:
        raise SsoError(exc.reason) from None
    return await _issue_ticket(db, ctx, idp, state, identity)


@dataclass(frozen=True)
class Completed:
    result: LoginResult
    redirect: str | None


async def complete(
    db: AsyncSession, ctx: RequestContext, ticket_token: str, binding_token: str | None
) -> Completed:
    """Finish the login in the shared flow. Raises LoginFailedError (audited)."""
    ticket = await db.scalar(
        select(SsoTicket).where(SsoTicket.ticket_hash == token_hash(ticket_token)).with_for_update()
    )
    if ticket is None:
        await audit_failure(db, ctx, None, "sso_ticket_invalid")
        raise LoginFailedError("sso_ticket_invalid")
    idp = await db.get(TenantIdp, ticket.idp_id)
    state = await db.get(SsoLoginState, ticket.state_id)
    identity = ExternalIdentity.model_validate(ticket.identity)
    expired = ticket.expires_at <= _now()
    ip_ok = ticket.client_ip == ctx.client_ip
    redirect = state.redirect if state else None
    binding_ok = (
        state is not None
        and binding_token is not None
        and hmac.compare_digest(token_hash(binding_token), state.binding_hash)
    )
    await db.delete(ticket)  # one use, whatever the outcome
    await db.commit()
    reason = (
        "sso_ticket_expired"
        if expired
        else "sso_browser_mismatch"
        if not binding_ok
        else "sso_ticket_ip_mismatch"
        if not ip_ok
        else None
    )
    if idp is None or reason is not None:
        reason = reason or "idp_deleted"
        await audit_failure(db, ctx, idp, reason, identity.subject)
        raise LoginFailedError(reason)
    provider = ExternalSourceProvider(idp, identity, ctx)
    outcome = await provider.authenticate(db)
    return Completed(await complete_primary_auth(db, ctx, outcome), redirect)
