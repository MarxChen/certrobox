"""The signed-in account: profile, UI preferences, password, TOTP enrolment and own trusted IPs."""

from typing import Any

from fastapi import APIRouter, HTTPException, Response, status
from pydantic import ValidationError

from app.api.deps import (
    DB,
    AnyPrincipal,
    Ctx,
    CurrentPrincipal,
    conflict,
    password_rejected,
    restriction_of,
    session_idp_requires_totp,
    unprocessable,
)
from app.api.policy_views import describe_effective
from app.api.schemas import (
    EffectivePasswordPolicy,
    GrantOut,
    MeResponse,
    PasswordChangeRequest,
    TotpCodeRequest,
    TotpSetupResponse,
    TrustedIPList,
    TrustedIPOut,
    TrustedIPReplace,
    UserPreferences,
    UserPreferencesUpdate,
)
from app.audit.auditor import Auditor
from app.auth import totp
from app.auth.mfa import VaultUnavailableError, open_secret, seal_secret, verify_user_code
from app.auth.passwords import verify_password
from app.auth.rbac import ROLE_PERMISSIONS
from app.auth.sessions import idle_limit, revoke_user_sessions, utcnow
from app.auth.trusted_ip import load_entries
from app.services.passwords import (
    TOTP_BY_ADMIN_SETTING,
    TOTP_BY_IDP,
    TOTP_BY_PASSWORD_POLICY,
    PasswordPolicyError,
    effective_policy,
    expiry_reminder,
    is_local,
    password_expires_at,
    set_password,
    totp_required_by,
)
from app.services.system_settings import load_settings, platform_session_idle_minutes
from app.services.trusted_ips import can_edit_trusted_ips, replace_trusted_ips
from app.vault import VaultError

router = APIRouter(prefix="/api/me", tags=["me"])


def vault_unavailable() -> HTTPException:
    return HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "vault_unavailable")


@router.get("", response_model=MeResponse)
async def me(principal: AnyPrincipal, ctx: Ctx, db: DB) -> MeResponse:
    user = principal.user
    eff = await effective_policy(db, user) if is_local(user) else None
    idle = await idle_limit(db, user.tenant_id)
    return MeResponse(
        id=user.id,
        username=user.username,
        display_name=user.display_name,
        email=user.email,
        tenant_id=user.tenant_id,
        totp_enabled=user.totp_enabled,
        must_change_password=user.must_change_password,
        can_edit_own_trusted_ips=user.can_edit_own_trusted_ips,
        roles=[
            GrantOut(
                role=g.role,
                tenant_id=g.tenant_id,
                site_id=g.site_id,
                permissions=sorted(ROLE_PERMISSIONS[g.role]),
            )
            for g in principal.grants
        ],
        permissions=sorted(principal.permissions()),
        restriction=restriction_of(principal),
        client_ip=None if ctx.client_ip is None else str(ctx.client_ip),
        preferences=UserPreferences.from_stored(user.preferences),
        password_expires_at=password_expires_at(eff, user) if eff else None,
        password_expiry_reminder=expiry_reminder(eff, user) if eff else False,
        totp_required=bool(
            await totp_required_by(
                db,
                user,
                principal.roles,
                idp_requires_totp=await session_idp_requires_totp(db, principal),
            )
        ),
        account_type=user.account_type,
        session_idle_minutes=idle.minutes,
        session_idle_source=idle.source,
        session_idle_platform_minutes=await platform_session_idle_minutes(db),
    )


@router.patch("/preferences", response_model=UserPreferences)
async def update_preferences(
    body: UserPreferencesUpdate, principal: AnyPrincipal, db: DB
) -> UserPreferences:
    """Change the caller's own UI preferences.

    Not audited: these are display settings, not security events (see docs/decisions.md, M1e).
    """
    user = principal.user
    current = UserPreferences.from_stored(user.preferences)
    changes: dict[str, Any] = body.model_dump(exclude_none=True, exclude={"tables"})
    if body.tables is not None:
        tables = dict(current.tables)
        for key, layout in body.tables.items():
            if layout is None:
                tables.pop(key, None)
            else:
                tables[key] = layout
        changes["tables"] = tables
    try:
        updated = UserPreferences.model_validate({**current.model_dump(), **changes})
    except ValidationError:
        raise unprocessable("too_many_table_layouts") from None
    # Assign a new dict so SQLAlchemy sees the JSONB change.
    user.preferences = updated.model_dump(mode="json")
    await db.commit()
    return updated


@router.get("/password-policy", response_model=EffectivePasswordPolicy)
async def my_password_policy(principal: AnyPrincipal, db: DB) -> EffectivePasswordPolicy:
    """Rules the caller's next password must meet (also for restricted sessions)."""
    return await describe_effective(db, principal.user)


@router.post("/password", status_code=status.HTTP_204_NO_CONTENT)
async def change_password(
    body: PasswordChangeRequest, principal: AnyPrincipal, response: Response, db: DB, ctx: Ctx
) -> None:
    user = principal.user
    async with Auditor(ctx, principal).action(
        db, "user.password_change", object_type="user", object_id=user.id
    ) as rec:
        if not is_local(user):
            raise conflict("no_local_password")
        if not verify_password(user.password_hash, body.current_password):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_password")
        if body.new_password == body.current_password:
            raise HTTPException(status.HTTP_422_UNPROCESSABLE_CONTENT, "password_unchanged")
        eff = await effective_policy(db, user)
        rec.details = {"policy_id": str(eff.policy.id)}
        try:
            await set_password(db, user, body.new_password, eff)
        except PasswordPolicyError as exc:
            rec.details["violations"] = exc.violations
            raise password_rejected(exc.violations) from None
        user.must_change_password = False
        await revoke_user_sessions(db, user.id, "password_changed")
    ctx.cookies.clear(response)


# --- TOTP ------------------------------------------------------------------------------


@router.post("/totp/setup", response_model=TotpSetupResponse)
async def totp_setup(principal: AnyPrincipal, db: DB, ctx: Ctx) -> TotpSetupResponse:
    """Start enrolment: returns a new secret; it becomes active only after /totp/confirm."""
    user = principal.user
    async with Auditor(ctx, principal).action(
        db, "totp.setup", object_type="user", object_id=user.id
    ):
        if user.totp_enabled:
            raise conflict("totp_already_enabled")
        secret = totp.new_secret()
        try:
            user.totp_pending_secret_enc = seal_secret(ctx.vault, user.id, secret, pending=True)
        except VaultUnavailableError:
            raise vault_unavailable() from None
    return TotpSetupResponse(
        secret=secret, otpauth_uri=totp.provisioning_uri(secret, user.username)
    )


@router.post("/totp/confirm", status_code=status.HTTP_204_NO_CONTENT)
async def totp_confirm(body: TotpCodeRequest, principal: AnyPrincipal, db: DB, ctx: Ctx) -> None:
    user = principal.user
    async with Auditor(ctx, principal).action(
        db, "totp.enroll", object_type="user", object_id=user.id
    ):
        if user.totp_enabled:
            raise conflict("totp_already_enabled")
        if user.totp_pending_secret_enc is None:
            raise conflict("totp_setup_not_started")
        try:
            secret = open_secret(ctx.vault, user.id, user.totp_pending_secret_enc, pending=True)
        except VaultUnavailableError:
            raise vault_unavailable() from None
        except VaultError:
            raise conflict("totp_setup_not_started") from None
        step = totp.verify(secret, body.code, None)
        if step is None:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_totp")
        user.totp_secret_enc = seal_secret(ctx.vault, user.id, secret, pending=False)
        user.totp_pending_secret_enc = None
        user.totp_enabled = True
        user.totp_last_step = step
        if principal.session is not None:
            principal.session.totp_verified_at = utcnow()


@router.post("/totp/disable", status_code=status.HTTP_204_NO_CONTENT)
async def totp_disable(body: TotpCodeRequest, principal: AnyPrincipal, db: DB, ctx: Ctx) -> None:
    user = principal.user
    async with Auditor(ctx, principal).action(
        db, "totp.disable", object_type="user", object_id=user.id
    ):
        if not user.totp_enabled:
            raise conflict("totp_not_enabled")
        required_by = await totp_required_by(
            db,
            user,
            principal.roles,
            idp_requires_totp=await session_idp_requires_totp(db, principal),
        )
        if TOTP_BY_ADMIN_SETTING in required_by:
            raise conflict("totp_required_by_policy")
        if TOTP_BY_PASSWORD_POLICY in required_by:
            raise conflict("totp_required_by_password_policy")
        if TOTP_BY_IDP in required_by:
            raise conflict("totp_required_by_idp")
        if not verify_user_code(ctx.vault, user, body.code):
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_totp")
        user.totp_enabled = False
        user.totp_secret_enc = None
        user.totp_last_step = None


# --- trusted IPs -----------------------------------------------------------------------


@router.get("/trusted-ips", response_model=TrustedIPList)
async def my_trusted_ips(principal: AnyPrincipal, db: DB, ctx: Ctx) -> TrustedIPList:
    policy = await load_settings(db)
    rows = await load_entries(db, principal.user_id)
    return TrustedIPList(
        entries=[TrustedIPOut.model_validate(r) for r in rows],
        max_entries=policy.trusted_ip_max_per_user,
        can_edit=can_edit_trusted_ips(principal, principal.user),
        client_ip=None if ctx.client_ip is None else str(ctx.client_ip),
    )


@router.put("/trusted-ips", response_model=TrustedIPList)
async def replace_my_trusted_ips(
    body: TrustedIPReplace, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> TrustedIPList:
    user = principal.user
    async with Auditor(ctx, principal).action(
        db, "trusted_ip.replace", object_type="user", object_id=user.id
    ) as rec:
        if not can_edit_trusted_ips(principal, user):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "forbidden")
        await replace_trusted_ips(
            db,
            ctx,
            principal,
            user,
            [(e.network, e.note) for e in body.entries],
            confirm_lockout=body.confirm_lockout,
            rec=rec,
        )
    return await my_trusted_ips(principal, db, ctx)
