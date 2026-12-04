"""Login (password, then TOTP when enabled), logout and TOTP re-verification."""

from fastapi import APIRouter, HTTPException, Response, status
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, AnyPrincipal, Ctx, CurrentPrincipal
from app.api.schemas import LoginRequest, LoginResponse, ReauthRequest, TotpLoginRequest
from app.audit.auditor import Auditor
from app.auth.login_flow import (
    LoginFailedError,
    LoginResult,
    complete_primary_auth,
    complete_totp_challenge,
    count_failure,
)
from app.auth.mfa import verify_user_code
from app.auth.passwords import verify_password
from app.auth.principal import Principal
from app.auth.providers import LocalPasswordProvider
from app.auth.sessions import revoke_session, utcnow
from app.core.context import RequestContext
from app.models import AuditResult
from app.services.passwords import is_local

router = APIRouter(prefix="/api/auth", tags=["auth"])

ACTION_REAUTH = "auth.reauth"

# The only failure the client ever sees; the real reason is in the audit log.
LOGIN_FAILED = "login_failed"


def _respond(result: LoginResult, response: Response, ctx: RequestContext) -> LoginResponse:
    if result.issued is not None:
        ctx.cookies.set_session(response, result.issued.token, result.issued.csrf_token)
    return LoginResponse(status=result.status, challenge_token=result.challenge_token)


@router.post("/login", response_model=LoginResponse)
async def login(body: LoginRequest, response: Response, db: DB, ctx: Ctx) -> LoginResponse:
    provider = LocalPasswordProvider(body.username, body.password)
    try:
        outcome = await provider.authenticate(db)
        result = await complete_primary_auth(db, ctx, outcome)
    except LoginFailedError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, LOGIN_FAILED) from None
    return _respond(result, response, ctx)


@router.post("/login/totp", response_model=LoginResponse)
async def login_totp(body: TotpLoginRequest, response: Response, db: DB, ctx: Ctx) -> LoginResponse:
    try:
        result = await complete_totp_challenge(db, ctx, body.challenge_token, body.code)
    except LoginFailedError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, LOGIN_FAILED) from None
    return _respond(result, response, ctx)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(principal: AnyPrincipal, response: Response, db: DB, ctx: Ctx) -> None:
    async with Auditor(ctx, principal).action(
        db,
        "auth.logout",
        object_type="session",
        object_id=principal.session.id if principal.session else None,
    ):
        if principal.session is not None:
            await revoke_session(db, principal.session.id, "logout")
    ctx.cookies.clear(response)


@router.post("/reauth", status_code=status.HTTP_204_NO_CONTENT)
async def reauth(body: ReauthRequest, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> None:
    """Re-verify before a sensitive action (private key download, credential view...).

    Accounts with TOTP must use it (a password is refused, so the stronger factor cannot be
    skipped). A local account without TOTP may use its login password; that sets
    ``password_reauth_at``, which only private key download accepts (M2-Q03 C).
    """
    auditor = Auditor(ctx, principal)
    user = principal.user
    method = "password" if body.password is not None else "totp"

    async def refuse(reason: str, http_status: int, detail: object) -> HTTPException:
        await auditor.record_independent(
            ACTION_REAUTH,
            AuditResult.FAILURE,
            object_type="user",
            object_id=user.id,
            reason=reason,
            details={"method": method},
        )
        return HTTPException(http_status, detail)

    if user.totp_enabled:
        if body.code is None:
            raise await refuse("totp_required", 400, {"code": "totp_required"})
        if not verify_user_code(ctx.vault, user, body.code):
            raise await refuse("invalid_totp", 400, "invalid_totp")
        if principal.session is not None:
            principal.session.totp_verified_at = utcnow()
    else:
        if body.password is None or not is_local(user):
            # External accounts have no local password: they enrol TOTP first.
            raise await refuse("totp_not_enabled", 403, {"code": "totp_not_enabled"})
        if user.locked_until is not None and user.locked_until > utcnow():
            raise await refuse("account_locked", 403, {"code": "account_locked"})
        if not verify_password(user.password_hash, body.password.get_secret_value()):
            await _password_failure(db, auditor, principal)
            raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_password")
        user.failed_login_count = 0
        if principal.session is not None:
            principal.session.password_reauth_at = utcnow()
    await auditor.record(
        db,
        ACTION_REAUTH,
        AuditResult.SUCCESS,
        object_type="user",
        object_id=user.id,
        details={"method": method},
    )
    await db.commit()


async def _password_failure(db: AsyncSession, auditor: Auditor, principal: Principal) -> None:
    """Count a wrong password towards the lockout, like a failed login. Reaching the threshold
    locks the account and also revokes this session, so whoever holds it cannot keep guessing."""
    user = principal.user
    await count_failure(db, auditor, user, "local")
    locked = user.locked_until is not None and user.locked_until > utcnow()
    await auditor.record(
        db,
        ACTION_REAUTH,
        AuditResult.FAILURE,
        object_type="user",
        object_id=user.id,
        reason="invalid_password",
        details={"method": "password", "session_revoked": locked},
    )
    if locked and principal.session is not None:
        await revoke_session(db, principal.session.id, "account_locked")
    await db.commit()
