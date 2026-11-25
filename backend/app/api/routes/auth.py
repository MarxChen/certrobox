"""Login (password, then TOTP when enabled), logout and TOTP re-verification."""

from fastapi import APIRouter, HTTPException, Response, status

from app.api.deps import DB, AnyPrincipal, Ctx, CurrentPrincipal
from app.api.schemas import LoginRequest, LoginResponse, TotpCodeRequest, TotpLoginRequest
from app.audit.auditor import Auditor
from app.auth.login_flow import (
    LoginFailedError,
    LoginResult,
    complete_primary_auth,
    complete_totp_challenge,
)
from app.auth.mfa import verify_user_code
from app.auth.providers import LocalPasswordProvider
from app.auth.sessions import revoke_session, utcnow
from app.core.context import RequestContext
from app.models import AuditResult

router = APIRouter(prefix="/api/auth", tags=["auth"])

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
async def reauth(body: TotpCodeRequest, principal: CurrentPrincipal, db: DB, ctx: Ctx) -> None:
    """Re-verify TOTP before a sensitive action (private key download, credential view...)."""
    auditor = Auditor(ctx, principal)
    user = principal.user
    if not user.totp_enabled:
        await auditor.record_independent(
            "auth.reauth",
            AuditResult.FAILURE,
            object_type="user",
            object_id=user.id,
            reason="totp_not_enabled",
        )
        raise HTTPException(status.HTTP_403_FORBIDDEN, {"code": "totp_not_enabled"})
    if not verify_user_code(ctx.vault, user, body.code):
        await auditor.record_independent(
            "auth.reauth",
            AuditResult.FAILURE,
            object_type="user",
            object_id=user.id,
            reason="invalid_totp",
        )
        raise HTTPException(status.HTTP_400_BAD_REQUEST, "invalid_totp")
    if principal.session is not None:
        principal.session.totp_verified_at = utcnow()
    await auditor.record(
        db, "auth.reauth", AuditResult.SUCCESS, object_type="user", object_id=user.id
    )
    await db.commit()
