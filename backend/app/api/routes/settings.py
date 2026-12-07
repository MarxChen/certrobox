"""System settings (platform scope only)."""

from fastapi import APIRouter, HTTPException, status
from sqlalchemy import exists, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import DB, Ctx, CurrentPrincipal, conflict, forbidden, unprocessable
from app.api.schemas import SettingsOut, SettingsUpdate
from app.audit.auditor import Auditor
from app.auth.rbac import Permission
from app.models import Role, RoleAssignment, TenantIdpDomain, User, UserTrustedIP
from app.services.system_settings import load_settings, save_settings
from app.sso.config import normalize_domain

router = APIRouter(prefix="/api/settings", tags=["settings"])


@router.get("", response_model=SettingsOut)
async def get_settings(principal: CurrentPrincipal, db: DB) -> SettingsOut:
    if not principal.can_platform(Permission.SETTINGS_MANAGE):
        raise forbidden()
    return SettingsOut(**(await load_settings(db)).as_dict())


@router.patch("", response_model=SettingsOut)
async def update_settings(
    body: SettingsUpdate, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> SettingsOut:
    async with Auditor(ctx, principal).action(
        db, "settings.update", object_type="settings", tenant_id=None
    ) as rec:
        if not principal.can_platform(Permission.SETTINGS_MANAGE):
            raise forbidden()
        current = (await load_settings(db)).as_dict()
        submitted = body.model_dump(exclude_none=True)
        if "public_email_domains" in submitted:
            submitted["public_email_domains"] = await _public_domains(
                db, submitted["public_email_domains"]
            )
        if "inspection_wildcard_subdomains" in submitted:
            # In the order given, without duplicates.
            labels = submitted["inspection_wildcard_subdomains"]
            submitted["inspection_wildcard_subdomains"] = list(dict.fromkeys(labels))
        updates = {k: v for k, v in submitted.items() if current[k] != v}
        if updates.get("require_admin_trusted_ip"):
            # Refuse to enable while any active system administrator has an empty list.
            missing = await db.scalar(
                select(User.username)
                .join(RoleAssignment, RoleAssignment.user_id == User.id)
                .where(
                    RoleAssignment.role == Role.SYSTEM_ADMIN,
                    User.is_active.is_(True),
                    ~exists().where(UserTrustedIP.user_id == User.id),
                )
                .limit(1)
            )
            if missing is not None:
                raise conflict("system_admin_without_trusted_ip")
        await save_settings(db, updates)
        rec.details = {"changes": {k: {"old": current[k], "new": v} for k, v in updates.items()}}
    return SettingsOut(**(await load_settings(db)).as_dict())


async def _public_domains(db: AsyncSession, domains: list[str]) -> list[str]:
    """Normalized, de-duplicated and sorted; none may already be a source's allowed domain."""
    try:
        wanted = sorted({normalize_domain(d) for d in domains})
    except ValueError:
        raise unprocessable("invalid_domain") from None
    in_use = sorted(
        await db.scalars(select(TenantIdpDomain.domain).where(TenantIdpDomain.domain.in_(wanted)))
    )
    if in_use:
        raise HTTPException(
            status.HTTP_422_UNPROCESSABLE_CONTENT,
            {"code": "public_domain_in_use", "domains": in_use},
        )
    return wanted
