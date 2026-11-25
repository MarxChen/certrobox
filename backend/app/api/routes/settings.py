"""System settings (platform scope only)."""

from fastapi import APIRouter
from sqlalchemy import exists, select

from app.api.deps import DB, Ctx, CurrentPrincipal, conflict, forbidden
from app.api.schemas import SettingsOut, SettingsUpdate
from app.audit.auditor import Auditor
from app.auth.rbac import Permission
from app.models import Role, RoleAssignment, User, UserTrustedIP
from app.services.system_settings import load_settings, save_settings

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
        updates = {k: v for k, v in body.model_dump(exclude_none=True).items() if current[k] != v}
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
