"""Replace an account's trusted IP list (shared by /api/me and /api/users/{id})."""

from sqlalchemy import delete
from sqlalchemy.ext.asyncio import AsyncSession

from app.api.deps import conflict, unprocessable
from app.audit.auditor import ActionRecord
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.auth.trusted_ip import (
    TrustedIPError,
    is_allowed,
    load_networks,
    validate_entries,
)
from app.core.context import RequestContext
from app.models import User, UserTrustedIP
from app.services.admins import is_system_admin
from app.services.system_settings import load_settings


def can_edit_trusted_ips(principal: Principal, target: User) -> bool:
    if principal.can_tenant(Permission.TRUSTED_IP_MANAGE, target.tenant_id):
        return True
    return target.id == principal.user_id and target.can_edit_own_trusted_ips


async def replace_trusted_ips(
    db: AsyncSession,
    ctx: RequestContext,
    principal: Principal,
    target: User,
    raw: list[tuple[str, str | None]],
    *,
    confirm_lockout: bool,
    rec: ActionRecord,
) -> None:
    policy = await load_settings(db)
    try:
        entries = validate_entries(raw, policy.trusted_ip_max_per_user)
    except TrustedIPError as exc:
        raise unprocessable(str(exc)) from None

    networks = [e.network for e in entries]
    if target.id == principal.user_id and not is_allowed(networks, ctx.client_ip):
        if not confirm_lockout:
            raise conflict("lockout_confirmation_required")
        rec.details["lockout_confirmed"] = True

    if (
        not entries
        and policy.require_admin_trusted_ip
        and target.is_active
        and await is_system_admin(db, target.id)
    ):
        raise conflict("trusted_ip_required_for_system_admin")

    before = [str(n) for n in await load_networks(db, target.id)]
    await db.execute(delete(UserTrustedIP).where(UserTrustedIP.user_id == target.id))
    for entry in entries:
        db.add(
            UserTrustedIP(
                user_id=target.id,
                network=entry.network,
                note=entry.note,
                created_by=principal.user_id,
            )
        )
    rec.details.update({"before": before, "after": [str(n) for n in networks]})
