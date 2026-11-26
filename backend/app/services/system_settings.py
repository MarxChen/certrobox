"""Runtime system settings (stored in ``system_setting``; defaults apply when a key is absent)."""

from dataclasses import asdict, dataclass, fields
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import SystemSetting


@dataclass(frozen=True)
class SystemSettings:
    trusted_ip_max_per_user: int = 10
    # Applies to system_admin, tenant_admin and site_admin.
    require_admin_totp: bool = False
    # System administrators must keep a non-empty trusted IP list.
    require_admin_trusted_ip: bool = False
    # Record audit.read when someone queries the audit log (exports are always recorded).
    audit_log_read_access: bool = True

    def as_dict(self) -> dict[str, Any]:
        return asdict(self)


_KEYS = {f.name for f in fields(SystemSettings)}


async def load_settings(db: AsyncSession) -> SystemSettings:
    rows = (await db.execute(select(SystemSetting.key, SystemSetting.value))).all()
    values = {key: value for key, value in rows if key in _KEYS}
    return SystemSettings(**values)


async def save_settings(db: AsyncSession, changes: dict[str, Any]) -> None:
    for key, value in changes.items():
        if key not in _KEYS:
            raise KeyError(key)
        stmt = insert(SystemSetting).values(key=key, value=value)
        stmt = stmt.on_conflict_do_update(index_elements=["key"], set_={"value": value})
        await db.execute(stmt)
