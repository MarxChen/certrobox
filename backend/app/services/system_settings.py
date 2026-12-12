"""Runtime system settings (stored in ``system_setting``; defaults apply when a key is absent)."""

from dataclasses import asdict, dataclass, fields
from typing import Any

from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import SystemSetting

# Mail domains shared by unrelated people: none may be an external account source's allowed
# domain (any user of the domain would be led to, or auto-created by, that one customer's
# source). Their users sign in with an account an administrator created beforehand.
DEFAULT_PUBLIC_EMAIL_DOMAINS: tuple[str, ...] = (
    "126.com",
    "163.com",
    "aol.com",
    "gmail.com",
    "gmx.com",
    "googlemail.com",
    "hotmail.com",
    "icloud.com",
    "live.com",
    "mac.com",
    "mail.com",
    "me.com",
    "msa.hinet.net",
    "msn.com",
    "outlook.com",
    "proton.me",
    "protonmail.com",
    "qq.com",
    "yahoo.com",
    "yahoo.com.tw",
    "yandex.com",
    "ymail.com",
)
MAX_PUBLIC_EMAIL_DOMAINS = 200
# Online inspection (M3 WP-4, M3-Q18): "*.example.com" is checked as these subdomains.
DEFAULT_WILDCARD_SUBDOMAINS: tuple[str, ...] = (
    "www",
    "mail",
    "vpn",
    "webmail",
    "portal",
    "remote",
    "sslvpn",
    "api",
)
MAX_WILDCARD_SUBDOMAINS = 30


@dataclass(frozen=True)
class SystemSettings:
    trusted_ip_max_per_user: int = 10
    # Platform default for idle logout (minutes, 1-480). A tenant's own session_idle_minutes
    # overrides it for that tenant's accounts; platform accounts always use this value.
    session_idle_minutes: int = 30
    # Applies to system_admin, tenant_admin and site_admin.
    require_admin_totp: bool = False
    # System administrators must keep a non-empty trusted IP list.
    require_admin_trusted_ip: bool = False
    # Record audit.read when someone queries the audit log (exports are always recorded).
    audit_log_read_access: bool = True
    # Normalized (lower-case, IDNA), sorted; see DEFAULT_PUBLIC_EMAIL_DOMAINS.
    public_email_domains: tuple[str, ...] = DEFAULT_PUBLIC_EMAIL_DOMAINS
    # Certificate import and parsing limits (M2-Q23); allowed ranges are in SettingsUpdate and
    # only allow tightening beyond what keeps the protection (docs/decisions.md, M2 WP-2).
    cert_import_max_bytes: int = 1_048_576
    cert_import_max_files: int = 10
    cert_import_max_certs: int = 16
    cert_rsa_max_bits: int = 8192
    cert_pbkdf2_max_iterations: int = 1_000_000
    cert_scrypt_max_n_log2: int = 20
    cert_scrypt_max_r: int = 8
    cert_scrypt_max_p: int = 1
    cert_password_max_length: int = 1024
    # Trust stores (M3 WP-1, M3-Q03 S1): scheduled weekly download, and the largest list
    # accepted (download or upload).
    truststore_auto_update: bool = True
    truststore_max_bytes: int = 8 * 1024 * 1024
    # Online inspection (M3 WP-4): one DNS label each, lower case, in the order given.
    inspection_wildcard_subdomains: tuple[str, ...] = DEFAULT_WILDCARD_SUBDOMAINS
    # Push (M4 WP-2b, W2-d): a push that failed without changing the device because it could
    # not be reached, timed out or its API failed is tried once more after this many minutes.
    push_retry_minutes: int = 60
    # Delayed cleanup (M4-Q09): this many days after a successful push, objects older than the
    # current and the previous one are deleted from the device.
    push_cleanup_days: int = 30

    def as_dict(self) -> dict[str, Any]:
        """JSON-ready values (lists for list settings), as stored and as the API returns."""
        return {k: list(v) if isinstance(v, tuple) else v for k, v in asdict(self).items()}


_KEYS = {f.name for f in fields(SystemSettings)}
_LIST_KEYS = {"public_email_domains", "inspection_wildcard_subdomains"}


async def load_settings(db: AsyncSession) -> SystemSettings:
    rows = (await db.execute(select(SystemSetting.key, SystemSetting.value))).all()
    values: dict[str, Any] = {}
    for key, value in rows:
        if key not in _KEYS:
            continue
        if key in _LIST_KEYS:
            # A malformed stored list falls back to the default.
            if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
                continue
            value = tuple(value)
        values[key] = value
    return SystemSettings(**values)


SESSION_IDLE_MIN = 1
SESSION_IDLE_MAX = 480


async def platform_session_idle_minutes(db: AsyncSession) -> int:
    """The platform idle logout, read alone because every authenticated request needs it."""
    value = await db.scalar(
        select(SystemSetting.value).where(SystemSetting.key == "session_idle_minutes")
    )
    # A malformed or out-of-range stored value falls back to the default.
    if isinstance(value, bool) or not isinstance(value, int):
        return SystemSettings.session_idle_minutes
    if SESSION_IDLE_MIN <= value <= SESSION_IDLE_MAX:
        return value
    return SystemSettings.session_idle_minutes


async def save_settings(db: AsyncSession, changes: dict[str, Any]) -> None:
    for key, value in changes.items():
        if key not in _KEYS:
            raise KeyError(key)
        stmt = insert(SystemSetting).values(key=key, value=value)
        stmt = stmt.on_conflict_do_update(index_elements=["key"], set_={"value": value})
        await db.execute(stmt)
