"""Request / response models for the REST API."""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, EmailStr, Field, ValidationError

from app.auth.login_flow import LoginStatus
from app.auth.passwords import MAX_PASSWORD_LENGTH
from app.models import AuditResult, Role, SiteKind

Username = Field(min_length=1, max_length=150, pattern=r"^[A-Za-z0-9._@-]+$")
Password = Field(min_length=1, max_length=MAX_PASSWORD_LENGTH)
TotpCode = Field(min_length=6, max_length=6, pattern=r"^\d{6}$")
# inet / cidr columns come back as ipaddress objects.
IPText = Annotated[str, BeforeValidator(lambda v: v if isinstance(v, str) else str(v))]


class ORMModel(BaseModel):
    model_config = ConfigDict(from_attributes=True)


# --- auth ------------------------------------------------------------------------------


class LoginRequest(BaseModel):
    username: str = Field(min_length=1, max_length=150)
    password: str = Password


class LoginResponse(BaseModel):
    status: LoginStatus
    # Only for status=totp_required; send it back with the code to /api/auth/login/totp.
    challenge_token: str | None = None


class TotpLoginRequest(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=200)
    code: str = TotpCode


class TotpCodeRequest(BaseModel):
    code: str = TotpCode


class TotpSetupResponse(BaseModel):
    secret: str
    otpauth_uri: str


class PasswordChangeRequest(BaseModel):
    current_password: str = Password
    new_password: str = Password


class PasswordResetRequest(BaseModel):
    new_password: str = Password


# --- me / users ----------------------------------------------------------------------


class GrantOut(BaseModel):
    role: Role
    tenant_id: uuid.UUID | None
    site_id: uuid.UUID | None
    # Permissions this grant gives within its scope (lets the UI mirror Principal checks).
    permissions: list[str] = []


ThemePreference = Literal["system", "dark", "light"]
TableDensity = Literal["compact", "comfortable"]


class UserPreferences(BaseModel):
    """Personal UI preferences; unknown or invalid stored keys fall back to the defaults."""

    model_config = ConfigDict(extra="forbid")

    theme: ThemePreference = "system"
    table_density: TableDensity = "compact"

    @classmethod
    def from_stored(cls, stored: dict[str, Any] | None) -> "UserPreferences":
        prefs = cls()
        for name, value in (stored or {}).items():
            if name not in cls.model_fields:
                continue
            try:
                prefs = cls.model_validate({**prefs.model_dump(), name: value})
            except ValidationError:
                continue
        return prefs


class UserPreferencesUpdate(BaseModel):
    """Partial update: only the fields present are changed."""

    model_config = ConfigDict(extra="forbid")

    theme: ThemePreference | None = None
    table_density: TableDensity | None = None


class MeResponse(BaseModel):
    id: uuid.UUID
    username: str
    display_name: str | None
    email: str | None
    tenant_id: uuid.UUID | None
    totp_enabled: bool
    must_change_password: bool
    can_edit_own_trusted_ips: bool
    roles: list[GrantOut]
    permissions: list[str]
    # Pending step the session must complete first (totp_enrollment_required, ...).
    restriction: str | None
    client_ip: str | None
    preferences: UserPreferences


class UserOut(ORMModel):
    id: uuid.UUID
    tenant_id: uuid.UUID | None
    username: str
    email: str | None
    display_name: str | None
    is_active: bool
    totp_enabled: bool
    must_change_password: bool
    can_edit_own_trusted_ips: bool
    locked_until: datetime | None
    last_login_at: datetime | None
    created_at: datetime


class UserCreate(BaseModel):
    username: str = Username
    password: str = Password
    # None creates a platform account (system administrators only).
    tenant_id: uuid.UUID | None = None
    display_name: str | None = Field(default=None, max_length=200)
    email: EmailStr | None = None
    can_edit_own_trusted_ips: bool = False


class UserUpdate(BaseModel):
    display_name: str | None = Field(default=None, max_length=200)
    email: EmailStr | None = None
    is_active: bool | None = None
    can_edit_own_trusted_ips: bool | None = None


class RoleAssignmentOut(ORMModel):
    id: uuid.UUID
    role: Role
    tenant_id: uuid.UUID | None
    site_id: uuid.UUID | None
    created_at: datetime


class UserListItem(UserOut):
    roles: list[RoleAssignmentOut] = []


class RoleAssignmentCreate(BaseModel):
    role: Role
    # The tenant is always the account's own tenant; only the site can be chosen.
    site_id: uuid.UUID | None = None


# --- trusted IPs -----------------------------------------------------------------------


class TrustedIPIn(BaseModel):
    network: str = Field(min_length=1, max_length=64)
    note: str | None = Field(default=None, max_length=200)


class TrustedIPOut(ORMModel):
    id: uuid.UUID
    network: IPText
    note: str | None
    created_at: datetime


class TrustedIPReplace(BaseModel):
    entries: list[TrustedIPIn] = Field(max_length=100)
    # Required when editing your own list and the new list excludes your current source IP.
    confirm_lockout: bool = False


class TrustedIPList(BaseModel):
    entries: list[TrustedIPOut]
    max_entries: int
    can_edit: bool
    client_ip: str | None


# --- tenants / sites -------------------------------------------------------------------


class TenantOut(ORMModel):
    id: uuid.UUID
    name: str
    contact: str | None
    expiry_threshold_days: int
    created_at: datetime


class TenantCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    contact: str | None = Field(default=None, max_length=2000)
    expiry_threshold_days: int = Field(default=30, ge=1, le=365)


class TenantUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    contact: str | None = Field(default=None, max_length=2000)
    expiry_threshold_days: int | None = Field(default=None, ge=1, le=365)


class SiteOut(ORMModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    kind: SiteKind
    description: str | None
    created_at: datetime


class SiteCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    kind: SiteKind
    description: str | None = Field(default=None, max_length=2000)


class SiteUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    kind: SiteKind | None = None
    description: str | None = Field(default=None, max_length=2000)


# --- audit / settings ------------------------------------------------------------------


class AuditLogOut(ORMModel):
    id: int
    ts: datetime
    tenant_id: uuid.UUID | None
    site_id: uuid.UUID | None
    actor_user_id: uuid.UUID | None
    actor_label: str
    source_ip: IPText | None
    action: str
    object_type: str | None
    object_id: str | None
    result: AuditResult
    reason: str | None
    trace_id: str | None
    details: dict[str, Any]
    # Current names (None once the tenant / site is deleted); not part of the hashed record.
    tenant_name: str | None = None
    site_name: str | None = None


class AuditLogPage(BaseModel):
    items: list[AuditLogOut]
    # Pass as before_id to fetch the next (older) page; None when there is no more.
    next_before_id: int | None


class AuditScopeTenant(BaseModel):
    id: uuid.UUID
    name: str


class AuditScopeSite(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str


class AuditScopes(BaseModel):
    """Tenants / sites the caller may filter the audit log by (audit.read scope)."""

    platform: bool
    tenants: list[AuditScopeTenant]
    sites: list[AuditScopeSite]


class SettingsOut(BaseModel):
    trusted_ip_max_per_user: int
    require_admin_totp: bool
    require_admin_trusted_ip: bool
    audit_log_read_access: bool


class SettingsUpdate(BaseModel):
    trusted_ip_max_per_user: int | None = Field(default=None, ge=1, le=100)
    require_admin_totp: bool | None = None
    require_admin_trusted_ip: bool | None = None
    audit_log_read_access: bool | None = None
