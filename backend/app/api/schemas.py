"""Request / response models for the REST API."""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    EmailStr,
    Field,
    SecretStr,
    StrictBool,
    StringConstraints,
    ValidationError,
    model_validator,
)

from app.auth.login_flow import LoginStatus
from app.auth.passwords import MAX_PASSWORD_LENGTH
from app.models import AccountType, AuditResult, ProviderType, Role, SiteKind
from app.models import password_policy as pp
from app.services.passwords import PolicySource
from app.services.system_settings import MAX_PUBLIC_EMAIL_DOMAINS, MAX_WILDCARD_SUBDOMAINS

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
    # SSO only: the same-origin path the login was started from.
    redirect: str | None = None


class AuthOptions(BaseModel):
    """Public: whether the login page asks for the identifier first. Nothing more is revealed
    (no source names or counts)."""

    sso_enabled: bool


class DiscoverRequest(BaseModel):
    identifier: str = Field(min_length=1, max_length=320)


class IdpChoice(BaseModel):
    idp_id: uuid.UUID
    idp_name: str
    idp_type: ProviderType


class DiscoverResponse(BaseModel):
    """``password``: the password field. ``sso``: the one source (``idp_*``). ``sso_choice``:
    the account's customer has several enabled sources; ``idps`` lists only those."""

    next: Literal["password", "sso", "sso_choice"]
    idp_id: uuid.UUID | None = None
    idp_name: str | None = None
    idp_type: ProviderType | None = None
    idps: list[IdpChoice] | None = None


class SsoCompleteRequest(BaseModel):
    ticket: str = Field(min_length=1, max_length=200)


class TotpLoginRequest(BaseModel):
    challenge_token: str = Field(min_length=1, max_length=200)
    code: str = TotpCode


class TotpCodeRequest(BaseModel):
    code: str = TotpCode


class ReauthRequest(BaseModel):
    """Exactly one of ``code`` (TOTP) or ``password`` (local accounts without TOTP, M2-Q03 C)."""

    code: str | None = Field(default=None, min_length=6, max_length=6, pattern=r"^\d{6}$")
    password: SecretStr | None = Field(default=None, min_length=1, max_length=MAX_PASSWORD_LENGTH)

    @model_validator(mode="after")
    def _one_method(self) -> "ReauthRequest":
        if (self.code is None) == (self.password is None):
            raise ValueError("exactly one of code or password is required")
        return self


class TotpSetupResponse(BaseModel):
    secret: str
    otpauth_uri: str


class PasswordChangeRequest(BaseModel):
    current_password: str = Password
    new_password: str = Password


class PasswordResetRequest(BaseModel):
    """Exactly one of ``new_password`` and ``generate``."""

    new_password: str | None = Field(default=None, min_length=1, max_length=MAX_PASSWORD_LENGTH)
    # Generate a password that satisfies the account's policy; returned once, never stored.
    generate: bool = False
    require_password_change: bool = True

    @model_validator(mode="after")
    def _one_source(self) -> "PasswordResetRequest":
        if (self.new_password is None) == (not self.generate):
            raise ValueError("give either new_password or generate=true")
        return self


class PasswordResetResponse(BaseModel):
    # Only when generate=true. Shown once: it is not stored, logged or audited anywhere.
    generated_password: str | None = None


# --- me / users ----------------------------------------------------------------------


class GrantOut(BaseModel):
    role: Role
    tenant_id: uuid.UUID | None
    site_id: uuid.UUID | None
    # Permissions this grant gives within its scope (lets the UI mirror Principal checks).
    permissions: list[str] = []


ThemePreference = Literal["system", "dark", "light"]
TableDensity = Literal["compact", "comfortable"]
# How the certificate topology opens: fitted to the view, or at a zoom percentage the user set
# with "set current zoom as default" (M5 WP-2g G-1; WP-2f stored "75" / "100", which still read
# as 75 / 100). The range is the canvas's own zoom limits.
TopologyZoomPercent = Annotated[int, Field(ge=20, le=200)]
TopologyZoom = Literal["fit"] | TopologyZoomPercent
# Keys of lists (e.g. "audit_log") and of their columns, as defined by the frontend.
PrefKey = Annotated[str, StringConstraints(pattern=r"^[a-z][a-z0-9_]{0,49}$")]
ColumnWidth = Annotated[int, Field(ge=40, le=2000)]
MAX_TABLE_LAYOUTS = 20
MAX_TABLE_COLUMNS = 64


class TableColumnPref(BaseModel):
    model_config = ConfigDict(extra="forbid")

    key: PrefKey
    # Shown in the table.
    visible: bool
    # Included in exports (None for lists without an export).
    export: bool | None = None


class TableLayout(BaseModel):
    """Column order (list order), visibility and widths of one list. Not a security setting."""

    model_config = ConfigDict(extra="forbid")

    columns: list[TableColumnPref] = Field(default_factory=list, max_length=MAX_TABLE_COLUMNS)
    widths: dict[PrefKey, ColumnWidth] = Field(default_factory=dict, max_length=MAX_TABLE_COLUMNS)

    @model_validator(mode="after")
    def _unique_keys(self) -> "TableLayout":
        keys = [c.key for c in self.columns]
        if len(keys) != len(set(keys)):
            raise ValueError("duplicate column key")
        return self


class UserPreferences(BaseModel):
    """Personal UI preferences; unknown or invalid stored keys fall back to the defaults."""

    model_config = ConfigDict(extra="forbid")

    theme: ThemePreference = "system"
    table_density: TableDensity = "compact"
    # The side menu shows icons only (collapsed); saved from wide screens only.
    sidebar_collapsed: StrictBool = False
    topology_zoom: TopologyZoom = "fit"
    tables: dict[PrefKey, TableLayout] = Field(default_factory=dict, max_length=MAX_TABLE_LAYOUTS)
    # When the notification bell was last opened (UI v2 WP-5, V2-Q6 A); set by the server only
    # (POST /api/notifications/seen), not through PATCH /api/me/preferences.
    notifications_seen_at: datetime | None = None

    @classmethod
    def from_stored(cls, stored: dict[str, Any] | None) -> "UserPreferences":
        prefs = cls()
        for name, value in (stored or {}).items():
            if name not in cls.model_fields:
                continue
            if name == "tables":
                value = _valid_tables(value)
            try:
                prefs = cls.model_validate({**prefs.model_dump(), name: value})
            except ValidationError:
                continue
        return prefs


def _valid_tables(value: object) -> dict[str, Any]:
    """Stored table layouts, dropping each one that no longer validates."""
    if not isinstance(value, dict):
        return {}
    out: dict[str, Any] = {}
    for key, layout in list(value.items())[:MAX_TABLE_LAYOUTS]:
        try:
            out[key] = UserPreferences.model_validate({"tables": {key: layout}}).tables[key]
        except ValidationError:
            continue
    return out


class UserPreferencesUpdate(BaseModel):
    """Partial update: only the fields present are changed.

    ``tables`` is merged per list: a layout replaces that list's stored layout, ``null`` removes
    it (back to the defaults); lists not mentioned are kept.
    """

    model_config = ConfigDict(extra="forbid")

    theme: ThemePreference | None = None
    table_density: TableDensity | None = None
    sidebar_collapsed: StrictBool | None = None
    topology_zoom: TopologyZoom | None = None
    tables: dict[PrefKey, TableLayout | None] | None = Field(
        default=None, max_length=MAX_TABLE_LAYOUTS
    )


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
    # None for SSO-only accounts and policies without an expiry.
    password_expires_at: datetime | None = None
    # Inside the policy's reminder window before expiry.
    password_expiry_reminder: bool = False
    # TOTP is required for this account (by the password policy, require_admin_totp, or the
    # external source it signed in through), so it cannot be switched off.
    totp_required: bool = False
    account_type: AccountType = AccountType.LOCAL
    # Idle logout in force for this account (the server enforces it; the UI warns before it),
    # where it comes from ("tenant" or "platform"), and the platform default (shown on the
    # customer page as the value used when the customer sets none).
    session_idle_minutes: int = 30
    session_idle_source: Literal["tenant", "platform"] = "platform"
    session_idle_platform_minutes: int = 30


class UserOut(ORMModel):
    id: uuid.UUID
    tenant_id: uuid.UUID | None
    account_type: AccountType
    username: str
    email: str | None
    display_name: str | None
    is_active: bool
    totp_enabled: bool
    must_change_password: bool
    can_edit_own_trusted_ips: bool
    locked_until: datetime | None
    last_login_at: datetime | None
    # None = inherits the tenant default, then the system default.
    password_policy_id: uuid.UUID | None
    password_changed_at: datetime
    created_at: datetime


class RoleAssignmentCreate(BaseModel):
    role: Role
    # The tenant is always the account's own tenant; only the site can be chosen.
    site_id: uuid.UUID | None = None


class UserCreate(BaseModel):
    """A new account. Local: exactly one of ``password`` and ``generate_password``. External:
    neither (it signs in through an external source), and ``email`` is required (used to bind
    the account on its first external login).

    Copying an account (``copied_from``) only pre-fills the form on the client; the server
    still validates every field here, and copies nothing but the trusted IP list (when
    ``copy_trusted_ips``) itself. TOTP, login history and lockout state are never copied.
    """

    model_config = ConfigDict(extra="forbid")

    username: str = Username
    account_type: AccountType = AccountType.LOCAL
    password: str | None = Field(default=None, min_length=1, max_length=MAX_PASSWORD_LENGTH)
    # Generate an initial password under the account's policy; returned once, never stored.
    generate_password: bool = False
    # None creates a platform account (system administrators only).
    tenant_id: uuid.UUID | None = None
    # None = inherit (tenant default, then system default).
    password_policy_id: uuid.UUID | None = None
    display_name: str | None = Field(default=None, max_length=200)
    email: EmailStr | None = None
    can_edit_own_trusted_ips: bool = False
    # Assigned with the account, under the same rules as POST /api/users/{id}/roles.
    roles: list[RoleAssignmentCreate] = Field(default_factory=list, max_length=20)
    # The account this one was copied from (same tenant; recorded in the audit log).
    copied_from: uuid.UUID | None = None
    # Copy the source account's trusted IP list (requires copied_from).
    copy_trusted_ips: bool = False

    @model_validator(mode="after")
    def _one_password_source(self) -> "UserCreate":
        if self.account_type is AccountType.EXTERNAL:
            if self.password is not None or self.generate_password:
                raise ValueError("external accounts have no local password")
            if self.email is None:
                raise ValueError("external accounts need an email")
        elif (self.password is None) == (not self.generate_password):
            raise ValueError("give either password or generate_password=true")
        if self.copy_trusted_ips and self.copied_from is None:
            raise ValueError("copy_trusted_ips requires copied_from")
        return self


class UserCreated(UserOut):
    # Only when generate_password=true. Shown once: it is not stored, logged or audited.
    generated_password: str | None = None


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


# --- password policies ------------------------------------------------------------------


def _range(bounds: tuple[int, int]) -> Any:
    return Field(ge=bounds[0], le=bounds[1])


class PasswordRules(BaseModel):
    """The rule values of a policy (also the rules actually enforced for an account)."""

    min_length: Annotated[int, _range(pp.MIN_LENGTH_RANGE)]
    min_upper: Annotated[int, _range(pp.CLASS_MIN_RANGE)] = 0
    min_lower: Annotated[int, _range(pp.CLASS_MIN_RANGE)] = 0
    min_digit: Annotated[int, _range(pp.CLASS_MIN_RANGE)] = 0
    min_symbol: Annotated[int, _range(pp.CLASS_MIN_RANGE)] = 0
    max_age_days: Annotated[int, _range(pp.MAX_AGE_RANGE)] = 0
    expiry_reminder_days: Annotated[int, _range(pp.REMINDER_RANGE)] = 0
    history_count: Annotated[int, _range(pp.HISTORY_RANGE)] = 0
    lockout_max_failures: Annotated[int, _range(pp.LOCKOUT_FAILURES_RANGE)]
    lockout_minutes: Annotated[int, _range(pp.LOCKOUT_MINUTES_RANGE)]
    check_common_passwords: bool = True
    check_username: bool = True
    require_totp: bool = False


PolicyName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
PolicyDescription = Annotated[str, StringConstraints(strip_whitespace=True, max_length=1000)]


class PasswordPolicyCreate(PasswordRules):
    model_config = ConfigDict(extra="forbid")

    name: PolicyName
    description: PolicyDescription | None = None
    # None = system level (system administrators only).
    tenant_id: uuid.UUID | None = None
    is_default: bool = False


class PasswordPolicyCopy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # Where the copy goes. Omitted: the source's own level when the caller manages it,
    # otherwise the caller's tenant (a tenant administrator copying a system-level policy).
    tenant_id: uuid.UUID | None = None


class PasswordPolicyUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: PolicyName | None = None
    # "" clears it.
    description: PolicyDescription | None = None
    min_length: Annotated[int, _range(pp.MIN_LENGTH_RANGE)] | None = None
    min_upper: Annotated[int, _range(pp.CLASS_MIN_RANGE)] | None = None
    min_lower: Annotated[int, _range(pp.CLASS_MIN_RANGE)] | None = None
    min_digit: Annotated[int, _range(pp.CLASS_MIN_RANGE)] | None = None
    min_symbol: Annotated[int, _range(pp.CLASS_MIN_RANGE)] | None = None
    max_age_days: Annotated[int, _range(pp.MAX_AGE_RANGE)] | None = None
    expiry_reminder_days: Annotated[int, _range(pp.REMINDER_RANGE)] | None = None
    history_count: Annotated[int, _range(pp.HISTORY_RANGE)] | None = None
    lockout_max_failures: Annotated[int, _range(pp.LOCKOUT_FAILURES_RANGE)] | None = None
    lockout_minutes: Annotated[int, _range(pp.LOCKOUT_MINUTES_RANGE)] | None = None
    check_common_passwords: bool | None = None
    check_username: bool | None = None
    require_totp: bool | None = None
    # true makes it the default of its level; false (tenant policies only) falls back to the
    # system default.
    is_default: bool | None = None
    # Mark every local account this policy governs as having to change its password.
    require_password_change: bool = False


class PasswordPolicyOut(PasswordRules, ORMModel):
    id: uuid.UUID
    tenant_id: uuid.UUID | None
    name: str
    description: str | None
    is_default: bool
    created_at: datetime
    updated_at: datetime
    # Accounts assigned this policy explicitly (inheriting accounts are not counted).
    user_count: int = 0
    # Rules looser than the current system default; the stricter value is enforced.
    looser_than_system_default: list[str] = []


class EffectivePasswordPolicy(BaseModel):
    """What applies to one account. ``applies`` is false for SSO-only accounts."""

    applies: bool
    policy: PasswordPolicyOut | None = None
    source: PolicySource | None = None
    rules: PasswordRules | None = None
    password_changed_at: datetime | None = None
    password_expires_at: datetime | None = None
    password_expiry_reminder: bool = False


class UserPolicyAssign(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # None = inherit (tenant default, then system default).
    policy_id: uuid.UUID | None
    require_password_change: bool = False


# --- tenants / sites -------------------------------------------------------------------


class TenantOut(ORMModel):
    id: uuid.UUID
    name: str
    contact: str | None
    expiry_threshold_days: int
    expiry_urgent_days: int
    # None: the platform default applies.
    session_idle_minutes: int | None
    created_at: datetime


class TenantCreate(BaseModel):
    name: str = Field(min_length=1, max_length=200)
    contact: str | None = Field(default=None, max_length=2000)
    expiry_threshold_days: int = Field(default=30, ge=1, le=365)
    # Omitted: 7 days, or the threshold when that is smaller (Q-27 E2).
    expiry_urgent_days: int | None = Field(default=None, ge=1, le=365)
    # Omitted or null: follow the platform default.
    session_idle_minutes: int | None = Field(default=None, ge=1, le=480)


class TenantUpdate(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=200)
    contact: str | None = Field(default=None, max_length=2000)
    expiry_threshold_days: int | None = Field(default=None, ge=1, le=365)
    # Must not exceed the threshold after the update (422 urgent_days_above_threshold).
    expiry_urgent_days: int | None = Field(default=None, ge=1, le=365)
    # Unlike the fields above, an explicit null is a change: back to the platform default.
    # Leaving the field out keeps the current value.
    session_idle_minutes: int | None = Field(default=None, ge=1, le=480)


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
    # Hash chain (also in the CSV export) so the table can show it.
    prev_hash: str
    hash: str
    # Current names (None once the tenant / site is deleted); not part of the hashed record.
    tenant_name: str | None = None
    site_name: str | None = None
    # Push target and certificate the record is about (``app.audit.related``); not hashed.
    target_name: str | None = None
    certificate_name: str | None = None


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


Domain = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        min_length=3,
        max_length=253,
        pattern=r"^@?([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,63}\.?$",
    ),
]
# One DNS label (a subdomain checked for "*.example.com", M3 WP-4).
DnsLabel = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        min_length=1,
        max_length=63,
        pattern=r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$",
    ),
]


class SettingsOut(BaseModel):
    trusted_ip_max_per_user: int
    session_idle_minutes: int
    require_admin_totp: bool
    require_admin_trusted_ip: bool
    audit_log_read_access: bool
    public_email_domains: list[str]
    cert_import_max_bytes: int
    cert_import_max_files: int
    cert_import_max_certs: int
    cert_rsa_max_bits: int
    cert_pbkdf2_max_iterations: int
    cert_scrypt_max_n_log2: int
    cert_scrypt_max_r: int
    cert_scrypt_max_p: int
    cert_password_max_length: int
    truststore_auto_update: bool
    truststore_max_bytes: int
    inspection_wildcard_subdomains: list[str]
    push_retry_minutes: int
    push_cleanup_days: int


class SettingsUpdate(BaseModel):
    trusted_ip_max_per_user: int | None = Field(default=None, ge=1, le=100)
    # Platform idle logout (minutes); tenants may override it (approved 2026-12-10).
    session_idle_minutes: int | None = Field(default=None, ge=1, le=480)
    require_admin_totp: bool | None = None
    require_admin_trusted_ip: bool | None = None
    audit_log_read_access: bool | None = None
    # Replaces the whole list (normalized, de-duplicated and sorted on save).
    public_email_domains: list[Domain] | None = Field(
        default=None, max_length=MAX_PUBLIC_EMAIL_DOMAINS
    )
    # Certificate import limits (M2-Q23). The upper bounds keep the protection: above 1 MB an
    # upload (private key included) is spooled to a temporary file on disk; the KDF bounds keep
    # a single import from tying up the server.
    cert_import_max_bytes: int | None = Field(default=None, ge=65_536, le=1_048_576)
    cert_import_max_files: int | None = Field(default=None, ge=1, le=50)
    cert_import_max_certs: int | None = Field(default=None, ge=2, le=64)
    cert_rsa_max_bits: int | None = Field(default=None, ge=4096, le=16_384)
    cert_pbkdf2_max_iterations: int | None = Field(default=None, ge=10_000, le=10_000_000)
    cert_scrypt_max_n_log2: int | None = Field(default=None, ge=14, le=20)
    cert_scrypt_max_r: int | None = Field(default=None, ge=1, le=16)
    cert_scrypt_max_p: int | None = Field(default=None, ge=1, le=4)
    cert_password_max_length: int | None = Field(default=None, ge=64, le=4096)
    # Trust stores (M3 WP-1). Published lists are a few MB at most; the cap bounds what the
    # worker downloads and parses.
    truststore_auto_update: bool | None = None
    truststore_max_bytes: int | None = Field(default=None, ge=1_048_576, le=16_777_216)
    # Online inspection (M3 WP-4): replaces the whole list; duplicates are dropped on save.
    inspection_wildcard_subdomains: list[DnsLabel] | None = Field(
        default=None, min_length=1, max_length=MAX_WILDCARD_SUBDOMAINS
    )
    # Push (M4 W2-d): delay of the one automatic retry.
    push_retry_minutes: int | None = Field(default=None, ge=5, le=1440)
    # Delayed cleanup (M4-Q09): days after a successful push.
    push_cleanup_days: int | None = Field(default=None, ge=1, le=365)


# --- external account sources ----------------------------------------------------------

IdpName = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=200)]
DefaultRole = Literal["readonly", "operator", "auditor"]


class IdpRedirectUrls(BaseModel):
    """What to enter at the IdP (SAML: entity ID / ACS / metadata; OIDC: redirect URI)."""

    entity_id: str | None = None
    acs_url: str | None = None
    metadata_url: str | None = None
    redirect_uri: str | None = None


class IdpCertInfo(BaseModel):
    subject: str
    not_after: datetime


class IdpDocumentStatus(BaseModel):
    fetched_at: datetime
    expires_at: datetime


class IdpOut(BaseModel):
    id: uuid.UUID
    # None = system level (platform accounts).
    tenant_id: uuid.UUID | None
    tenant_name: str | None
    type: ProviderType
    name: str
    enabled: bool
    # Every required setting and secret is present (only then can it be enabled).
    configured: bool
    missing: list[str]
    # Type-specific settings (never secrets).
    config: dict[str, Any]
    # Names of the secrets that are set; the values are never returned.
    secrets_set: list[str]
    domains: list[str]
    auto_create: bool
    default_role: Role
    role_mappings: list[dict[str, Any]]
    require_totp: bool
    cert_not_after: datetime | None
    created_at: datetime
    updated_at: datetime
    redirect_urls: IdpRedirectUrls
    # Direct sign-in link (bookmarkable; also what the login page uses).
    login_url: str
    sp_cert: IdpCertInfo | None = None
    idp_certs: list[IdpCertInfo] = []
    discovery: IdpDocumentStatus | None = None


class IdpCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    type: ProviderType
    name: IdpName
    # None = system level (platform scope only).
    tenant_id: uuid.UUID | None = None


class IdpUpdate(BaseModel):
    """Partial update. ``config`` is merged into the stored settings and validated per type.
    ``client_secret`` is write-only (OIDC); "" removes it."""

    model_config = ConfigDict(extra="forbid")

    name: IdpName | None = None
    enabled: bool | None = None
    # Platform scope only (a domain decides which tenant an email signs in to).
    domains: list[Domain] | None = Field(default=None, max_length=50)
    auto_create: bool | None = None
    default_role: DefaultRole | None = None
    role_mappings: list[dict[str, Any]] | None = Field(default=None, max_length=50)
    require_totp: bool | None = None
    config: dict[str, Any] | None = None
    # SAML: IdP metadata XML (entity ID, SSO URL and signing certificates are taken from it).
    saml_metadata_xml: str | None = Field(default=None, max_length=1_000_000)
    client_secret: str | None = Field(default=None, max_length=4000)


class UserIdentityOut(BaseModel):
    id: uuid.UUID
    idp_id: uuid.UUID
    idp_name: str
    idp_type: ProviderType
    subject: str
    email: str | None
    last_login_at: datetime | None
    created_at: datetime
