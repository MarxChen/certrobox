"""Roles, permissions and role-scope rules.

Defined in code (not the database) so every change is reviewed and covered by tests.
"""

import uuid
from enum import StrEnum

from app.models.enums import Role


class Permission(StrEnum):
    TENANT_CREATE = "tenant.create"
    TENANT_DELETE = "tenant.delete"
    TENANT_READ = "tenant.read"
    TENANT_UPDATE = "tenant.update"
    SITE_CREATE = "site.create"
    SITE_DELETE = "site.delete"
    SITE_READ = "site.read"
    SITE_UPDATE = "site.update"
    USER_READ = "user.read"
    # Create / edit / disable / delete accounts, reset passwords and TOTP, assign roles.
    USER_MANAGE = "user.manage"
    # Edit other accounts' trusted IP lists.
    TRUSTED_IP_MANAGE = "trusted_ip.manage"
    # Create / edit / delete password policies (system level only with platform scope).
    PASSWORD_POLICY_MANAGE = "password_policy.manage"  # noqa: S105 - a permission name
    # External account sources (SAML / OIDC). System-level sources and email domains need
    # platform scope.
    IDP_MANAGE = "idp.manage"
    AUDIT_READ = "audit.read"
    SETTINGS_MANAGE = "settings.manage"
    # Used from the certificate / push milestones onwards.
    CERT_READ = "cert.read"
    CERT_WRITE = "cert.write"
    CERT_KEY_DOWNLOAD = "cert.key_download"
    PUSH_EXECUTE = "push.execute"
    # Push targets and bindings (M4 WP-2a, 2026-12-08): create / edit / delete them, set device
    # credentials, unlock a target. Reading them needs cert.read, scoped by Site.
    TARGET_MANAGE = "target.manage"
    # Certificate inspection (M3-Q05, 2026-12-07): run inspections, and read their results.
    INSPECT_RUN = "inspect.run"
    INSPECT_READ = "inspect.read"
    # Replacement policies (M3-Q22, 2026-12-07): tenant policies by tenant administrators,
    # platform policies by system administrators; reading needs inspect.read.
    POLICY_MANAGE = "policy.manage"


P = Permission

ROLE_PERMISSIONS: dict[Role, frozenset[Permission]] = {
    Role.SYSTEM_ADMIN: frozenset(Permission),
    Role.TENANT_ADMIN: frozenset(
        {
            P.TENANT_READ,
            P.TENANT_UPDATE,
            P.SITE_CREATE,
            P.SITE_DELETE,
            P.SITE_READ,
            P.SITE_UPDATE,
            P.USER_READ,
            P.USER_MANAGE,
            P.TRUSTED_IP_MANAGE,
            P.PASSWORD_POLICY_MANAGE,
            P.IDP_MANAGE,
            P.AUDIT_READ,
            P.CERT_READ,
            P.CERT_WRITE,
            P.CERT_KEY_DOWNLOAD,
            P.PUSH_EXECUTE,
            P.TARGET_MANAGE,
            P.INSPECT_RUN,
            P.INSPECT_READ,
            P.POLICY_MANAGE,
        }
    ),
    Role.SITE_ADMIN: frozenset(
        {
            P.TENANT_READ,
            P.SITE_READ,
            P.SITE_UPDATE,
            P.CERT_READ,
            P.CERT_WRITE,
            P.CERT_KEY_DOWNLOAD,
            P.PUSH_EXECUTE,
            P.TARGET_MANAGE,
            P.INSPECT_RUN,
            P.INSPECT_READ,
            # M4 W2-c (AUTH-WP-2, 2026-12-08): only their Sites' records.
            P.AUDIT_READ,
        }
    ),
    Role.OPERATOR: frozenset(
        {
            P.TENANT_READ,
            P.SITE_READ,
            P.CERT_READ,
            P.PUSH_EXECUTE,
            P.INSPECT_RUN,
            P.INSPECT_READ,
        }
    ),
    Role.READONLY: frozenset({P.TENANT_READ, P.SITE_READ, P.CERT_READ, P.INSPECT_READ}),
    Role.AUDITOR: frozenset({P.AUDIT_READ}),
}

# Roles subject to the require_admin_totp policy.
ADMIN_ROLES = frozenset({Role.SYSTEM_ADMIN, Role.TENANT_ADMIN, Role.SITE_ADMIN})
# Roles a platform account (tenant_id NULL) may hold; tenant accounts may hold none of these
# at platform scope (auditor is allowed at tenant scope).
PLATFORM_ROLES = frozenset({Role.SYSTEM_ADMIN, Role.AUDITOR})


class AssignmentScopeError(ValueError):
    """The (role, tenant, site) combination is not allowed for this account."""


def validate_assignment_scope(
    role: Role,
    user_tenant_id: uuid.UUID | None,
    site_id: uuid.UUID | None,
    site_tenant_id: uuid.UUID | None,
) -> None:
    """Mirror of the ``role_scope`` CHECK and the tenant-match trigger, with clear error codes.

    The assignment's tenant is always the account's tenant; callers never choose it.
    """
    if user_tenant_id is None:
        if role not in PLATFORM_ROLES:
            raise AssignmentScopeError("platform_account_requires_platform_role")
        if site_id is not None:
            raise AssignmentScopeError("platform_role_cannot_have_site")
        return
    if role is Role.SYSTEM_ADMIN:
        raise AssignmentScopeError("tenant_account_cannot_be_system_admin")
    if role in (Role.TENANT_ADMIN, Role.AUDITOR) and site_id is not None:
        raise AssignmentScopeError("role_is_tenant_wide")
    if role is Role.SITE_ADMIN and site_id is None:
        raise AssignmentScopeError("site_admin_requires_site")
    if site_id is not None and site_tenant_id != user_tenant_id:
        raise AssignmentScopeError("site_not_in_user_tenant")
