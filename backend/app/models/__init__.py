"""ORM models. Importing this package registers every table on ``Base.metadata``."""

from app.models.audit import AuditLog
from app.models.auth import LoginChallenge, UserSession
from app.models.certificate import Certificate, CertificateSite, CertVersion, CsrRequest
from app.models.enums import (
    AccountType,
    AuditResult,
    CertSource,
    CsrStatus,
    ProviderType,
    Role,
    SiteKind,
)
from app.models.idp import (
    IdpMetadataCache,
    RateLimitCounter,
    SamlAssertionSeen,
    SsoLoginState,
    SsoTicket,
    TenantIdp,
    TenantIdpDomain,
)
from app.models.password_policy import PasswordHistory, PasswordPolicy
from app.models.setting import SystemSetting
from app.models.tenant import Site, Tenant
from app.models.user import RoleAssignment, User, UserIdentity, UserTrustedIP

__all__ = [
    "AccountType",
    "AuditLog",
    "AuditResult",
    "CertSource",
    "CertVersion",
    "Certificate",
    "CertificateSite",
    "CsrRequest",
    "CsrStatus",
    "IdpMetadataCache",
    "LoginChallenge",
    "PasswordHistory",
    "PasswordPolicy",
    "ProviderType",
    "RateLimitCounter",
    "Role",
    "RoleAssignment",
    "SamlAssertionSeen",
    "Site",
    "SiteKind",
    "SsoLoginState",
    "SsoTicket",
    "SystemSetting",
    "Tenant",
    "TenantIdp",
    "TenantIdpDomain",
    "User",
    "UserIdentity",
    "UserSession",
    "UserTrustedIP",
]
