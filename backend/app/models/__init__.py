"""ORM models. Importing this package registers every table on ``Base.metadata``."""

from app.models.audit import AuditLog
from app.models.auth import LoginChallenge, UserSession
from app.models.enums import AuditResult, ProviderType, Role, SiteKind
from app.models.password_policy import PasswordHistory, PasswordPolicy
from app.models.setting import SystemSetting
from app.models.tenant import Site, Tenant
from app.models.user import RoleAssignment, User, UserIdentity, UserTrustedIP

__all__ = [
    "AuditLog",
    "AuditResult",
    "LoginChallenge",
    "PasswordHistory",
    "PasswordPolicy",
    "ProviderType",
    "Role",
    "RoleAssignment",
    "Site",
    "SiteKind",
    "SystemSetting",
    "Tenant",
    "User",
    "UserIdentity",
    "UserSession",
    "UserTrustedIP",
]
