"""ORM models. Importing this package registers every table on ``Base.metadata``."""

from app.models.audit import AuditLog
from app.models.auth import LoginChallenge, UserSession
from app.models.certificate import Certificate, CertificateSite, CertVersion, CsrRequest
from app.models.enums import (
    AccountType,
    AuditResult,
    CertSource,
    CsrStatus,
    InspectionKind,
    InspectionStatus,
    InspectionVerdict,
    KeyPairResult,
    ProviderType,
    Role,
    SiteKind,
    TrustPlatform,
    TrustRefreshResult,
    TrustStoreSource,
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
from app.models.inspection import ProbeResultRecord
from app.models.password_policy import PasswordHistory, PasswordPolicy
from app.models.push import PushJob, PushJobStep, PushJobType, PushStatus, PushTrigger
from app.models.replacement_policy import ReplacementPolicy
from app.models.setting import SystemSetting
from app.models.target import Binding, BindingCheck, Target, TargetInventory
from app.models.tenant import Site, Tenant
from app.models.truststore import TrustRoot, TrustStoreEntry, TrustStoreStatus, TrustStoreVersion
from app.models.user import RoleAssignment, User, UserIdentity, UserTrustedIP

__all__ = [
    "AccountType",
    "AuditLog",
    "AuditResult",
    "Binding",
    "BindingCheck",
    "CertSource",
    "CertVersion",
    "Certificate",
    "CertificateSite",
    "CsrRequest",
    "CsrStatus",
    "IdpMetadataCache",
    "InspectionKind",
    "InspectionStatus",
    "InspectionVerdict",
    "KeyPairResult",
    "LoginChallenge",
    "PasswordHistory",
    "PasswordPolicy",
    "ProbeResultRecord",
    "ProviderType",
    "PushJob",
    "PushJobStep",
    "PushJobType",
    "PushStatus",
    "PushTrigger",
    "RateLimitCounter",
    "ReplacementPolicy",
    "Role",
    "RoleAssignment",
    "SamlAssertionSeen",
    "Site",
    "SiteKind",
    "SsoLoginState",
    "SsoTicket",
    "SystemSetting",
    "Target",
    "TargetInventory",
    "Tenant",
    "TenantIdp",
    "TenantIdpDomain",
    "TrustPlatform",
    "TrustRefreshResult",
    "TrustRoot",
    "TrustStoreEntry",
    "TrustStoreSource",
    "TrustStoreStatus",
    "TrustStoreVersion",
    "User",
    "UserIdentity",
    "UserSession",
    "UserTrustedIP",
]
