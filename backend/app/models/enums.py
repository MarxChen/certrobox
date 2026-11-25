"""String enums, stored as VARCHAR + CHECK (not native PG enums) so adding values is simple."""

from enum import StrEnum


class SiteKind(StrEnum):
    DATACENTER = "datacenter"
    LOCATION = "location"
    UNIT = "unit"


class Role(StrEnum):
    SYSTEM_ADMIN = "system_admin"
    TENANT_ADMIN = "tenant_admin"
    SITE_ADMIN = "site_admin"
    OPERATOR = "operator"
    READONLY = "readonly"
    AUDITOR = "auditor"


class ProviderType(StrEnum):
    """External identity providers (implemented in M1c). Local login has no identity row."""

    SAML = "saml"
    OIDC = "oidc"


class AuditResult(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"
