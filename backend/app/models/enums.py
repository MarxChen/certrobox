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
    """External account sources (``tenant_idp.type``). Local login has no identity row.

    LDAP / RADIUS are future values: add them here and to the CHECK, nothing else changes in
    the table layout (type-specific settings live in ``tenant_idp.config``).
    """

    SAML = "saml"
    OIDC = "oidc"


class AccountType(StrEnum):
    """Local accounts sign in with a password (+ TOTP); external accounts only through an
    external source. Password rules and enforced TOTP never apply to external accounts."""

    LOCAL = "local"
    EXTERNAL = "external"


class AuditResult(StrEnum):
    SUCCESS = "success"
    FAILURE = "failure"


class CertSource(StrEnum):
    """Where a certificate version came from (design v5 data model, ``cert_version``)."""

    UPLOAD = "upload"
    SELF_SIGNED = "self_signed"
    CSR = "csr"


class CsrStatus(StrEnum):
    """State of a ``csr_request`` (M2-Q12a R1). No automatic expiry in M2."""

    PENDING = "pending"  # waiting for the CA's signed certificate
    COMPLETED = "completed"  # paired with an uploaded certificate (a new version)
    CANCELLED = "cancelled"
