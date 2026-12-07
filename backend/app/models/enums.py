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


class TrustPlatform(StrEnum):
    """Trust stores evaluated by the inspection (M3-Q02 P1, 2026-12-07). Java is not included."""

    MICROSOFT = "microsoft"
    APPLE = "apple"
    CHROME = "chrome"
    MOZILLA = "mozilla"
    ANDROID = "android"


class TrustStoreSource(StrEnum):
    """How a trust store version arrived (M3-Q03 S1)."""

    ONLINE = "online"  # downloaded by the worker from the platform's fixed source URL
    UPLOAD = "upload"  # a source file uploaded by a system administrator (offline appliances)


class TrustRefreshResult(StrEnum):
    """Outcome of the latest update attempt of one platform (``trust_store_status``)."""

    CREATED = "created"  # a new version was stored and activated
    UNCHANGED = "unchanged"  # same content as the latest version: nothing stored
    FAILED = "failed"


class InspectionKind(StrEnum):
    """What a ``probe_result`` row inspected (M3 WP-4; M4 adds the push post-check)."""

    ONLINE = "online"  # a server, through the TLS probe
    FILE = "file"  # uploaded certificates (WP-4b)
    VERSION = "version"  # a certificate library version (WP-4b)


class InspectionStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"
    FAILED = "failed"


class InspectionVerdict(StrEnum):
    OK = "ok"
    WARNING = "warning"
    ERROR = "error"


class KeyPairResult(StrEnum):
    """File inspection with a private key: whether key and leaf certificate belong together."""

    MATCH = "match"
    MISMATCH = "mismatch"
