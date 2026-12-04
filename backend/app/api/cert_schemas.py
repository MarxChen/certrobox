"""Request / response models for the certificate library API (M2 WP-3)."""

import base64
import binascii
import uuid
from datetime import datetime
from typing import Annotated, Any

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    SecretStr,
    StringConstraints,
)

from app.certs.export import KeyFormat, PfxAlgorithm
from app.models.certificate import NAME_MAX

# Base64 of the largest allowed import (cert_import_max_bytes ≤ 1 MiB), with some room for
# line breaks. The real limit is checked on the decoded bytes (M2-Q23 settings).
_B64_MAX = 1_500_000
# Upper bound for a whole JSON import request; nginx enforces the same on the way in.
IMPORT_BODY_MAX = 2 * 1024 * 1024


def _decode_b64(value: object) -> bytes:
    # Fixed messages: the validation error handler never echoes the input either.
    if not isinstance(value, str):
        raise ValueError("expected a base64 string")
    if len(value) > _B64_MAX:
        raise ValueError("file too large")
    try:
        return base64.b64decode("".join(value.split()), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid base64") from None


Base64Bytes = Annotated[bytes, BeforeValidator(_decode_b64)]
CertName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=NAME_MAX)
]
Tag = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]


class UploadFile(BaseModel):
    """One uploaded file, base64-encoded. File names are not taken (never stored or audited)."""

    model_config = ConfigDict(extra="forbid")

    data: Base64Bytes


class _Upload(BaseModel):
    files: list[UploadFile] = Field(min_length=1, max_length=50)
    # PFX / encrypted private key password: used to decrypt only, never stored or audited.
    password: SecretStr | None = Field(default=None, max_length=4096)

    def file_bytes(self) -> tuple[bytes, ...]:
        return tuple(f.data for f in self.files)

    def password_text(self) -> str | None:
        return None if self.password is None else self.password.get_secret_value()


class CertificateCreate(_Upload):
    model_config = ConfigDict(extra="forbid")

    # Required for system administrators; others may omit it when they write to one tenant.
    tenant_id: uuid.UUID | None = None
    name: CertName
    tags: list[Tag] = Field(default_factory=list, max_length=50)
    # No Site: shared by the whole tenant (M2-Q08 C-1).
    site_ids: list[uuid.UUID] = Field(default_factory=list, max_length=100)
    expiry_notify_days: int | None = Field(default=None, ge=1, le=3650)


class VersionCreate(_Upload):
    model_config = ConfigDict(extra="forbid")


class CertificateUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: CertName | None = None
    tags: list[Tag] | None = Field(default=None, max_length=50)
    site_ids: list[uuid.UUID] | None = Field(default=None, max_length=100)
    expiry_notify_days: int | None = Field(default=None, ge=1, le=3650)


class CurrentVersionSet(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version_id: uuid.UUID


class FindingOut(BaseModel):
    code: str
    severity: str
    fingerprint: str | None
    detail: dict[str, Any]


class VersionOut(BaseModel):
    id: uuid.UUID
    version_no: int
    is_current: bool
    fingerprint_sha256: str
    subject_dn: str
    issuer_dn: str
    serial_number: str
    not_before: datetime
    not_after: datetime
    san: list[dict[str, Any]]
    # Intermediates stored with the version (the root is never stored).
    chain_length: int
    source: str
    key_reused: bool
    created_at: datetime


class CertificateOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    name: str
    tags: list[str]
    site_ids: list[uuid.UUID]
    expiry_notify_days: int | None
    current_version: VersionOut | None
    created_at: datetime
    updated_at: datetime


class CertificatePage(BaseModel):
    items: list[CertificateOut]
    total: int


class ImportResult(BaseModel):
    certificate: CertificateOut
    version: VersionOut
    # Warnings and information (rejections answer 422 instead).
    findings: list[FindingOut]


class ImportOptions(BaseModel):
    # Private key upload (M2-Q13). Off: new certificates cannot be imported, and a new version
    # can only reuse a previous version's key.
    private_key_upload_enabled: bool
    max_bytes: int
    max_files: int
    max_certs: int
    password_max_length: int


# --- download (M2 WP-4) ------------------------------------------------------------------

# Justification for a private key download (M2-Q20): required, 1-500 characters after trimming.
# Checked in the route, inside the audited block, so an empty or long reason is audited too.
REASON_MAX = 500


class KeyDownloadRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    format: KeyFormat
    reason: str = Field(default="", max_length=4 * REASON_MAX)
    # Length is checked in the route (M2-Q21: 12-128) for the same reason as ``reason``.
    pfx_password: SecretStr | None = Field(default=None, max_length=1024)
    pfx_algorithm: PfxAlgorithm = PfxAlgorithm.AES256


class ChainCertOut(BaseModel):
    subject_dn: str
    fingerprint_sha256: str
    not_after: datetime
    # stored (already in the version), tenant (another version of the tenant), aia (downloaded).
    source: str


class AiaAttemptOut(BaseModel):
    url: str
    host: str | None
    # ok, aia_unsupported_scheme, egress_not_allowed, egress_unreachable, egress_timeout,
    # aia_http_error, aia_too_large, aia_unparseable, aia_too_many_redirects.
    code: str


class ChainCompletionResult(BaseModel):
    """M2 WP-5. Only the version's stored chain may change (leaf, key and number never do)."""

    changed: bool
    root_reached: bool
    # Intermediates, leaf's issuer first; the root is never stored.
    before: list[ChainCertOut]
    after: list[ChainCertOut]
    root: ChainCertOut | None
    aia: list[AiaAttemptOut]
    # Warnings and information about the new chain.
    findings: list[FindingOut]
    # Tenant / AIA candidates that failed the certificate checks and were not used.
    excluded: list[FindingOut]
    version: VersionOut


class DownloadOptions(BaseModel):
    # Private key download (M2-Q13c). Off: key, bundle and PFX answer 403; public formats work.
    private_key_download_enabled: bool
    pfx_password_min_length: int
    pfx_password_max_length: int
    pfx_algorithms: list[str]
    reason_max_length: int
    reauth_max_age_minutes: int
