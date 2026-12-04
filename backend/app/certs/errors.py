"""Fixed issue codes for certificate import (M2 WP-2).

Codes and details are safe to show, log and audit: details only ever hold limits, counts,
file positions, PEM labels and certificate names/fingerprints, never key material or passwords.
"""

from dataclasses import dataclass, field
from enum import StrEnum

DetailValue = str | int | bool


class Severity(StrEnum):
    # Not imported; nothing is stored (M2-Q09 "拒絕").
    REJECT = "reject"
    # Imported; listed in the import result and the audit details (M2-Q09 "警告").
    WARNING = "warning"
    # Informational only.
    INFO = "info"


class IssueCode(StrEnum):
    # --- input and limits (M2-Q23) ---
    IMPORT_TOO_LARGE = "import_too_large"
    TOO_MANY_FILES = "too_many_files"
    TOO_MANY_CERTIFICATES = "too_many_certificates"
    PASSWORD_TOO_LONG = "password_too_long"  # noqa: S105 - an issue code, not a secret
    RSA_KEY_TOO_LARGE = "rsa_key_too_large"
    KDF_ITERATIONS_TOO_HIGH = "kdf_iterations_too_high"
    SCRYPT_PARAMETERS_TOO_HIGH = "scrypt_parameters_too_high"
    # The parsing process ran out of CPU time or memory (M2 WP-3, app.certs.isolation).
    PARSE_RESOURCE_LIMIT = "parse_resource_limit"
    # --- parsing (M2-Q09 #1, M2-Q10) ---
    EMPTY_IMPORT = "empty_import"
    UNPARSEABLE = "unparseable"
    UNSUPPORTED_PEM_BLOCK = "unsupported_pem_block"
    UNSUPPORTED_ENCRYPTION = "unsupported_encryption"
    PASSWORD_REQUIRED = "password_required"  # noqa: S105 - an issue code, not a secret
    WRONG_PASSWORD = "wrong_password"  # noqa: S105 - an issue code, not a secret
    MULTIPLE_PRIVATE_KEYS = "multiple_private_keys"
    DUPLICATE_CERTIFICATE = "duplicate_certificate"
    # --- policy (M2-Q09, M2-Q10 (a)) ---
    NO_LEAF_CERTIFICATE = "no_leaf_certificate"
    MULTIPLE_LEAF_CERTIFICATES = "multiple_leaf_certificates"
    PRIVATE_KEY_MISSING = "private_key_missing"
    PRIVATE_KEY_MISMATCH = "private_key_mismatch"
    EXPIRED = "expired"
    NOT_YET_VALID = "not_yet_valid"
    EXPIRING_SOON = "expiring_soon"
    WEAK_SIGNATURE_ALGORITHM = "weak_signature_algorithm"
    UNSUPPORTED_SIGNATURE_ALGORITHM = "unsupported_signature_algorithm"
    RSA_KEY_TOO_SMALL = "rsa_key_too_small"
    UNSUPPORTED_KEY_TYPE = "unsupported_key_type"
    LEAF_WITHOUT_SAN = "leaf_without_san"
    # --- chain building (M2-Q06a B, M2-Q06d) ---
    MISSING_INTERMEDIATE = "missing_intermediate"
    SIGNATURE_MISMATCH = "signature_mismatch"
    CROSS_CERTIFICATE = "cross_certificate"
    UNRELATED_CERTIFICATE = "unrelated_certificate"
    ROOT_NOT_STORED = "root_not_stored"


@dataclass(frozen=True, slots=True)
class Finding:
    code: IssueCode
    severity: Severity
    # SHA-256 fingerprint (lowercase hex) of the certificate concerned, when there is one.
    fingerprint: str | None = None
    detail: dict[str, DetailValue] = field(default_factory=dict)


class CertImportError(Exception):
    """The input cannot be imported at all (parsing or a limit); nothing was evaluated further.

    The message is the code alone, so a traceback or log line never carries input content.
    """

    def __init__(self, code: IssueCode, **detail: DetailValue) -> None:
        super().__init__(code.value)
        self.code = code
        self.detail: dict[str, DetailValue] = detail

    def as_finding(self) -> Finding:
        return Finding(self.code, Severity.REJECT, None, dict(self.detail))
