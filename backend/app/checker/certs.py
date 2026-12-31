"""Per-certificate rules of the inspection (02 section 5.3) and the certificate summary.

The checks themselves are M2's import policy (``app.certs.policy.check_certificate``); only the
levels differ. An inspection reports, it never rejects:

| Check (M2 code)                         | Leaf / intermediate | Root (self-signed) |
| --------------------------------------- | ------------------- | ------------------ |
| expired                                 | error               | warning            |
| not_yet_valid                           | error               | error              |
| expiring_soon                           | warning             | warning            |
| rsa_key_too_small, unsupported_key_type | error               | error              |
| weak / unsupported signature algorithm  | error               | not checked        |

Added for the inspection: a leaf whose Extended Key Usage does not allow TLS servers
(``leaf_not_server_auth``, error).
"""

import base64
import warnings
from datetime import datetime

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed448, ed25519, rsa
from cryptography.utils import CryptographyDeprecationWarning
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.certs.errors import IssueCode
from app.certs.parse import fingerprint
from app.certs.policy import CertRole, check_certificate, is_ca
from app.checker.hostname import san_names
from app.checker.report import CertInfo, CheckFinding, InspectionReport, Severity

LEAF_NOT_SERVER_AUTH = "leaf_not_server_auth"

_LEVELS: dict[IssueCode, Severity] = {
    IssueCode.EXPIRED: "error",
    IssueCode.NOT_YET_VALID: "error",
    IssueCode.EXPIRING_SOON: "warning",
    IssueCode.RSA_KEY_TOO_SMALL: "error",
    IssueCode.UNSUPPORTED_KEY_TYPE: "error",
    IssueCode.WEAK_SIGNATURE_ALGORITHM: "error",
    IssueCode.UNSUPPORTED_SIGNATURE_ALGORITHM: "error",
}
# SAN problems are reported by the host name rule.
_SKIPPED = frozenset({IssueCode.LEAF_WITHOUT_SAN})
SAN_RECORD_MAX = 100


def is_self_signed(cert: x509.Certificate) -> bool:
    return cert.subject == cert.issuer


def certificate_findings(
    cert: x509.Certificate,
    role: CertRole,
    *,
    now: datetime,
    expiring_within_days: int | None,
) -> list[CheckFinding]:
    findings: list[CheckFinding] = []
    for f in check_certificate(cert, role, now=now, expiring_within_days=expiring_within_days):
        if f.code in _SKIPPED:
            continue
        severity = _LEVELS.get(f.code, "warning")
        if f.code is IssueCode.EXPIRED and role is CertRole.ROOT:
            severity = "warning"
        findings.append(
            CheckFinding(
                code=f.code.value,
                severity=severity,
                sha256=f.fingerprint,
                detail=dict(f.detail),
            )
        )
    if role is CertRole.LEAF and not allows_server_auth(cert):
        findings.append(
            CheckFinding(code=LEAF_NOT_SERVER_AUTH, severity="error", sha256=fingerprint(cert))
        )
    return findings


def allows_server_auth(cert: x509.Certificate) -> bool:
    """No EKU, or an EKU listing serverAuth or anyExtendedKeyUsage."""
    return _allows(cert, ExtendedKeyUsageOID.SERVER_AUTH)


def allows_client_auth(cert: x509.Certificate) -> bool:
    """No EKU, or an EKU listing clientAuth or anyExtendedKeyUsage."""
    return _allows(cert, ExtendedKeyUsageOID.CLIENT_AUTH)


def _allows(cert: x509.Certificate, usage: x509.ObjectIdentifier) -> bool:
    try:
        eku = cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    except x509.ExtensionNotFound:
        return True
    except ValueError:
        return False
    return usage in eku or ExtendedKeyUsageOID.ANY_EXTENDED_KEY_USAGE in eku


def describe_key(cert: x509.Certificate) -> str:
    try:
        key = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        return "unknown"
    if isinstance(key, rsa.RSAPublicKey):
        return f"RSA {key.key_size}"
    if isinstance(key, ec.EllipticCurvePublicKey):
        return f"EC {key.curve.name}"
    if isinstance(key, ed25519.Ed25519PublicKey):
        return "Ed25519"
    if isinstance(key, ed448.Ed448PublicKey):
        return "Ed448"
    if isinstance(key, dsa.DSAPublicKey):
        return f"DSA {key.key_size}"
    return "unknown"


def _signature_hash(cert: x509.Certificate) -> str:
    try:
        algorithm = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        return cert.signature_algorithm_oid.dotted_string
    return algorithm.name if algorithm is not None else "none"


def _serial(cert: x509.Certificate) -> str:
    """Upper-case hex. Some trusted roots have a zero or negative serial (RFC 5280 forbids it):
    cryptography warns about them now and may refuse them later (docs/decisions.md, M3 WP-1)."""
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", CryptographyDeprecationWarning)
        try:
            serial = cert.serial_number
        except ValueError:
            return "?"
    return format(serial, "X") if serial >= 0 else "-" + format(-serial, "X")


def cert_info(cert: x509.Certificate) -> CertInfo:
    names = san_names(cert)
    dns, ips = names if names is not None else ([], [])
    return CertInfo(
        sha256=fingerprint(cert),
        der_b64=base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode("ascii"),
        subject=cert.subject.rfc4514_string(),
        issuer=cert.issuer.rfc4514_string(),
        serial=_serial(cert),
        not_before=cert.not_valid_before_utc,
        not_after=cert.not_valid_after_utc,
        key=describe_key(cert),
        signature_hash=_signature_hash(cert),
        is_ca=is_ca(cert),
        self_signed=is_self_signed(cert),
        san_dns=dns[:SAN_RECORD_MAX],
        san_ip=ips[:SAN_RECORD_MAX],
    )


def _common_name(info: CertInfo) -> str | None:
    try:
        cert = x509.load_der_x509_certificate(base64.b64decode(info.der_b64))
        attributes = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    except ValueError:
        return None
    value = attributes[0].value if attributes else None
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    if not value:
        return None
    return value.strip() or None


def leaf_name(report: InspectionReport) -> str | None:
    """The leaf's common name, else its first DNS or IP SAN (WP-6b, lists and titles).

    The leaf is the first certificate of the first expected chain; without one (no address
    could be checked) the first certificate that is not a CA.
    """
    leaf: CertInfo | None = None
    for address in report.addresses:
        if address.expected_chain:
            sha = address.expected_chain[0].sha256
            leaf = next((c for c in address.certificates if c.sha256 == sha), None)
            if leaf is not None:
                break
    if leaf is None:
        leaf = next((c for a in report.addresses for c in a.certificates if not c.is_ca), None)
    if leaf is None:
        return None
    return _common_name(leaf) or next(iter([*leaf.san_dns, *leaf.san_ip]), None)
