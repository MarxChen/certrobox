"""Import policy checks (M2-Q09, M2-Q10 (a)): which issues reject an import, which only warn.

| Check                          | Leaf    | Intermediate | Root (self-signed) |
| ------------------------------ | ------- | ------------ | ------------------ |
| Expired                        | reject  | reject       | warning            |
| Not yet valid / expiring soon  | warning | warning      | warning            |
| Key type and length            | reject  | reject       | reject             |
| SHA-1 / MD5 signature          | reject  | reject       | not checked        |

Supported keys: RSA from 2048 bits (upper bound is a setting, checked while parsing) and ECDSA
P-256 / P-384 / P-521. A root is trusted through a trust store, not its own signature, so its
signature algorithm is not checked.
"""

from collections.abc import Sequence
from datetime import datetime, timedelta
from enum import StrEnum

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificatePublicKeyTypes,
    PrivateKeyTypes,
    PublicKeyTypes,
)

from app.certs.errors import Finding, IssueCode, Severity
from app.certs.limits import RSA_MIN_BITS
from app.certs.parse import fingerprint

SUPPORTED_CURVES = frozenset({"secp256r1", "secp384r1", "secp521r1"})
_WEAK_HASHES = frozenset({"sha1", "md5"})


class CertRole(StrEnum):
    LEAF = "leaf"
    INTERMEDIATE = "intermediate"
    ROOT = "root"


def is_ca(cert: x509.Certificate) -> bool:
    try:
        constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound:
        return False
    return constraints.ca


def select_leaf(
    certs: Sequence[x509.Certificate],
) -> tuple[x509.Certificate | None, list[Finding]]:
    """The leaf: the one certificate that is not a CA (M2-Q09 #2).

    A certificate without Basic Constraints that issued another one of the provided
    certificates (an old v1 CA) is not taken for a leaf.
    """
    candidates = [c for c in certs if not is_ca(c)]
    if len(candidates) > 1:
        candidates = [
            c for c in candidates if not any(c.subject == o.issuer for o in certs if o is not c)
        ] or candidates
    if not candidates:
        return None, [Finding(IssueCode.NO_LEAF_CERTIFICATE, Severity.REJECT)]
    if len(candidates) > 1:
        return None, [
            Finding(IssueCode.MULTIPLE_LEAF_CERTIFICATES, Severity.REJECT, fingerprint(c))
            for c in candidates
        ]
    return candidates[0], []


def check_certificate(
    cert: x509.Certificate,
    role: CertRole,
    *,
    now: datetime,
    expiring_within_days: int | None,
) -> list[Finding]:
    fp = fingerprint(cert)
    findings: list[Finding] = []

    not_before, not_after = cert.not_valid_before_utc, cert.not_valid_after_utc
    if not_after <= now:
        severity = Severity.WARNING if role is CertRole.ROOT else Severity.REJECT
        findings.append(
            Finding(IssueCode.EXPIRED, severity, fp, {"not_after": not_after.isoformat()})
        )
    else:
        if not_before > now:
            findings.append(
                Finding(
                    IssueCode.NOT_YET_VALID,
                    Severity.WARNING,
                    fp,
                    {"not_before": not_before.isoformat()},
                )
            )
        if expiring_within_days is not None and not_after - now <= timedelta(
            days=expiring_within_days
        ):
            findings.append(
                Finding(
                    IssueCode.EXPIRING_SOON,
                    Severity.WARNING,
                    fp,
                    {"not_after": not_after.isoformat(), "days": expiring_within_days},
                )
            )

    try:
        public_key: CertificatePublicKeyTypes | None = cert.public_key()
    except (ValueError, UnsupportedAlgorithm):
        public_key = None
    findings.extend(_key_findings(public_key, fp))

    if role is not CertRole.ROOT:
        findings.extend(_signature_findings(cert, fp))

    if role is CertRole.LEAF:
        try:
            cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        except x509.ExtensionNotFound:
            findings.append(Finding(IssueCode.LEAF_WITHOUT_SAN, Severity.WARNING, fp))
    return findings


def check_private_key(
    leaf: x509.Certificate, key: PrivateKeyTypes | None, *, require: bool
) -> list[Finding]:
    """M2-Q10 (a): a new certificate must come with its key (an update may reuse the last one)."""
    if key is None:
        if require:
            return [Finding(IssueCode.PRIVATE_KEY_MISSING, Severity.REJECT)]
        return []
    public_key = key.public_key()
    findings = _key_findings(public_key, None)
    try:
        leaf_spki = _spki(leaf.public_key())
    except (ValueError, UnsupportedAlgorithm):
        leaf_spki = None
    if leaf_spki != _spki(public_key):
        findings.append(Finding(IssueCode.PRIVATE_KEY_MISMATCH, Severity.REJECT, fingerprint(leaf)))
    return findings


def _spki(key: PublicKeyTypes) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _key_findings(key: PublicKeyTypes | None, fp: str | None) -> list[Finding]:
    if isinstance(key, rsa.RSAPublicKey):
        if key.key_size < RSA_MIN_BITS:
            return [
                Finding(
                    IssueCode.RSA_KEY_TOO_SMALL,
                    Severity.REJECT,
                    fp,
                    {"bits": key.key_size, "minimum": RSA_MIN_BITS},
                )
            ]
        return []
    if isinstance(key, ec.EllipticCurvePublicKey):
        if key.curve.name in SUPPORTED_CURVES:
            return []
        return [
            Finding(
                IssueCode.UNSUPPORTED_KEY_TYPE, Severity.REJECT, fp, {"key_type": key.curve.name}
            )
        ]
    key_type = "unknown" if key is None else type(key).__name__
    return [Finding(IssueCode.UNSUPPORTED_KEY_TYPE, Severity.REJECT, fp, {"key_type": key_type})]


def _signature_findings(cert: x509.Certificate, fp: str) -> list[Finding]:
    try:
        algorithm: hashes.HashAlgorithm | None = cert.signature_hash_algorithm
    except UnsupportedAlgorithm:
        # An algorithm cryptography does not know (MD2, MD4, GOST...) cannot be evaluated.
        return [
            Finding(
                IssueCode.UNSUPPORTED_SIGNATURE_ALGORITHM,
                Severity.REJECT,
                fp,
                {"oid": cert.signature_algorithm_oid.dotted_string},
            )
        ]
    if algorithm is not None and algorithm.name in _WEAK_HASHES:
        return [
            Finding(
                IssueCode.WEAK_SIGNATURE_ALGORITHM,
                Severity.REJECT,
                fp,
                {"hash": algorithm.name},
            )
        ]
    return []
