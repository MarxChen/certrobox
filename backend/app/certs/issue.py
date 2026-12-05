"""Key generation, self-signed certificates and CSRs (M2 WP-6).

Decisions (docs/decisions.md, "M2 WP-6"): M2-Q12b S1 fixes what a self-signed certificate may
contain: 1-825 days (365 by default), never a CA, Key Usage by key type, Extended Key Usage
``serverAuth`` with optional ``clientAuth``, at least one DNS or IP name. A CSR carries the
same subject and names; validity and usages are the CA's choice. M2-Q07 B: no internal CA.

``check_*`` run in the API process to answer invalid input without starting a child.
``self_signed`` and ``csr`` run in the parsing child process (``CertParser.run``): key
generation is CPU work, and the private key must never go through the worker's queue. They
return the private key as PKCS#8 DER for ``app.vault`` only.

This module imports nothing from the database layer: it is loaded in the child process.
"""

import hashlib
import ipaddress
import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from enum import StrEnum

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.types import CertificateIssuerPrivateKeyTypes
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.certs.assess import assess
from app.certs.isolation import ImportOutcome, outcome_of
from app.certs.limits import ImportLimits
from app.certs.parse import ParsedImport, private_key_pkcs8_der

VALIDITY_DEFAULT_DAYS = 365
# Apple platforms refuse TLS server certificates valid for more than 825 days, private and
# self-signed ones included (M2-Q12b).
VALIDITY_MAX_DAYS = 825
VALIDITY_MIN_DAYS = 1
SAN_MAX = 100
# notBefore is set this far in the past so devices with a slightly late clock accept it.
BACKDATE = timedelta(minutes=5)


class KeyAlgorithm(StrEnum):
    """Key types a self-signed certificate or a CSR can be created with (design v5 A1)."""

    RSA2048 = "rsa2048"
    RSA3072 = "rsa3072"
    RSA4096 = "rsa4096"
    EC_P256 = "ec_p256"
    EC_P384 = "ec_p384"


class Usage(StrEnum):
    """Extended Key Usage of a self-signed certificate."""

    SERVER_AUTH = "server_auth"
    CLIENT_AUTH = "client_auth"


class IssueError(Exception):
    """Input that cannot be issued; ``code`` is a fixed string, safe to return and audit."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


INVALID_SUBJECT = "invalid_subject"
INVALID_SAN = "invalid_san"
VALIDITY_OUT_OF_RANGE = "validity_out_of_range"
INVALID_USAGE = "invalid_usage"

_RSA_BITS = {
    KeyAlgorithm.RSA2048: 2048,
    KeyAlgorithm.RSA3072: 3072,
    KeyAlgorithm.RSA4096: 4096,
}
_CURVES: dict[KeyAlgorithm, type[ec.EllipticCurve]] = {
    KeyAlgorithm.EC_P256: ec.SECP256R1,
    KeyAlgorithm.EC_P384: ec.SECP384R1,
}
_USAGE_OIDS = {
    Usage.SERVER_AUTH: ExtendedKeyUsageOID.SERVER_AUTH,
    Usage.CLIENT_AUTH: ExtendedKeyUsageOID.CLIENT_AUTH,
}

# Subject attributes, most significant first: (field, OID, RFC 5280 upper bound).
_SUBJECT_FIELDS = (
    ("c", NameOID.COUNTRY_NAME, 2),
    ("st", NameOID.STATE_OR_PROVINCE_NAME, 128),
    ("l", NameOID.LOCALITY_NAME, 128),
    ("o", NameOID.ORGANIZATION_NAME, 64),
    ("ou", NameOID.ORGANIZATIONAL_UNIT_NAME, 64),
    ("cn", NameOID.COMMON_NAME, 64),
)
_COUNTRY = re.compile(r"^[A-Z]{2}$")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")

# (kind, value) with kind "dns" or "ip".
SanEntries = tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class Subject:
    cn: str | None = None
    o: str | None = None
    ou: str | None = None
    l: str | None = None  # noqa: E741 - the X.500 attribute name
    st: str | None = None
    c: str | None = None


@dataclass(frozen=True)
class IssueRequest:
    algorithm: KeyAlgorithm
    subject: Subject
    # As given by the caller; normalised by ``check_san``.
    san: SanEntries
    # Self-signed only.
    validity_days: int = VALIDITY_DEFAULT_DAYS
    usages: tuple[Usage, ...] = (Usage.SERVER_AUTH,)


@dataclass(frozen=True)
class SelfSignedRequest:
    issue: IssueRequest
    now: datetime
    expiring_within_days: int | None
    limits: ImportLimits


@dataclass(frozen=True)
class CsrOutcome:
    csr_der: bytes
    subject_dn: str
    # Normalised names (``check_san``).
    san: SanEntries
    # SHA-256 of the SubjectPublicKeyInfo (DER), hex: matches the signed certificate later.
    public_key_sha256: str
    private_key_der: bytes = field(repr=False)


# --- input checks (API process) ---------------------------------------------------------


def _dns_name(value: str) -> str:
    name = value.strip().lower().removesuffix(".")
    if not name.isascii() or len(name) > 253:
        raise IssueError(INVALID_SAN)
    labels = name.split(".")
    if labels[0] == "*":
        # A wildcard only as the whole leftmost label, above at least two labels.
        labels = labels[1:]
        if len(labels) < 2:
            raise IssueError(INVALID_SAN)
    if not labels or not all(_LABEL.match(label) for label in labels):
        raise IssueError(INVALID_SAN)
    return name


def check_san(san: SanEntries) -> SanEntries:
    """Normalised, de-duplicated names; at least one, at most ``SAN_MAX``."""
    result: list[tuple[str, str]] = []
    for kind, value in san:
        if kind == "dns":
            entry = ("dns", _dns_name(value))
        elif kind == "ip":
            try:
                entry = ("ip", ipaddress.ip_address(value.strip()).compressed)
            except ValueError:
                raise IssueError(INVALID_SAN) from None
        else:
            raise IssueError(INVALID_SAN)
        if entry not in result:
            result.append(entry)
    if not result or len(result) > SAN_MAX:
        raise IssueError(INVALID_SAN)
    return tuple(result)


def _subject_name(subject: Subject, san: SanEntries) -> x509.Name:
    attributes: list[x509.NameAttribute[str]] = []
    for attr, oid, limit in _SUBJECT_FIELDS:
        raw = getattr(subject, attr)
        value = (raw or "").strip()
        if not value:
            continue
        if len(value) > limit or _CONTROL.search(value):
            raise IssueError(INVALID_SUBJECT)
        if attr == "c" and not _COUNTRY.match(value):
            raise IssueError(INVALID_SUBJECT)
        attributes.append(x509.NameAttribute(oid, value))
    if not attributes:
        # An empty subject (and, when self-signed, issuer) is not allowed: use the first name
        # that fits in a common name.
        fitting = [value for _, value in san if len(value) <= 64]
        if not fitting:
            raise IssueError(INVALID_SUBJECT)
        attributes.append(x509.NameAttribute(NameOID.COMMON_NAME, fitting[0]))
    return x509.Name(attributes)


def check(request: IssueRequest, *, certificate: bool) -> tuple[x509.Name, SanEntries]:
    """Validate the request; the subject name and the normalised names.

    ``certificate``: also check the validity and usages (self-signed; a CSR has neither).
    """
    san = check_san(request.san)
    name = _subject_name(request.subject, san)
    if certificate:
        if not VALIDITY_MIN_DAYS <= request.validity_days <= VALIDITY_MAX_DAYS:
            raise IssueError(VALIDITY_OUT_OF_RANGE)
        if Usage.SERVER_AUTH not in request.usages or len(set(request.usages)) != len(
            request.usages
        ):
            raise IssueError(INVALID_USAGE)
    return name, san


# --- generation (child process) -----------------------------------------------------------


def _generate(algorithm: KeyAlgorithm) -> CertificateIssuerPrivateKeyTypes:
    if algorithm in _RSA_BITS:
        return rsa.generate_private_key(65537, _RSA_BITS[algorithm])
    return ec.generate_private_key(_CURVES[algorithm]())


def _hash(algorithm: KeyAlgorithm) -> hashes.SHA256 | hashes.SHA384:
    return hashes.SHA384() if algorithm is KeyAlgorithm.EC_P384 else hashes.SHA256()


def _san_extension(san: SanEntries) -> x509.SubjectAlternativeName:
    names: list[x509.GeneralName] = [
        x509.DNSName(value) if kind == "dns" else x509.IPAddress(ipaddress.ip_address(value))
        for kind, value in san
    ]
    return x509.SubjectAlternativeName(names)


def _key_usage(algorithm: KeyAlgorithm) -> x509.KeyUsage:
    rsa_key = algorithm in _RSA_BITS
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=rsa_key,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=False,
        encipher_only=False,
        decipher_only=False,
    )


def public_key_sha256(spki_der: bytes) -> str:
    return hashlib.sha256(spki_der).hexdigest()


def self_signed(request: SelfSignedRequest) -> ImportOutcome:
    """A new key and a self-signed certificate, assessed like an import (WP-2 checks)."""
    issue = request.issue
    name, san = check(issue, certificate=True)
    key = _generate(issue.algorithm)
    public = key.public_key()
    not_before = request.now - BACKDATE
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(public)
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_before + timedelta(days=issue.validity_days))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(issue.algorithm), critical=True)
        .add_extension(
            x509.ExtendedKeyUsage([_USAGE_OIDS[u] for u in issue.usages]), critical=False
        )
        .add_extension(_san_extension(san), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(public), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(public), critical=False)
        .sign(key, _hash(issue.algorithm))
    )
    parsed = ParsedImport(certificates=(cert,), private_key=key)
    assessment = assess(
        parsed,
        now=request.now,
        expiring_within_days=request.expiring_within_days,
        require_private_key=True,
        limits=request.limits,
    )
    return outcome_of(parsed, assessment)


def csr(request: IssueRequest) -> CsrOutcome:
    """A new key and a CSR for it (subject and names only)."""
    name, san = check(request, certificate=False)
    key = _generate(request.algorithm)
    built = (
        x509.CertificateSigningRequestBuilder()
        .subject_name(name)
        .add_extension(_san_extension(san), critical=False)
        .sign(key, _hash(request.algorithm))
    )
    spki_der = key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return CsrOutcome(
        csr_der=built.public_bytes(serialization.Encoding.DER),
        subject_dn=name.rfc4514_string(),
        san=san,
        public_key_sha256=public_key_sha256(spki_der),
        private_key_der=private_key_pkcs8_der(key),
    )
