"""Test PKI for the checker (M3 WP-3): every certificate is generated at test time."""

import ipaddress
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from cryptography.x509.oid import AuthorityInformationAccessOID, ExtendedKeyUsageOID, NameOID

from app.checker.trust import Anchor, PlatformStore
from app.probe import AddressResult, ProbeResult, SentCert
from app.probe.result import OK
from tests.cert_fixtures import der

NOW = datetime(2026, 12, 7, 3, 0, tzinfo=UTC)
SERVER_AUTH = ExtendedKeyUsageOID.SERVER_AUTH
CLIENT_AUTH = ExtendedKeyUsageOID.CLIENT_AUTH

_CA_USAGE = x509.KeyUsage(
    digital_signature=True,
    content_commitment=False,
    key_encipherment=False,
    data_encipherment=False,
    key_agreement=False,
    key_cert_sign=True,
    crl_sign=True,
    encipher_only=False,
    decipher_only=False,
)
_LEAF_USAGE = x509.KeyUsage(
    digital_signature=True,
    content_commitment=False,
    key_encipherment=False,
    data_encipherment=False,
    key_agreement=False,
    key_cert_sign=False,
    crl_sign=False,
    encipher_only=False,
    decipher_only=False,
)


@dataclass
class Node:
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey = field(repr=False)


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "TW"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CertRoboX Test"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def issue(
    cn: str,
    *,
    issuer: Node | None = None,
    key: ec.EllipticCurvePrivateKey | None = None,
    ca: bool = False,
    path_length: int | None = None,
    san: tuple[str, ...] = (),
    san_ip: tuple[str, ...] = (),
    eku: tuple[x509.ObjectIdentifier, ...] | None = None,
    key_usage: x509.KeyUsage | bool | None = True,
    basic_constraints: bool = True,
    name_constraints: x509.NameConstraints | None = None,
    not_before: datetime = NOW - timedelta(days=30),
    not_after: datetime = NOW + timedelta(days=300),
    subject: x509.Name | None = None,
    ocsp_url: str | None = None,
    crl_url: str | None = None,
    ca_issuers: str | None = None,
) -> Node:
    """A certificate signed by ``issuer`` (self-signed when None), ECDSA P-256 / SHA-256."""
    key = key or ec.generate_private_key(ec.SECP256R1())
    subject = subject or _name(cn)
    signer_key = issuer.key if issuer else key
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.cert.subject if issuer else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_key.public_key()), False
        )
    )
    if basic_constraints:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), True)
    if key_usage is True:
        builder = builder.add_extension(_CA_USAGE if ca else _LEAF_USAGE, True)
    elif isinstance(key_usage, x509.KeyUsage):
        builder = builder.add_extension(key_usage, True)
    names: list[x509.GeneralName] = [x509.DNSName(s) for s in san]
    names += [x509.IPAddress(ipaddress.ip_address(i)) for i in san_ip]
    if names:
        builder = builder.add_extension(x509.SubjectAlternativeName(names), False)
    if eku is None and not ca:
        eku = (SERVER_AUTH,)
    if eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage(list(eku)), False)
    if name_constraints is not None:
        builder = builder.add_extension(name_constraints, True)
    access = [
        x509.AccessDescription(method, x509.UniformResourceIdentifier(url))
        for method, url in (
            (AuthorityInformationAccessOID.OCSP, ocsp_url),
            (AuthorityInformationAccessOID.CA_ISSUERS, ca_issuers),
        )
        if url
    ]
    if access:
        builder = builder.add_extension(x509.AuthorityInformationAccess(access), False)
    if crl_url:
        point = x509.DistributionPoint(
            full_name=[x509.UniformResourceIdentifier(crl_url)],
            relative_name=None,
            reasons=None,
            crl_issuer=None,
        )
        builder = builder.add_extension(x509.CRLDistributionPoints([point]), False)
    return Node(builder.sign(signer_key, hashes.SHA256()), key)


def no_cert_sign() -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=False,
        crl_sign=True,
        encipher_only=False,
        decipher_only=False,
    )


@dataclass
class Pki:
    root: Node
    inter: Node
    leaf: Node


def pki(host: str = "www.example.com", **leaf: object) -> Pki:
    root = issue("Test Root CA", ca=True)
    inter = issue("Test Issuing CA", issuer=root, ca=True, path_length=0)
    options: dict[str, object] = {"san": (host,), **leaf}
    end = issue(host, issuer=inter, **options)  # type: ignore[arg-type]
    return Pki(root, inter, end)


def store(
    platform: str, *roots: x509.Certificate, attrs: dict[str, str] | None = None
) -> PlatformStore:
    return PlatformStore(
        platform=platform,
        anchors=tuple(Anchor(cert=r, attrs=attrs or {}) for r in roots),
        version_id=f"{platform}-v1",
    )


def stores(*roots: x509.Certificate) -> list[PlatformStore]:
    """All five platforms trusting the same roots."""
    return [store(p, *roots) for p in ("microsoft", "apple", "chrome", "mozilla", "android")]


def address(*certs: x509.Certificate, ip: str = "192.0.2.10", **options: object) -> AddressResult:
    return AddressResult(
        ip=ip,
        result=OK,
        tls_version="TLSv1.3",
        chain=[SentCert.from_der(der(c)) for c in certs],
        **options,  # type: ignore[arg-type]
    )


def probe(
    *addresses: AddressResult,
    host: str = "www.example.com",
    sni: str | None = None,
    error: str | None = None,
) -> ProbeResult:
    return ProbeResult(
        host=host,
        port=443,
        sni=sni if sni is not None else host,
        started_at=NOW,
        finished_at=NOW,
        addresses=list(addresses),
        error=error,
    )


# --- revocation (WP-3b) -----------------------------------------------------------------------


def ocsp_response(
    cert: x509.Certificate,
    issuer: Node,
    *,
    status: ocsp.OCSPCertStatus = ocsp.OCSPCertStatus.GOOD,
    signer: Node | None = None,
    this_update: datetime = NOW - timedelta(hours=1),
    next_update: datetime | None = NOW + timedelta(days=3),
    revoked_at: datetime | None = None,
    reason: x509.ReasonFlags | None = None,
    include_signer: bool = False,
) -> bytes:
    """An OCSP response for ``cert``, signed by ``signer`` (default: the issuer itself)."""
    signer = signer or issuer
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=cert,
        issuer=issuer.cert,
        algorithm=hashes.SHA1(),  # noqa: S303 - OCSP CertID, RFC 6960
        cert_status=status,
        this_update=this_update,
        next_update=next_update,
        revocation_time=revoked_at if status == ocsp.OCSPCertStatus.REVOKED else None,
        revocation_reason=reason if status == ocsp.OCSPCertStatus.REVOKED else None,
    )
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.HASH, signer.cert)
    if include_signer:
        builder = builder.certificates([signer.cert])
    return builder.sign(signer.key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def crl(
    issuer: Node,
    *revoked: tuple[x509.Certificate, x509.ReasonFlags | None],
    signer: Node | None = None,
    next_update: datetime = NOW + timedelta(days=7),
    last_update: datetime = NOW - timedelta(hours=1),
) -> bytes:
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer.cert.subject)
        .last_update(last_update)
        .next_update(next_update)
    )
    for cert, reason in revoked:
        entry = (
            x509.RevokedCertificateBuilder()
            .serial_number(cert.serial_number)
            .revocation_date(NOW - timedelta(days=2))
        )
        if reason is not None:
            entry = entry.add_extension(x509.CRLReason(reason), False)
        builder = builder.add_revoked_certificate(entry.build())
    signed = builder.sign((signer or issuer).key, hashes.SHA256())
    return signed.public_bytes(serialization.Encoding.DER)
