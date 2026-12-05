"""Key generation, self-signed certificates and CSRs (M2 WP-6, app.certs.issue).

M2-Q12b S1: 1-825 days (365 by default), never a CA, Key Usage by key type, serverAuth with
optional clientAuth, at least one DNS or IP name. A CSR carries the subject and names only.
"""

import hashlib
import ipaddress
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.certs import issue
from app.certs.errors import IssueCode
from app.certs.isolation import CertParser
from app.certs.limits import ImportLimits
from app.certs.parse import private_key_pkcs8_der
from tests.cert_fixtures import NOW

LIMITS = ImportLimits()
SAN = (("dns", "www.example.com"), ("ip", "192.0.2.10"))


def _request(
    algorithm: issue.KeyAlgorithm = issue.KeyAlgorithm.EC_P256,
    *,
    subject: issue.Subject | None = None,
    san: issue.SanEntries = SAN,
    validity_days: int = issue.VALIDITY_DEFAULT_DAYS,
    usages: tuple[issue.Usage, ...] = (issue.Usage.SERVER_AUTH,),
) -> issue.IssueRequest:
    return issue.IssueRequest(
        algorithm=algorithm,
        subject=subject or issue.Subject(cn="www.example.com", o="Example", c="TW"),
        san=san,
        validity_days=validity_days,
        usages=usages,
    )


def _self_signed(request: issue.IssueRequest, threshold: int | None = None) -> x509.Certificate:
    outcome = issue.self_signed(issue.SelfSignedRequest(request, NOW, threshold, LIMITS))
    assert outcome.accepted, outcome.findings
    assert outcome.leaf_der is not None
    return x509.load_der_x509_certificate(outcome.leaf_der)


def _ext[T: x509.ExtensionType](cert: x509.Certificate, kind: type[T]) -> x509.Extension[T]:
    return cert.extensions.get_extension_for_class(kind)


# --- self-signed -------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("algorithm", "key_type", "size", "digest"),
    [
        (issue.KeyAlgorithm.RSA2048, rsa.RSAPublicKey, 2048, hashes.SHA256),
        (issue.KeyAlgorithm.RSA3072, rsa.RSAPublicKey, 3072, hashes.SHA256),
        (issue.KeyAlgorithm.RSA4096, rsa.RSAPublicKey, 4096, hashes.SHA256),
        (issue.KeyAlgorithm.EC_P256, ec.EllipticCurvePublicKey, 256, hashes.SHA256),
        (issue.KeyAlgorithm.EC_P384, ec.EllipticCurvePublicKey, 384, hashes.SHA384),
    ],
)
def test_self_signed_per_algorithm(
    algorithm: issue.KeyAlgorithm, key_type: type, size: int, digest: type
) -> None:
    outcome = issue.self_signed(issue.SelfSignedRequest(_request(algorithm), NOW, None, LIMITS))
    assert outcome.accepted
    assert outcome.leaf_der is not None
    assert outcome.private_key_der is not None
    cert = x509.load_der_x509_certificate(outcome.leaf_der)
    public = cert.public_key()
    assert isinstance(public, key_type)
    assert isinstance(public, rsa.RSAPublicKey | ec.EllipticCurvePublicKey)
    assert public.key_size == size
    assert isinstance(cert.signature_hash_algorithm, digest)
    # The key returned is the certificate's key (PKCS#8 DER for the vault).
    key = serialization.load_der_private_key(outcome.private_key_der, None)
    assert key.public_key() == public
    assert private_key_pkcs8_der(key) == outcome.private_key_der
    # Self-signed: issuer = subject, signature verifies with its own key.
    assert cert.issuer == cert.subject
    cert.verify_directly_issued_by(cert)

    usage = _ext(cert, x509.KeyUsage)
    assert usage.critical
    assert usage.value.digital_signature
    assert usage.value.key_encipherment is (key_type is rsa.RSAPublicKey)
    assert not usage.value.key_cert_sign


def test_self_signed_contents() -> None:
    cert = _self_signed(_request())
    assert cert.subject.rfc4514_string() == "CN=www.example.com,O=Example,C=TW"
    assert cert.not_valid_before_utc == NOW - issue.BACKDATE
    assert cert.not_valid_after_utc - cert.not_valid_before_utc == timedelta(days=365)
    constraints = _ext(cert, x509.BasicConstraints)
    assert constraints.critical
    assert constraints.value.ca is False
    assert list(_ext(cert, x509.ExtendedKeyUsage).value) == [ExtendedKeyUsageOID.SERVER_AUTH]
    san = _ext(cert, x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["www.example.com"]
    assert san.get_values_for_type(x509.IPAddress) == [ipaddress.ip_address("192.0.2.10")]
    ski = _ext(cert, x509.SubjectKeyIdentifier).value
    assert _ext(cert, x509.AuthorityKeyIdentifier).value.key_identifier == ski.digest
    # Random serial of at most 159 bits (positive, fits 20 octets).
    assert 0 < cert.serial_number < 2**159
    other = _self_signed(_request())
    assert other.serial_number != cert.serial_number


def test_client_auth_and_validity_limits() -> None:
    usages = (issue.Usage.SERVER_AUTH, issue.Usage.CLIENT_AUTH)
    cert = _self_signed(_request(validity_days=825, usages=usages))
    assert list(_ext(cert, x509.ExtendedKeyUsage).value) == [
        ExtendedKeyUsageOID.SERVER_AUTH,
        ExtendedKeyUsageOID.CLIENT_AUTH,
    ]
    assert cert.not_valid_after_utc - cert.not_valid_before_utc == timedelta(days=825)
    short = _self_signed(_request(validity_days=1))
    assert short.not_valid_after_utc - short.not_valid_before_utc == timedelta(days=1)


def test_self_signed_is_assessed_like_an_import() -> None:
    # One day left with a 30-day threshold: accepted with the expiry warning.
    outcome = issue.self_signed(issue.SelfSignedRequest(_request(validity_days=1), NOW, 30, LIMITS))
    assert outcome.accepted
    assert [f.code for f in outcome.findings] == [IssueCode.EXPIRING_SOON]
    assert outcome.chain_der == ()


@pytest.mark.parametrize("days", [0, -1, 826, 3650])
def test_validity_out_of_range(days: int) -> None:
    with pytest.raises(issue.IssueError) as info:
        issue.check(_request(validity_days=days), certificate=True)
    assert info.value.code == issue.VALIDITY_OUT_OF_RANGE


@pytest.mark.parametrize(
    "usages",
    [
        (),
        (issue.Usage.CLIENT_AUTH,),
        (issue.Usage.SERVER_AUTH, issue.Usage.SERVER_AUTH),
    ],
)
def test_server_auth_is_required(usages: tuple[issue.Usage, ...]) -> None:
    with pytest.raises(issue.IssueError) as info:
        issue.check(_request(usages=usages), certificate=True)
    assert info.value.code == issue.INVALID_USAGE


def test_csr_ignores_validity_and_usages() -> None:
    issue.check(_request(validity_days=0, usages=()), certificate=False)


# --- names ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("given", "expected"),
    [
        ((("dns", " WWW.Example.COM. "),), (("dns", "www.example.com"),)),
        ((("dns", "*.example.com"),), (("dns", "*.example.com"),)),
        ((("dns", "xn--fiqs8s.example"),), (("dns", "xn--fiqs8s.example"),)),
        ((("ip", "2001:db8:0::1"),), (("ip", "2001:db8::1"),)),
        ((("dns", "a.example"), ("dns", "A.example")), (("dns", "a.example"),)),
    ],
)
def test_san_normalised(given: issue.SanEntries, expected: issue.SanEntries) -> None:
    assert issue.check_san(given) == expected


@pytest.mark.parametrize(
    "given",
    [
        (),
        (("dns", ""),),
        (("dns", "-bad.example"),),
        (("dns", "bad-.example"),),
        (("dns", "a..example"),),
        (("dns", "*.com"),),
        (("dns", "www.*.example"),),
        (("dns", "例子.example"),),
        (("dns", "under_score.example"),),
        (("dns", "a" * 64 + ".example"),),
        (("dns", ("a" * 63 + ".") * 4 + "example"),),
        (("ip", "300.1.1.1"),),
        (("ip", "192.0.2.0/24"),),
        (("email", "a@example.com"),),
        tuple(("dns", f"h{i}.example") for i in range(issue.SAN_MAX + 1)),
    ],
)
def test_san_rejected(given: issue.SanEntries) -> None:
    with pytest.raises(issue.IssueError) as info:
        issue.check_san(given)
    assert info.value.code == issue.INVALID_SAN


@pytest.mark.parametrize(
    "subject",
    [
        issue.Subject(cn="a" * 65),
        issue.Subject(o="o" * 65),
        issue.Subject(ou="u" * 65),
        issue.Subject(l="l" * 129),
        issue.Subject(st="s" * 129),
        issue.Subject(c="TWN"),
        issue.Subject(c="tw"),
        issue.Subject(c="T1"),
        issue.Subject(cn="www\nexample"),
        issue.Subject(o="bad\x00name"),
    ],
)
def test_subject_rejected(subject: issue.Subject) -> None:
    with pytest.raises(issue.IssueError) as info:
        issue.check(_request(subject=subject), certificate=True)
    assert info.value.code == issue.INVALID_SUBJECT


def test_subject_order_and_trimming() -> None:
    subject = issue.Subject(cn=" www ", o="Org", ou="Unit", l="Taipei", st="Taiwan", c="TW")
    name, _ = issue.check(_request(subject=subject), certificate=True)
    assert [a.oid for a in name] == [
        NameOID.COUNTRY_NAME,
        NameOID.STATE_OR_PROVINCE_NAME,
        NameOID.LOCALITY_NAME,
        NameOID.ORGANIZATION_NAME,
        NameOID.ORGANIZATIONAL_UNIT_NAME,
        NameOID.COMMON_NAME,
    ]
    assert name.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "www"


def test_empty_subject_takes_the_first_name_that_fits() -> None:
    long_name = ("a" * 60 + ".") + "example.com"
    request = _request(subject=issue.Subject(cn="  "), san=(("dns", long_name), ("ip", "::1")))
    name, _ = issue.check(request, certificate=True)
    assert name.rfc4514_string() == "CN=::1"
    with pytest.raises(issue.IssueError):
        issue.check(_request(subject=issue.Subject(), san=(("dns", long_name),)), certificate=True)


# --- CSR -----------------------------------------------------------------------------------


@pytest.mark.parametrize("algorithm", [issue.KeyAlgorithm.RSA2048, issue.KeyAlgorithm.EC_P384])
def test_csr(algorithm: issue.KeyAlgorithm) -> None:
    outcome = issue.csr(_request(algorithm, validity_days=0, usages=()))
    request = x509.load_der_x509_csr(outcome.csr_der)
    assert request.is_signature_valid
    assert (
        request.subject.rfc4514_string()
        == outcome.subject_dn
        == "CN=www.example.com,O=Example,C=TW"
    )
    san = request.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    assert san.get_values_for_type(x509.DNSName) == ["www.example.com"]
    assert outcome.san == SAN
    # Only the names: no validity, usages or CA flag in the request.
    assert len(request.extensions) == 1
    key = serialization.load_der_private_key(outcome.private_key_der, None)
    assert key.public_key() == request.public_key()
    spki = request.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    assert outcome.public_key_sha256 == hashlib.sha256(spki).hexdigest()


def test_outcomes_hold_no_key_in_repr() -> None:
    csr_outcome = issue.csr(_request())
    assert csr_outcome.private_key_der.hex() not in repr(csr_outcome)
    assert "private_key_der" not in repr(csr_outcome)
    signed = issue.self_signed(issue.SelfSignedRequest(_request(), NOW, None, LIMITS))
    assert "private_key_der" not in repr(signed)


# --- child process -------------------------------------------------------------------------


async def test_generation_runs_in_the_child_process() -> None:
    parser = CertParser(workers=1, cpu_seconds=30, memory_mb=512)
    outcome = await parser.run(issue.csr, _request(issue.KeyAlgorithm.RSA2048))
    assert isinstance(outcome, issue.CsrOutcome)
    assert x509.load_der_x509_csr(outcome.csr_der).is_signature_valid
    signed = await parser.run(
        issue.self_signed, issue.SelfSignedRequest(_request(), NOW, None, LIMITS)
    )
    assert signed.accepted
