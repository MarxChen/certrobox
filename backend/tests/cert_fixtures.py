"""Test certificates and keys, all generated at test time (no real certificates or keys)."""

import functools
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.types import (
    CertificateIssuerPrivateKeyTypes,
    CertificatePublicKeyTypes,
    PrivateKeyTypes,
)
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12
from cryptography.x509.oid import AuthorityInformationAccessOID

NOW = datetime(2026, 12, 4, tzinfo=UTC)
PASSWORD = "correct horse 電池 staple"


@functools.cache
def rsa_key(bits: int = 2048, n: int = 0) -> rsa.RSAPrivateKey:
    """Cached per (bits, n): generating RSA keys is slow."""
    return rsa.generate_private_key(65537, bits)


def ec_key(curve: ec.EllipticCurve | None = None) -> ec.EllipticCurvePrivateKey:
    return ec.generate_private_key(curve or ec.SECP256R1())


def ed25519_key() -> ed25519.Ed25519PrivateKey:
    return ed25519.Ed25519PrivateKey.generate()


def name(cn: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])


def make_cert(
    subject: str,
    public_key: CertificatePublicKeyTypes,
    *,
    issuer: x509.Certificate | None = None,
    issuer_key: CertificateIssuerPrivateKeyTypes,
    issuer_name: x509.Name | None = None,
    ca: bool = False,
    san: tuple[str, ...] | None = ("www.example.com",),
    not_before: datetime = NOW - timedelta(days=1),
    not_after: datetime = NOW + timedelta(days=90),
    key_ids: bool = True,
    basic_constraints: bool = True,
    serial: int | None = None,
    aia: tuple[str, ...] = (),
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(name(subject))
        .issuer_name(issuer_name or (issuer.subject if issuer else name(subject)))
        .public_key(public_key)
        .serial_number(serial or x509.random_serial_number())
        .not_valid_before(not_before)
        .not_valid_after(not_after)
    )
    if basic_constraints:
        builder = builder.add_extension(x509.BasicConstraints(ca=ca, path_length=None), True)
    if san:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in san]), False
        )
    if key_ids:
        builder = builder.add_extension(
            x509.SubjectKeyIdentifier.from_public_key(public_key), False
        )
        signer_public = issuer_key.public_key()
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(signer_public),
            False,
        )
    if aia:
        # caIssuers URLs (chain completion, M2 WP-5).
        builder = builder.add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        AuthorityInformationAccessOID.CA_ISSUERS, x509.UniformResourceIdentifier(u)
                    )
                    for u in aia
                ]
            ),
            False,
        )
    algorithm = None if isinstance(issuer_key, ed25519.Ed25519PrivateKey) else hashes.SHA256()
    return builder.sign(issuer_key, algorithm)


@dataclass
class Hierarchy:
    root_key: ec.EllipticCurvePrivateKey
    root: x509.Certificate
    inter_key: ec.EllipticCurvePrivateKey
    inter: x509.Certificate
    leaf_key: ec.EllipticCurvePrivateKey
    leaf: x509.Certificate


def hierarchy(**leaf_options: object) -> Hierarchy:
    """Root CA -> intermediate CA -> leaf, all ECDSA P-256."""
    root_key, inter_key, leaf_key = ec_key(), ec_key(), ec_key()
    root = make_cert("Test Root CA", root_key.public_key(), issuer_key=root_key, ca=True, san=None)
    inter = make_cert(
        "Test Issuing CA",
        inter_key.public_key(),
        issuer=root,
        issuer_key=root_key,
        ca=True,
        san=None,
    )
    leaf = make_cert(
        "www.example.com",
        leaf_key.public_key(),
        issuer=inter,
        issuer_key=inter_key,
        **leaf_options,  # type: ignore[arg-type]
    )
    return Hierarchy(root_key, root, inter_key, inter, leaf_key, leaf)


# --- encodings --------------------------------------------------------------------------


def pem(*certs: x509.Certificate) -> bytes:
    return b"".join(c.public_bytes(serialization.Encoding.PEM) for c in certs)


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def key_bytes(
    key: PrivateKeyTypes,
    fmt: serialization.PrivateFormat = serialization.PrivateFormat.PKCS8,
    encoding: serialization.Encoding = serialization.Encoding.PEM,
    password: str | None = None,
) -> bytes:
    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(password.encode())
        if password is not None
        else serialization.NoEncryption()
    )
    return key.private_bytes(encoding, fmt, encryption)


def p7b(*certs: x509.Certificate, encoding: serialization.Encoding) -> bytes:
    return pkcs7.serialize_certificates(list(certs), encoding)


def pfx(
    key: PrivateKeyTypes | None,
    cert: x509.Certificate | None,
    cas: list[x509.Certificate] | None = None,
    *,
    password: str | None = PASSWORD,
    legacy: bool = False,
    rounds: int = 2048,
) -> bytes:
    encryption: serialization.KeySerializationEncryption
    if password is None:
        encryption = serialization.NoEncryption()
    else:
        algorithm = (
            pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC
            if legacy
            else pkcs12.PBES.PBESv2SHA256AndAES256CBC
        )
        encryption = (
            serialization.PrivateFormat.PKCS12.encryption_builder()
            .kdf_rounds(rounds)
            .key_cert_algorithm(algorithm)
            # Legacy PKCS#12 files (Windows exports) use a SHA-1 MAC.
            .hmac_hash(hashes.SHA1() if legacy else hashes.SHA256())  # noqa: S303
            .build(password.encode())
        )
    return pkcs12.serialize_key_and_certificates(
        b"test",
        key,  # type: ignore[arg-type]
        cert,
        cas,
        encryption,
    )


# --- SHA-1 / MD5 signed certificates ----------------------------------------------------
# cryptography refuses to sign with SHA-1 or MD5, so the TBS of a SHA-256 certificate is
# re-labelled and re-signed with the raw RSA key.

_SHA256_WITH_RSA = bytes.fromhex("06092a864886f70d01010b")
_WEAK_OIDS = {"sha1": 0x05, "md5": 0x04}
_WEAK_HASHES: dict[str, hashes.HashAlgorithm] = {
    "sha1": hashes.SHA1(),  # noqa: S303 - test data for the weak-signature rejection
    "md5": hashes.MD5(),  # noqa: S303 - test data for the weak-signature rejection
}


def der_length(n: int) -> bytes:
    if n < 0x80:
        return bytes([n])
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_length(len(content)) + content


def weak_signed(
    cert: x509.Certificate, issuer_key: rsa.RSAPrivateKey, hash_name: str
) -> x509.Certificate:
    """The same certificate, signed with <hash>WithRSAEncryption (cert must be RSA/SHA-256)."""
    weak_oid = _SHA256_WITH_RSA[:-1] + bytes([_WEAK_OIDS[hash_name]])
    tbs = cert.tbs_certificate_bytes.replace(_SHA256_WITH_RSA, weak_oid)
    signature = issuer_key.sign(tbs, padding.PKCS1v15(), _WEAK_HASHES[hash_name])
    algorithm = tlv(0x30, weak_oid + b"\x05\x00")
    bits = tlv(0x03, b"\x00" + signature)
    return x509.load_der_x509_certificate(tlv(0x30, tbs + algorithm + bits))


# --- hand-built encrypted PKCS#8 (never decrypted: only the KDF parameters matter) ---------


def oid(dotted: str) -> bytes:
    parts = [int(p) for p in dotted.split(".")]
    body = bytearray([parts[0] * 40 + parts[1]])
    for part in parts[2:]:
        chunk = [part & 0x7F]
        part >>= 7
        while part:
            chunk.append(0x80 | (part & 0x7F))
            part >>= 7
        body.extend(reversed(chunk))
    return tlv(0x06, bytes(body))


def integer(n: int) -> bytes:
    raw = n.to_bytes(n.bit_length() // 8 + 1, "big")
    return tlv(0x02, raw)


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def octets(data: bytes) -> bytes:
    return tlv(0x04, data)


def _aes_cbc() -> bytes:
    return seq(oid("2.16.840.1.101.3.4.1.42"), octets(b"\x00" * 16))


def pbes2_pbkdf2_key(iterations: int) -> bytes:
    kdf = seq(oid("1.2.840.113549.1.5.12"), seq(octets(b"s" * 16), integer(iterations)))
    alg = seq(oid("1.2.840.113549.1.5.13"), seq(kdf, _aes_cbc()))
    return seq(alg, octets(b"\x00" * 48))


def pbes2_scrypt_key(n: int, r: int, p: int) -> bytes:
    params = seq(octets(b"s" * 16), integer(n), integer(r), integer(p))
    kdf = seq(oid("1.3.6.1.4.1.11591.4.11"), params)
    alg = seq(oid("1.2.840.113549.1.5.13"), seq(kdf, _aes_cbc()))
    return seq(alg, octets(b"\x00" * 48))


def pkcs12_pbe_key(iterations: int) -> bytes:
    alg = seq(oid("1.2.840.113549.1.12.1.3"), seq(octets(b"s" * 8), integer(iterations)))
    return seq(alg, octets(b"\x00" * 48))


def unknown_encryption_key() -> bytes:
    return seq(seq(oid("1.2.3.4.5"), octets(b"x")), octets(b"\x00" * 48))


# --- BER encodings (Windows / Java style PKCS#12 exports) -----------------------------------


def read_tlv(data: bytes, pos: int = 0) -> tuple[int, bytes, int]:
    """(tag, contents, end) of the DER element at ``pos``."""
    tag, first = data[pos], data[pos + 1]
    pos += 2
    if first < 0x80:
        length = first
    else:
        size = first & 0x7F
        length = int.from_bytes(data[pos : pos + size], "big")
        pos += size
    return tag, data[pos : pos + length], pos + length


def elements(content: bytes) -> list[bytes]:
    """The DER elements one after another in ``content``."""
    out, pos = [], 0
    while pos < len(content):
        end = read_tlv(content, pos)[2]
        out.append(content[pos:end])
        pos = end
    return out


def _single_element(data: bytes) -> bool:
    try:
        return read_tlv(data)[2] == len(data)
    except IndexError:
        return False


def to_ber(der: bytes, *, nested: bool = False, chunk: int = 512) -> bytes:
    """``der`` in BER: indefinite lengths everywhere and OCTET STRINGs longer than ``chunk``
    split into a constructed OCTET STRING. With ``nested``, a SEQUENCE carried in an OCTET
    STRING (the PKCS#12 AuthenticatedSafe and SafeContents) is converted too, which breaks a
    PKCS#12 MAC: use it on a file without one."""
    tag, content, _ = read_tlv(der)
    if tag & 0x20:
        inner = b"".join(to_ber(e, nested=nested, chunk=chunk) for e in elements(content))
        return bytes([tag, 0x80]) + inner + b"\x00\x00"
    if tag != 0x04:
        return der
    # Salts and digests are short; only the large OCTET STRINGs hold encodings.
    if nested and len(content) > 64 and content[0] == 0x30 and _single_element(content):
        content = to_ber(content, nested=True, chunk=chunk)
    if len(content) <= chunk:
        return tlv(0x04, content)
    parts = b"".join(tlv(0x04, content[i : i + chunk]) for i in range(0, len(content), chunk))
    return b"\x24\x80" + parts + b"\x00\x00"


def without_mac(pfx_der: bytes) -> bytes:
    """The PFX without its MacData (PKCS#12 allows it; integrity is then not checked)."""
    version, auth_safe, *_ = elements(read_tlv(pfx_der)[1])
    return tlv(0x30, version + auth_safe)
