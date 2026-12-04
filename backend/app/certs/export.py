"""Build download files from stored DER (design v5 A4; M2-Q21).

Pure functions: no database, no vault. The private key arrives as PKCS#8 DER already opened by
the caller (``app.services.cert_download``) and leaves only inside the returned file.
Nothing here logs, and errors never carry key material, passwords or file contents. Python
cannot guarantee that plaintext is wiped from memory (r2.5 2.3.6); this module only keeps its
lifetime short.
"""

from dataclasses import dataclass, field
from enum import StrEnum

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.hazmat.primitives.serialization import pkcs12

PFX_PASSWORD_MIN = 12
PFX_PASSWORD_MAX = 128
# PBKDF2 iterations for the AES-256 PFX; the 3DES profile keeps OpenSSL's legacy default so the
# old devices it exists for can read it.
AES_KDF_ROUNDS = 50_000
LEGACY_KDF_ROUNDS = 2_048


class PublicFormat(StrEnum):
    CERT = "cert"
    CHAIN = "chain"
    FULLCHAIN = "fullchain"
    DER = "der"


class KeyFormat(StrEnum):
    KEY = "key"
    BUNDLE = "bundle"  # fullchain + key in one PEM (HAProxy and similar)
    PFX = "pfx"


class PfxAlgorithm(StrEnum):
    AES256 = "aes256"
    TRIPLE_DES = "3des"


class ExportError(Exception):
    """A file could not be built. ``code`` is a fixed string; no input is included."""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True, slots=True)
class ExportFile:
    data: bytes = field(repr=False)
    media_type: str
    suffix: str  # appended to the download name, e.g. "-fullchain.pem"


_PEM = "application/x-pem-file"


def _pem(der: bytes) -> bytes:
    return x509.load_der_x509_certificate(der).public_bytes(serialization.Encoding.PEM)


def _chain_pem(chain_der: list[bytes]) -> bytes:
    return b"".join(_pem(der) for der in chain_der)


def public_file(fmt: PublicFormat, leaf_der: bytes, chain_der: list[bytes]) -> ExportFile:
    """cert / chain / fullchain / DER. ``chain_der`` holds intermediates only (no leaf, no root)."""
    if fmt is PublicFormat.CERT:
        return ExportFile(_pem(leaf_der), _PEM, ".crt")
    if fmt is PublicFormat.CHAIN:
        if not chain_der:
            raise ExportError("no_intermediates")
        return ExportFile(_chain_pem(chain_der), _PEM, "-chain.pem")
    if fmt is PublicFormat.FULLCHAIN:
        return ExportFile(_pem(leaf_der) + _chain_pem(chain_der), _PEM, "-fullchain.pem")
    return ExportFile(leaf_der, "application/pkix-cert", ".cer")


def _load_key(key_der: bytes) -> PrivateKeyTypes:
    try:
        return serialization.load_der_private_key(key_der, password=None)
    except (ValueError, TypeError):
        raise ExportError("key_unreadable") from None


def _pkcs8_pem(key: PrivateKeyTypes) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _pfx_encryption(
    password: bytes, algorithm: PfxAlgorithm
) -> serialization.KeySerializationEncryption:
    builder = serialization.PrivateFormat.PKCS12.encryption_builder()
    if algorithm is PfxAlgorithm.AES256:
        builder = (
            builder.kdf_rounds(AES_KDF_ROUNDS)
            .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
            .hmac_hash(hashes.SHA256())
        )
    else:
        builder = (
            builder.kdf_rounds(LEGACY_KDF_ROUNDS)
            .key_cert_algorithm(pkcs12.PBES.PBESv1SHA1And3KeyTripleDESCBC)
            .hmac_hash(hashes.SHA1())  # noqa: S303 - legacy PFX profile chosen by the user
        )
    return builder.build(password)


def check_pfx_password(password: str) -> None:
    """Length only (M2-Q21: 12 to 128 characters, no character classes)."""
    if not PFX_PASSWORD_MIN <= len(password) <= PFX_PASSWORD_MAX:
        raise ExportError("pfx_password_length")


def key_file(
    fmt: KeyFormat,
    leaf_der: bytes,
    chain_der: list[bytes],
    key_der: bytes,
    *,
    friendly_name: str,
    pfx_password: str | None = None,
    pfx_algorithm: PfxAlgorithm = PfxAlgorithm.AES256,
) -> ExportFile:
    """key (PKCS#8 PEM), bundle (leaf, intermediates, key) or PFX (leaf, key, intermediates)."""
    key = _load_key(key_der)
    if fmt is KeyFormat.KEY:
        return ExportFile(_pkcs8_pem(key), _PEM, ".key")
    if fmt is KeyFormat.BUNDLE:
        data = _pem(leaf_der) + _chain_pem(chain_der) + _pkcs8_pem(key)
        return ExportFile(data, _PEM, "-bundle.pem")
    if pfx_password is None:
        raise ExportError("pfx_password_required")
    check_pfx_password(pfx_password)
    # Import accepts RSA and ECDSA only (M2-Q09), the two key types PKCS#12 output needs here.
    if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        raise ExportError("key_unsupported")
    data = pkcs12.serialize_key_and_certificates(
        friendly_name.encode(),
        key,
        x509.load_der_x509_certificate(leaf_der),
        [x509.load_der_x509_certificate(der) for der in chain_der] or None,
        _pfx_encryption(pfx_password.encode(), pfx_algorithm),
    )
    return ExportFile(data, "application/x-pkcs12", ".pfx")
