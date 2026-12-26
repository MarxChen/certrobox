"""Parse uploaded certificate material into certificates and at most one private key (M2 WP-2 (i)).

Pure functions: no database, no network. One import is the parts of one certificate (M2-Q10 (b)):
files may be PEM (several blocks, separate or combined), DER, P7B (PEM or DER), PKCS#12, or a
private key (PKCS#8, PKCS#1, SEC1; encrypted PKCS#8 and legacy encrypted PEM need the password,
M2-Q10 (c)). Limits (M2-Q23) are checked before the expensive steps.

Plaintext private keys pass through here: the caller hands ``private_key_pkcs8_der()`` straight
to ``app.vault.cert_keys.seal_cert_key`` and keeps no other copy. The password is used only to
decrypt and never appears in an error, a log or the result.
"""

import base64
import binascii
import hashlib
import re
from collections.abc import Sequence
from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.hazmat.primitives.serialization import pkcs7, pkcs12

from app.certs import kdf
from app.certs.errors import CertImportError, Finding, IssueCode, Severity
from app.certs.limits import ImportLimits

_PEM_BLOCK = re.compile(rb"-----BEGIN ([A-Z0-9 ]{1,64})-----(.*?)-----END \1-----", re.DOTALL)
_CERTIFICATE_LABELS = frozenset({b"CERTIFICATE", b"X509 CERTIFICATE"})
_PKCS7_LABELS = frozenset({b"PKCS7"})
_KEY_LABELS = frozenset({b"PRIVATE KEY", b"RSA PRIVATE KEY", b"EC PRIVATE KEY"})
_ENCRYPTED_KEY_LABEL = b"ENCRYPTED PRIVATE KEY"
_LEGACY_ENCRYPTED_HEADER = b"Proc-Type: 4,ENCRYPTED"


def fingerprint(cert: x509.Certificate) -> str:
    """SHA-256 fingerprint as lowercase hex (cert_version.fingerprint_sha256)."""
    return cert.fingerprint(hashes.SHA256()).hex()


def public_key_pin(cert: x509.Certificate) -> str:
    """SHA-256 of the public key (SubjectPublicKeyInfo) in base64, as ``pin-sha256``."""
    der = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def private_key_pkcs8_der(key: PrivateKeyTypes) -> bytes:
    """The private key as unencrypted PKCS#8 DER, the form handed to the vault (M2-Q10)."""
    return key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


@dataclass(frozen=True)
class ParsedImport:
    # De-duplicated by fingerprint, in input order.
    certificates: tuple[x509.Certificate, ...]
    private_key: PrivateKeyTypes | None = field(repr=False)
    findings: tuple[Finding, ...] = ()
    # Source formats seen (SourceFormat values, sorted), recorded in the import audit.
    formats: tuple[str, ...] = ()


class SourceFormat:
    """Format names for the audit details; never file names or content.

    Key formats are "key" / "encrypted_key", so a repr never shows the word "private_key"
    (tests check that ParsedImport's repr hides its private_key field).
    """

    PEM = "pem"
    DER = "der"
    P7B = "p7b"
    PKCS12 = "pkcs12"
    PRIVATE_KEY = "key"
    ENCRYPTED_PRIVATE_KEY = "encrypted_key"


def parse_import(
    files: Sequence[bytes], password: str | None, limits: ImportLimits
) -> ParsedImport:
    """Parse one import. Raises CertImportError when it cannot be imported at all."""
    if not files or not any(f.strip() for f in files):
        raise CertImportError(IssueCode.EMPTY_IMPORT)
    if len(files) > limits.max_files:
        raise CertImportError(IssueCode.TOO_MANY_FILES, limit=limits.max_files)
    if sum(len(f) for f in files) > limits.max_bytes:
        raise CertImportError(IssueCode.IMPORT_TOO_LARGE, limit=limits.max_bytes)
    if password is not None and len(password) > limits.password_max_length:
        raise CertImportError(IssueCode.PASSWORD_TOO_LONG, limit=limits.password_max_length)

    parser = _Parser(limits, None if password is None else password.encode())
    for index, data in enumerate(files):
        if b"-----BEGIN " in data:
            parser.pem(data, index)
        else:
            parser.der(data, index)
    return parser.result()


class _Parser:
    def __init__(self, limits: ImportLimits, password: bytes | None) -> None:
        self._limits = limits
        self._password = password
        self._certs: list[x509.Certificate] = []
        self._keys: list[PrivateKeyTypes] = []
        self._formats: set[str] = set()

    # --- formats ------------------------------------------------------------------------

    def pem(self, data: bytes, index: int) -> None:
        blocks = list(_PEM_BLOCK.finditer(data))
        if not blocks:
            raise CertImportError(IssueCode.UNPARSEABLE, file=index)
        for block in blocks:
            label, body, whole = block.group(1), block.group(2), block.group(0)
            try:
                if label in _CERTIFICATE_LABELS:
                    self._add_certs([x509.load_pem_x509_certificate(whole)], index)
                    self._formats.add(SourceFormat.PEM)
                elif label in _PKCS7_LABELS:
                    self._add_certs(pkcs7.load_pem_pkcs7_certificates(whole), index)
                    self._formats.add(SourceFormat.P7B)
                elif label == _ENCRYPTED_KEY_LABEL:
                    self._encrypted_pkcs8(_pem_body(body, index), index)
                elif label in _KEY_LABELS:
                    self._pem_key(whole, encrypted=_LEGACY_ENCRYPTED_HEADER in body, index=index)
                else:
                    raise CertImportError(
                        IssueCode.UNSUPPORTED_PEM_BLOCK, file=index, label=label.decode()
                    )
            except (ValueError, TypeError, UnsupportedAlgorithm):
                raise CertImportError(IssueCode.UNPARSEABLE, file=index) from None

    def der(self, data: bytes, index: int) -> None:
        certs, der_format = _try_der_certificates(data)
        if certs is not None:
            self._add_certs(certs, index)
            self._formats.add(der_format)
            return
        pfx = kdf.pkcs12_der(data)
        if pfx is not None:
            # The DER re-encoding (BER files are common) is both checked and decrypted.
            self._pkcs12(pfx, index)
        elif kdf.looks_like_encrypted_pkcs8(data):
            self._encrypted_pkcs8(data, index)
        else:
            try:
                key = serialization.load_der_private_key(
                    data, None, unsafe_skip_rsa_key_validation=True
                )
            except (ValueError, TypeError, UnsupportedAlgorithm):
                raise CertImportError(IssueCode.UNPARSEABLE, file=index) from None
            self._add_key(key, index, validated=False)
            self._formats.add(SourceFormat.PRIVATE_KEY)

    def _pkcs12(self, data: bytes, index: int) -> None:
        # KDF parameters first: decrypting runs the KDF at whatever cost the file declares.
        kdf.check_pkcs12(data, self._limits, file_index=index)
        try:
            loaded = pkcs12.load_pkcs12(data, self._password)
        except UnsupportedAlgorithm:
            raise CertImportError(IssueCode.UNSUPPORTED_ENCRYPTION, file=index) from None
        except ValueError:
            # cryptography cannot tell a wrong password from damaged data.
            code = (
                IssueCode.PASSWORD_REQUIRED if self._password is None else IssueCode.WRONG_PASSWORD
            )
            raise CertImportError(code, file=index) from None
        certs = [c.certificate for c in loaded.additional_certs]
        if loaded.cert is not None:
            certs.insert(0, loaded.cert.certificate)
        self._add_certs(certs, index)
        self._formats.add(SourceFormat.PKCS12)
        if loaded.key is not None:
            # Loaded (and validated) by PKCS#12 parsing; only the size limit remains to check.
            self._add_key(loaded.key, index, validated=True)

    def _encrypted_pkcs8(self, der: bytes, index: int) -> None:
        kdf.check_encrypted_pkcs8(der, self._limits, file_index=index)
        if self._password is None:
            raise CertImportError(IssueCode.PASSWORD_REQUIRED, file=index)
        try:
            # One argument per line: gitleaks' generic-api-key rule reads "password, <word>=..."
            # on a single line as a credential assignment.
            key = serialization.load_der_private_key(
                der,
                self._password,
                unsafe_skip_rsa_key_validation=True,
            )
        except UnsupportedAlgorithm:
            raise CertImportError(IssueCode.UNSUPPORTED_ENCRYPTION, file=index) from None
        except (ValueError, TypeError):
            raise CertImportError(IssueCode.WRONG_PASSWORD, file=index) from None
        self._add_key(key, index, validated=False)
        self._formats.add(SourceFormat.ENCRYPTED_PRIVATE_KEY)

    def _pem_key(self, whole: bytes, *, encrypted: bool, index: int) -> None:
        # Legacy encrypted PEM derives its key with one MD5 round: no KDF cost to limit.
        if encrypted and self._password is None:
            raise CertImportError(IssueCode.PASSWORD_REQUIRED, file=index)
        try:
            key = serialization.load_pem_private_key(
                whole,
                self._password if encrypted else None,
                unsafe_skip_rsa_key_validation=True,
            )
        except ValueError:
            if encrypted:
                raise CertImportError(IssueCode.WRONG_PASSWORD, file=index) from None
            raise
        self._add_key(key, index, validated=False)
        self._formats.add(
            SourceFormat.ENCRYPTED_PRIVATE_KEY if encrypted else SourceFormat.PRIVATE_KEY
        )

    # --- collected material -------------------------------------------------------------

    def _add_certs(self, certs: Sequence[x509.Certificate], index: int) -> None:
        for cert in certs:
            self._certs.append(cert)
            if len(self._certs) > self._limits.max_certs:
                raise CertImportError(IssueCode.TOO_MANY_CERTIFICATES, limit=self._limits.max_certs)
            try:
                # Malformed extensions only surface when read; read them now, once.
                _ = cert.extensions
            except ValueError:
                raise CertImportError(IssueCode.UNPARSEABLE, file=index) from None
            try:
                public_key = cert.public_key()
            except (ValueError, UnsupportedAlgorithm):
                # Unknown key types are reported by the policy check (UNSUPPORTED_KEY_TYPE).
                continue
            if (
                isinstance(public_key, rsa.RSAPublicKey)
                and public_key.key_size > self._limits.rsa_max_bits
            ):
                raise CertImportError(
                    IssueCode.RSA_KEY_TOO_LARGE, file=index, limit=self._limits.rsa_max_bits
                )

    def _add_key(self, key: PrivateKeyTypes, index: int, *, validated: bool) -> None:
        if isinstance(key, rsa.RSAPrivateKey):
            # Checked before validation: validating an RSA key costs seconds at 8192 bits
            # and grows quickly beyond.
            if key.key_size > self._limits.rsa_max_bits:
                raise CertImportError(
                    IssueCode.RSA_KEY_TOO_LARGE, file=index, limit=self._limits.rsa_max_bits
                )
            if not validated:
                try:
                    key = serialization.load_der_private_key(private_key_pkcs8_der(key), None)
                except ValueError:
                    raise CertImportError(IssueCode.UNPARSEABLE, file=index) from None
        self._keys.append(key)

    def result(self) -> ParsedImport:
        findings: list[Finding] = []
        unique: dict[str, x509.Certificate] = {}
        for cert in self._certs:
            fp = fingerprint(cert)
            if fp in unique:
                findings.append(Finding(IssueCode.DUPLICATE_CERTIFICATE, Severity.INFO, fp))
            else:
                unique[fp] = cert
        keys: dict[bytes, PrivateKeyTypes] = {}
        for key in self._keys:
            spki = key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            keys.setdefault(spki, key)
        if len(keys) > 1:
            # One import is one certificate (M2-Q10 (b)), so at most one private key.
            raise CertImportError(IssueCode.MULTIPLE_PRIVATE_KEYS, count=len(keys))
        return ParsedImport(
            certificates=tuple(unique.values()),
            private_key=next(iter(keys.values()), None),
            findings=tuple(findings),
            formats=tuple(sorted(self._formats)),
        )


def _try_der_certificates(data: bytes) -> tuple[list[x509.Certificate] | None, str]:
    """A DER certificate or a DER P7B, with its format; None when the data is neither."""
    try:
        return [x509.load_der_x509_certificate(data)], SourceFormat.DER
    except ValueError:
        pass
    try:
        return pkcs7.load_der_pkcs7_certificates(data), SourceFormat.P7B
    except (ValueError, UnsupportedAlgorithm):
        return None, SourceFormat.DER


def _pem_body(body: bytes, index: int) -> bytes:
    try:
        return base64.b64decode(b"".join(body.split()), validate=True)
    except (binascii.Error, ValueError):
        raise CertImportError(IssueCode.UNPARSEABLE, file=index) from None
