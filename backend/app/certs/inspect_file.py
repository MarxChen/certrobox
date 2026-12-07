"""Reading an uploaded file for a file inspection (M3 WP-4b), in the isolated parser.

The upload uses the import formats (PEM, DER, P7B, PKCS#12, with an optional private key) and
the import limits (M2-Q23 settings). It runs in the parsing child process
(``app.certs.isolation.CertParser.run``) for the same reasons as an import: a PKCS#12 file
can only be fully checked after decrypting it.

Only public material leaves the child: the certificates as DER, in the order given, and
whether the private key belongs to the leaf. The key and the password are never returned,
stored, queued or logged (M3-Q19: a key may only be uploaded where private-key upload is on).
"""

from dataclasses import dataclass, field

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes

from app.certs.errors import CertImportError, Finding
from app.certs.limits import ImportLimits
from app.certs.parse import parse_import
from app.certs.policy import select_leaf


@dataclass(frozen=True)
class FileRequest:
    files: tuple[bytes, ...] = field(repr=False)
    password: str | None = field(repr=False)
    limits: ImportLimits


@dataclass(frozen=True)
class FileOutcome:
    # DER, de-duplicated, in the order given.
    certificates: tuple[bytes, ...] = ()
    # Parse findings, or the one finding that made the file unreadable.
    findings: tuple[Finding, ...] = ()
    has_private_key: bool = False
    # Whether the uploaded key belongs to the leaf; None without a key or without one leaf.
    key_matches: bool | None = None
    formats: tuple[str, ...] = ()


def _spki(public_key: object) -> bytes | None:
    try:
        return public_key.public_bytes(  # type: ignore[attr-defined, no-any-return]
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    except (AttributeError, ValueError, UnsupportedAlgorithm):
        return None


def key_matches(leaf: x509.Certificate, key: PrivateKeyTypes) -> bool:
    try:
        leaf_spki = _spki(leaf.public_key())
    except (ValueError, UnsupportedAlgorithm):
        return False
    return leaf_spki is not None and leaf_spki == _spki(key.public_key())


def read_file(request: FileRequest) -> FileOutcome:
    """Parse the upload. Runs inside the child process."""
    try:
        parsed = parse_import(request.files, request.password, request.limits)
    except CertImportError as exc:
        return FileOutcome(findings=(exc.as_finding(),))
    matches: bool | None = None
    if parsed.private_key is not None:
        leaf, _ = select_leaf(parsed.certificates)
        if leaf is not None:
            matches = key_matches(leaf, parsed.private_key)
    return FileOutcome(
        certificates=tuple(c.public_bytes(serialization.Encoding.DER) for c in parsed.certificates),
        findings=parsed.findings,
        has_private_key=parsed.private_key is not None,
        key_matches=matches,
        formats=parsed.formats,
    )
