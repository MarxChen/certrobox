"""Parse published trust store lists (M3-Q03 S1). Pure functions: no network, no database.

Formats (verified on crx-dev 2026-12-07 for the CCADB headers):

- Microsoft, Apple, Chrome, Mozilla: the CCADB per-store "TLS Server Authentication" CSV
  reports. Every row has ``SHA-256 Fingerprint`` and ``X.509 Certificate (PEM)`` and the
  store's own status column (for example ``Mozilla Status``). Only rows whose status is
  ``Included`` count (WP-1 plan section 2); the others are counted as skipped. The store's
  constraint columns (``Distrust for TLS After Date``, ``Microsoft Disabled Date``,
  ``permitted_dns_names``...) are kept as published in ``attrs``; WP-3 interprets them.
- Android: the AOSP certificate files (``apex/ca-certificates/files`` of the Conscrypt module),
  as the gzip tar archive gitiles serves for that directory, or as PEM text (the files
  concatenated, for uploads). Every certificate found counts; there is no status.

A list is refused (``TrustStoreError``) when it cannot be read, has no usable root, exceeds the
limits, or has more than ``MAX_INVALID_ROWS`` rows that cannot be used (unparseable PEM, a
fingerprint that does not match the certificate). The same certificate listed twice counts once.
"""

import csv
import gzip
import hashlib
import io
import json
import re
import tarfile
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import datetime

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization

from app.models.enums import TrustPlatform

# Error codes (stored in audit records and trust_store_status; never response content).
FORMAT = "truststore_format"
UNPARSEABLE = "truststore_unparseable"
EMPTY = "truststore_empty"
TOO_LARGE = "truststore_too_large"
TOO_MANY = "truststore_too_many_roots"

MAX_ROOTS = 1000
# At most this many unusable rows are tolerated (and counted) before the list is refused.
MAX_INVALID_ROWS = 1
# Android archives: at most this many members, each at most this size.
MAX_ARCHIVE_MEMBERS = 2000
MAX_MEMBER_BYTES = 256 * 1024
# Longest attribute value kept (constraint columns are short; anything longer is cut).
ATTR_VALUE_MAX = 2048

COL_FINGERPRINT = "SHA-256 Fingerprint"
COL_PEM = "X.509 Certificate (PEM)"
COL_OWNER = "CA Owner"
INCLUDED = "included"


@dataclass(frozen=True)
class CcadbLayout:
    status: str
    # Columns kept in ``attrs`` besides the status and the owner.
    constraints: tuple[str, ...]


CCADB_LAYOUTS: dict[TrustPlatform, CcadbLayout] = {
    TrustPlatform.MOZILLA: CcadbLayout(
        "Mozilla Status", ("Distrust for TLS After Date", "Mozilla Applied Constraints")
    ),
    TrustPlatform.CHROME: CcadbLayout(
        "Google Chrome Status", ("sct_not_after_sec", "permitted_dns_names")
    ),
    TrustPlatform.APPLE: CcadbLayout("Apple Status", ("Apple Applied Constraints",)),
    TrustPlatform.MICROSOFT: CcadbLayout(
        "Microsoft Status",
        (
            "Microsoft Not Before EKU List",
            "Microsoft Not Before Date",
            "Microsoft Disallow EKU List",
            "Microsoft Disabled Date",
            "Microsoft TLD Restriction",
        ),
    ),
}

_PEM_BLOCK = re.compile(rb"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+?-----END CERTIFICATE-----")
_HEX = re.compile(r"^[0-9a-f]{64}$")


class TrustStoreError(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class ParsedRoot:
    der: bytes
    sha256: str
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    attrs: dict[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ParsedStore:
    platform: TrustPlatform
    roots: tuple[ParsedRoot, ...]
    skipped: int
    invalid: int
    # Hash of the normalised content: the roots' fingerprints and attributes, sorted. Two
    # downloads of an unchanged list give the same hash even if the file's layout differs.
    content_sha256: str


@dataclass(frozen=True)
class ParseRequest:
    """For the API's isolated parser process (uploads)."""

    platform: TrustPlatform
    content: bytes = field(repr=False)
    max_bytes: int


def parse_request(request: ParseRequest) -> ParsedStore | str:
    """Entry point for ``CertParser.run`` (runs in the child process). A refused list comes
    back as its error code: the child reports exceptions by type only."""
    try:
        return parse(request.platform, request.content, max_bytes=request.max_bytes)
    except TrustStoreError as exc:
        return exc.code


def parse(platform: TrustPlatform, content: bytes, *, max_bytes: int) -> ParsedStore:
    if len(content) > max_bytes:
        raise TrustStoreError(TOO_LARGE)
    if platform is TrustPlatform.ANDROID:
        roots, skipped, invalid = _android(content, max_bytes)
    else:
        roots, skipped, invalid = _ccadb(CCADB_LAYOUTS[platform], content)
    return _finish(platform, roots, skipped, invalid)


# --- CCADB ---------------------------------------------------------------------------------


def _ccadb(layout: CcadbLayout, content: bytes) -> tuple[list[ParsedRoot], int, int]:
    try:
        text = content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise TrustStoreError(UNPARSEABLE) from None
    reader = csv.DictReader(io.StringIO(text, newline=""))
    header = reader.fieldnames or []
    if not {COL_FINGERPRINT, COL_PEM, layout.status} <= set(header):
        raise TrustStoreError(FORMAT)
    roots: list[ParsedRoot] = []
    skipped = invalid = 0
    try:
        for row in reader:
            status = (row.get(layout.status) or "").strip()
            if status.lower() != INCLUDED:
                skipped += 1
                continue
            root = _ccadb_root(row, layout, status)
            if root is None:
                invalid += 1
            else:
                roots.append(root)
            _check_counts(len(roots), invalid)
    except csv.Error:
        raise TrustStoreError(UNPARSEABLE) from None
    return roots, skipped, invalid


def _ccadb_root(row: dict[str, str | None], layout: CcadbLayout, status: str) -> ParsedRoot | None:
    pem = (row.get(COL_PEM) or "").strip().strip("'\"").strip()
    expected = re.sub(r"[\s:]", "", row.get(COL_FINGERPRINT) or "").lower()
    if not _HEX.match(expected):
        return None
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    except (ValueError, UnicodeEncodeError):
        return None
    attrs = {layout.status: status}
    for column in (COL_OWNER, *layout.constraints):
        value = (row.get(column) or "").strip()
        if value:
            attrs[column] = value[:ATTR_VALUE_MAX]
    root = _root(cert, attrs)
    if root is None or root.sha256 != expected:
        return None
    return root


# --- Android -------------------------------------------------------------------------------


def _android(content: bytes, max_bytes: int) -> tuple[list[ParsedRoot], int, int]:
    blobs = _archive_members(content, max_bytes) if content[:2] == b"\x1f\x8b" else [content]
    roots: list[ParsedRoot] = []
    invalid = 0
    for blob in blobs:
        for block in _PEM_BLOCK.findall(blob):
            try:
                cert = x509.load_pem_x509_certificate(block)
            except ValueError:
                cert = None
            root = _root(cert, {}) if cert is not None else None
            if root is None:
                invalid += 1
            else:
                roots.append(root)
            _check_counts(len(roots), invalid)
    return roots, 0, invalid


def _archive_members(content: bytes, max_bytes: int) -> Iterator[bytes]:
    """Regular files of a gzip tar archive, with limits on count and (decompressed) size."""
    total = 0
    members = 0
    try:
        with tarfile.open(fileobj=io.BytesIO(content), mode="r:gz") as archive:
            for member in archive:
                members += 1
                if members > MAX_ARCHIVE_MEMBERS:
                    raise TrustStoreError(TOO_MANY)
                if not member.isfile():
                    continue
                if member.size > MAX_MEMBER_BYTES:
                    raise TrustStoreError(TOO_LARGE)
                total += member.size
                if total > max_bytes:
                    raise TrustStoreError(TOO_LARGE)
                handle = archive.extractfile(member)
                if handle is not None:
                    yield handle.read(MAX_MEMBER_BYTES + 1)[:MAX_MEMBER_BYTES]
    except (tarfile.TarError, gzip.BadGzipFile, EOFError, OSError):
        raise TrustStoreError(UNPARSEABLE) from None


# --- common --------------------------------------------------------------------------------


def _root(cert: x509.Certificate, attrs: dict[str, str]) -> ParsedRoot | None:
    try:
        der = cert.public_bytes(serialization.Encoding.DER)
        return ParsedRoot(
            der=der,
            sha256=cert.fingerprint(hashes.SHA256()).hex(),
            subject=cert.subject.rfc4514_string(),
            issuer=cert.issuer.rfc4514_string(),
            not_before=cert.not_valid_before_utc,
            not_after=cert.not_valid_after_utc,
            attrs=attrs,
        )
    except ValueError:
        # cryptography parses lazily: a malformed name or date surfaces here.
        return None


def _check_counts(roots: int, invalid: int) -> None:
    if roots > MAX_ROOTS:
        raise TrustStoreError(TOO_MANY)
    if invalid > MAX_INVALID_ROWS:
        raise TrustStoreError(UNPARSEABLE)


def _finish(
    platform: TrustPlatform, roots: Iterable[ParsedRoot], skipped: int, invalid: int
) -> ParsedStore:
    unique: dict[str, ParsedRoot] = {}
    for root in roots:
        unique.setdefault(root.sha256, root)
    if not unique:
        raise TrustStoreError(EMPTY)
    ordered = tuple(sorted(unique.values(), key=lambda r: r.sha256))
    normalised = json.dumps(
        [[r.sha256, r.attrs] for r in ordered], sort_keys=True, separators=(",", ":")
    )
    return ParsedStore(
        platform=platform,
        roots=ordered,
        skipped=skipped,
        invalid=invalid,
        content_sha256=hashlib.sha256(normalised.encode()).hexdigest(),
    )
