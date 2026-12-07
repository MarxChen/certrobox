"""Test data for trust stores (M3 WP-1): self-made roots in the published formats.

The CCADB header rows are the ones the project owner read on crx-dev on 2026-12-07.
"""

import csv
import io
import tarfile
from collections.abc import Sequence

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from app.models import TrustPlatform
from tests import cert_fixtures as f

COMMON = [
    "CA Owner",
    "Certificate Name",
    "SHA-256 Fingerprint",
    "SPKI SHA256",
    "Valid From (GMT)",
    "Valid To (GMT)",
    "Full CRL Issued By This CA",
    "JSON Array of Partitioned CRLs",
    "X.509 Certificate (PEM)",
]
HEADERS: dict[TrustPlatform, list[str]] = {
    TrustPlatform.MOZILLA: [
        *COMMON,
        "Mozilla Status",
        "Distrust for TLS After Date",
        "Mozilla Applied Constraints",
    ],
    TrustPlatform.CHROME: [
        *COMMON,
        "Google Chrome Status",
        "sct_not_after_sec",
        "permitted_dns_names",
    ],
    TrustPlatform.APPLE: [*COMMON, "Apple Status", "Apple Applied Constraints"],
    TrustPlatform.MICROSOFT: [
        *COMMON,
        "Microsoft Status",
        "Microsoft Not Before EKU List",
        "Microsoft Not Before Date",
        "Microsoft Disallow EKU List",
        "Microsoft Disabled Date",
        "Microsoft TLD Restriction",
    ],
}
STATUS: dict[TrustPlatform, str] = {
    TrustPlatform.MOZILLA: "Mozilla Status",
    TrustPlatform.CHROME: "Google Chrome Status",
    TrustPlatform.APPLE: "Apple Status",
    TrustPlatform.MICROSOFT: "Microsoft Status",
}


def root(cn: str) -> x509.Certificate:
    key = f.ec_key()
    return f.make_cert(cn, key.public_key(), issuer_key=key, ca=True, san=None)


def sha256(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def ccadb_row(
    platform: TrustPlatform,
    cert: x509.Certificate,
    *,
    status: str = "Included",
    extra: dict[str, str] | None = None,
    fingerprint: str | None = None,
    pem: str | None = None,
) -> dict[str, str]:
    row = dict.fromkeys(HEADERS[platform], "")
    row["CA Owner"] = "Test Owner"
    row["Certificate Name"] = cert.subject.rfc4514_string()
    # CCADB publishes upper-case hex.
    row["SHA-256 Fingerprint"] = fingerprint if fingerprint is not None else sha256(cert).upper()
    row["X.509 Certificate (PEM)"] = pem if pem is not None else f.pem(cert).decode()
    row[STATUS[platform]] = status
    row.update(extra or {})
    return row


def ccadb_csv(
    platform: TrustPlatform, rows: Sequence[dict[str, str]], header: list[str] | None = None
) -> bytes:
    out = io.StringIO(newline="")
    writer = csv.DictWriter(out, fieldnames=header or HEADERS[platform], extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return out.getvalue().encode()


def android_archive(certs: Sequence[x509.Certificate], *, text_prefix: bool = True) -> bytes:
    """The AOSP layout: one file per certificate, ``openssl x509 -text`` output before the PEM."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as archive:
        for i, cert in enumerate(certs):
            body = (b"Certificate:\n    Data: ...\n" if text_prefix else b"") + f.pem(cert)
            info = tarfile.TarInfo(f"{i:08x}.0")
            info.size = len(body)
            archive.addfile(info, io.BytesIO(body))
    return buf.getvalue()
