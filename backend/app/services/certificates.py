"""Certificate library storage (M2 WP-3): versions from accepted imports, Site links, key reuse.

Permission checks and auditing stay in the routes (``app.api.routes.certificates``); this module
only reads and writes rows. Private keys go through ``app.vault.cert_keys`` only.
"""

import ipaddress
import uuid
from collections.abc import Collection
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from sqlalchemy import Select, delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.certs.isolation import ImportOutcome
from app.certs.parse import fingerprint
from app.models import Certificate, CertificateSite, CertSource, CertVersion, Site, Tenant
from app.vault import Vault
from app.vault.cert_keys import CertKeyRef, rewrap_cert_key, seal_cert_key


async def new_id(db: AsyncSession) -> uuid.UUID:
    """A uuidv7 from the database (same generator as the primary key default).

    A version's id is needed before its row exists: the private key is sealed for it.
    """
    value = await db.scalar(select(func.uuidv7()))
    if not isinstance(value, uuid.UUID):
        raise RuntimeError("uuidv7() returned no uuid")
    return value


def spki(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def san_entries(cert: x509.Certificate) -> list[dict[str, Any]]:
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    except x509.ExtensionNotFound:
        return []
    entries: list[dict[str, Any]] = []
    for name in ext:
        if isinstance(name, x509.DNSName):
            entries.append({"type": "dns", "value": name.value})
        elif isinstance(name, x509.IPAddress):
            value = name.value
            text = (
                value.compressed
                if isinstance(value, ipaddress.IPv4Address | ipaddress.IPv6Address)
                else str(value)
            )
            entries.append({"type": "ip", "value": text})
        elif isinstance(name, x509.RFC822Name):
            entries.append({"type": "email", "value": name.value})
        elif isinstance(name, x509.UniformResourceIdentifier):
            entries.append({"type": "uri", "value": name.value})
    return entries


def version_from(
    outcome: ImportOutcome,
    *,
    version_id: uuid.UUID,
    certificate: Certificate,
    version_no: int,
    private_key_enc: bytes,
    key_reused: bool,
    source: CertSource = CertSource.UPLOAD,
) -> CertVersion:
    """A version row for an accepted import (``outcome.accepted``), or for a self-signed
    certificate assessed the same way (WP-6)."""
    if outcome.leaf_der is None:
        raise ValueError("not an accepted import")
    leaf = x509.load_der_x509_certificate(outcome.leaf_der)
    return CertVersion(
        id=version_id,
        tenant_id=certificate.tenant_id,
        certificate_id=certificate.id,
        version_no=version_no,
        leaf_der=outcome.leaf_der,
        chain_der=list(outcome.chain_der),
        private_key_enc=private_key_enc,
        fingerprint_sha256=fingerprint(leaf),
        subject_dn=leaf.subject.rfc4514_string(),
        issuer_dn=leaf.issuer.rfc4514_string(),
        serial_number=format(leaf.serial_number, "x"),
        not_before=leaf.not_valid_before_utc,
        not_after=leaf.not_valid_after_utc,
        san=san_entries(leaf),
        source=source,
        key_reused=key_reused,
    )


def seal_key(vault: Vault, tenant_id: uuid.UUID, version_id: uuid.UUID, key_der: bytes) -> bytes:
    return seal_cert_key(vault, CertKeyRef(tenant_id, version_id), key_der)


async def reusable_key_version(
    db: AsyncSession, certificate_id: uuid.UUID, leaf_der: bytes
) -> CertVersion | None:
    """The newest version whose leaf has the same public key as ``leaf_der`` (key reuse).

    Comparing public keys needs no decryption; the key itself is only re-wrapped in the vault.
    """
    target = spki(x509.load_der_x509_certificate(leaf_der))
    versions = await db.scalars(
        select(CertVersion)
        .where(CertVersion.certificate_id == certificate_id)
        .order_by(CertVersion.version_no.desc())
    )
    for version in versions:
        if spki(x509.load_der_x509_certificate(version.leaf_der)) == target:
            return version
    return None


def rewrap_key(vault: Vault, source: CertVersion, target_id: uuid.UUID) -> bytes:
    return rewrap_cert_key(
        vault,
        source.private_key_enc,
        CertKeyRef(source.tenant_id, source.id),
        CertKeyRef(source.tenant_id, target_id),
    )


async def next_version_no(db: AsyncSession, certificate_id: uuid.UUID) -> int:
    current = await db.scalar(
        select(func.max(CertVersion.version_no)).where(CertVersion.certificate_id == certificate_id)
    )
    return (current or 0) + 1


async def fingerprint_exists(db: AsyncSession, certificate_id: uuid.UUID, fp: str) -> bool:
    found = await db.scalar(
        select(CertVersion.id).where(
            CertVersion.certificate_id == certificate_id, CertVersion.fingerprint_sha256 == fp
        )
    )
    return found is not None


async def site_ids_of(db: AsyncSession, certificate_id: uuid.UUID) -> list[uuid.UUID]:
    rows = await db.scalars(
        select(CertificateSite.site_id)
        .where(CertificateSite.certificate_id == certificate_id)
        .order_by(CertificateSite.site_id)
    )
    return list(rows)


async def site_ids_by_certificate(
    db: AsyncSession, certificate_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, list[uuid.UUID]]:
    result: dict[uuid.UUID, list[uuid.UUID]] = {cid: [] for cid in certificate_ids}
    if not certificate_ids:
        return result
    rows = await db.execute(
        select(CertificateSite.certificate_id, CertificateSite.site_id)
        .where(CertificateSite.certificate_id.in_(certificate_ids))
        .order_by(CertificateSite.site_id)
    )
    for cert_id, site_id in rows:
        result[cert_id].append(site_id)
    return result


def certificates_of_site(site_id: uuid.UUID) -> Select[uuid.UUID]:
    """Subquery: ids of the certificates linked to ``site_id`` (list filter)."""
    return select(CertificateSite.certificate_id).where(CertificateSite.site_id == site_id)


async def tenant_has_sites(
    db: AsyncSession, tenant_id: uuid.UUID, site_ids: Collection[uuid.UUID]
) -> bool:
    """Every id is a Site of ``tenant_id``."""
    wanted = set(site_ids)
    if not wanted:
        return True
    found = await db.scalars(
        select(Site.id).where(Site.tenant_id == tenant_id, Site.id.in_(wanted))
    )
    return set(found) == wanted


async def replace_sites(
    db: AsyncSession, certificate: Certificate, site_ids: Collection[uuid.UUID]
) -> None:
    await db.execute(
        delete(CertificateSite).where(CertificateSite.certificate_id == certificate.id)
    )
    for site_id in sorted(set(site_ids), key=str):
        db.add(
            CertificateSite(
                certificate_id=certificate.id, site_id=site_id, tenant_id=certificate.tenant_id
            )
        )


async def expiry_threshold(db: AsyncSession, tenant_id: uuid.UUID, own: int | None) -> int | None:
    """The certificate's own threshold, else the tenant's (Site thresholds: Q-27, later)."""
    if own is not None:
        return own
    value = await db.scalar(select(Tenant.expiry_threshold_days).where(Tenant.id == tenant_id))
    return None if value is None else int(value)


async def name_taken(
    db: AsyncSession, tenant_id: uuid.UUID, name: str, exclude: uuid.UUID | None = None
) -> bool:
    query = select(Certificate.id).where(
        Certificate.tenant_id == tenant_id, Certificate.name == name
    )
    if exclude is not None:
        query = query.where(Certificate.id != exclude)
    return await db.scalar(query) is not None
