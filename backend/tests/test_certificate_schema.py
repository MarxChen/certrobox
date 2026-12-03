"""Certificate library tables (M2 WP-1): tenant consistency and integrity enforced by the database.

WP-1 adds no query API, so cross-tenant reads are tested from WP-3 on; here the database itself
must refuse to mix tenants.
"""

import hashlib
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import delete, select
from sqlalchemy.exc import DBAPIError, IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import Certificate, CertificateSite, CertSource, CertVersion, Site, Tenant
from tests.helpers import Factory

NOW = datetime(2026, 12, 3, tzinfo=UTC)


def _fingerprint(seed: str) -> str:
    return hashlib.sha256(seed.encode()).hexdigest()


def _version(cert: Certificate, no: int = 1, **values: Any) -> CertVersion:
    fields: dict[str, Any] = {
        "tenant_id": cert.tenant_id,
        "certificate_id": cert.id,
        "version_no": no,
        "leaf_der": b"leaf-%d" % no,
        "chain_der": [b"intermediate"],
        # Stand-in for an app.vault.cert_keys blob; the schema only stores bytes.
        "private_key_enc": b"sealed-key",
        "fingerprint_sha256": _fingerprint(f"{cert.id}-{no}"),
        "subject_dn": "CN=www.example.com",
        "issuer_dn": "CN=Example CA",
        "serial_number": "0a1b2c",
        "not_before": NOW,
        "not_after": NOW + timedelta(days=90),
        "san": [{"type": "dns", "value": "www.example.com"}],
        "source": CertSource.UPLOAD,
    }
    fields.update(values)
    return CertVersion(**fields)


@pytest.fixture
async def db(sessionmaker: async_sessionmaker[AsyncSession]) -> AsyncIterator[AsyncSession]:
    async with sessionmaker() as session:
        yield session


async def _cert(db: AsyncSession, tenant: Tenant, name: str = "*.example.com") -> Certificate:
    cert = Certificate(tenant_id=tenant.id, name=name)
    db.add(cert)
    await db.flush()
    return cert


async def test_certificate_with_first_version_and_sites(factory: Factory, db: AsyncSession) -> None:
    tenant = await factory.tenant("acme")
    site_a = await factory.site(tenant, "dc-a")
    site_b = await factory.site(tenant, "dc-b")
    cert = await _cert(db, tenant)
    version = _version(cert)
    db.add(version)
    await db.flush()
    cert.current_version_id = version.id
    db.add_all(
        [
            CertificateSite(certificate_id=cert.id, site_id=site_a.id, tenant_id=tenant.id),
            CertificateSite(certificate_id=cert.id, site_id=site_b.id, tenant_id=tenant.id),
        ]
    )
    await db.commit()

    stored = await db.get(CertVersion, version.id)
    assert stored is not None
    assert stored.chain_der == [b"intermediate"]
    assert stored.key_reused is False
    assert stored.private_key_enc == b"sealed-key"
    links = (await db.scalars(select(CertificateSite.site_id))).all()
    assert set(links) == {site_a.id, site_b.id}


async def test_version_without_private_key_is_refused(factory: Factory, db: AsyncSession) -> None:
    """Every version has a private key (M2-Q10 (a); an update reuses the previous one)."""
    tenant = await factory.tenant("acme")
    cert = await _cert(db, tenant)
    await db.commit()
    db.add(_version(cert, private_key_enc=None))
    with pytest.raises(IntegrityError):
        await db.commit()


async def test_certificate_without_site_is_allowed(factory: Factory, db: AsyncSession) -> None:
    """No Site means the whole tenant shares the certificate (M2-Q08 C-1)."""
    tenant = await factory.tenant("acme")
    cert = await _cert(db, tenant)
    db.add(_version(cert))
    await db.commit()
    assert (await db.scalars(select(CertificateSite))).all() == []


async def test_cannot_link_site_of_another_tenant(factory: Factory, db: AsyncSession) -> None:
    tenant_a = await factory.tenant("acme")
    tenant_b = await factory.tenant("globex")
    site_b = await factory.site(tenant_b, "dc-b")
    cert = await _cert(db, tenant_a)
    await db.commit()
    cert_id = cert.id  # plain value: rollback expires ORM objects
    for tenant_id in (tenant_a.id, tenant_b.id):
        db.add(CertificateSite(certificate_id=cert_id, site_id=site_b.id, tenant_id=tenant_id))
        with pytest.raises(IntegrityError):
            await db.commit()
        await db.rollback()


async def test_version_must_carry_its_certificates_tenant(
    factory: Factory, db: AsyncSession
) -> None:
    tenant_a = await factory.tenant("acme")
    tenant_b = await factory.tenant("globex")
    cert = await _cert(db, tenant_a)
    await db.commit()
    db.add(_version(cert, tenant_id=tenant_b.id))
    with pytest.raises(IntegrityError):
        await db.commit()


async def test_current_version_must_belong_to_the_certificate(
    factory: Factory, db: AsyncSession
) -> None:
    tenant = await factory.tenant("acme")
    first = await _cert(db, tenant, "first")
    other = await _cert(db, tenant, "other")
    foreign = _version(other)
    db.add(foreign)
    await db.commit()
    first.current_version_id = foreign.id
    # Deferred constraint: checked at commit.
    with pytest.raises(IntegrityError):
        await db.commit()


async def test_same_fingerprint_twice_in_one_certificate(
    factory: Factory, db: AsyncSession
) -> None:
    tenant = await factory.tenant("acme")
    cert = await _cert(db, tenant)
    fp = _fingerprint("same")
    db.add(_version(cert, 1, fingerprint_sha256=fp))
    await db.commit()
    db.add(_version(cert, 2, fingerprint_sha256=fp))
    with pytest.raises(IntegrityError):
        await db.commit()


async def test_same_fingerprint_in_two_certificates_is_allowed(
    factory: Factory, db: AsyncSession
) -> None:
    """Dedupe is per certificate (M2-Q11 B1), never across certificates or tenants."""
    tenant = await factory.tenant("acme")
    other_tenant = await factory.tenant("globex")
    fp = _fingerprint("shared")
    for cert in (
        await _cert(db, tenant, "one"),
        await _cert(db, tenant, "two"),
        await _cert(db, other_tenant, "one"),
    ):
        db.add(_version(cert, fingerprint_sha256=fp))
    await db.commit()


async def test_version_number_unique_per_certificate(factory: Factory, db: AsyncSession) -> None:
    tenant = await factory.tenant("acme")
    cert = await _cert(db, tenant)
    db.add(_version(cert, 1))
    await db.commit()
    db.add(_version(cert, 1, fingerprint_sha256=_fingerprint("another")))
    with pytest.raises(IntegrityError):
        await db.commit()


async def test_name_unique_per_tenant(factory: Factory, db: AsyncSession) -> None:
    tenant = await factory.tenant("acme")
    other_tenant = await factory.tenant("globex")
    await _cert(db, tenant, "www")
    await _cert(db, other_tenant, "www")
    await db.commit()
    db.add(Certificate(tenant_id=tenant.id, name="www"))
    with pytest.raises(IntegrityError):
        await db.commit()


@pytest.mark.parametrize(
    "values",
    [
        {"fingerprint_sha256": "A" * 64},
        {"fingerprint_sha256": "zz" * 32},
        {"serial_number": "0A:1B"},
        {"version_no": 0},
        {"san": {"type": "dns"}},
    ],
)
async def test_version_checks(factory: Factory, db: AsyncSession, values: dict[str, Any]) -> None:
    tenant = await factory.tenant("acme")
    cert = await _cert(db, tenant)
    await db.commit()
    db.add(_version(cert, **values))
    with pytest.raises(IntegrityError):
        await db.commit()


async def test_invalid_source_rejected(factory: Factory, db: AsyncSession) -> None:
    tenant = await factory.tenant("acme")
    cert = await _cert(db, tenant)
    await db.commit()
    version = _version(cert)
    db.add(version)
    await db.flush()
    with pytest.raises(DBAPIError):
        await db.execute(
            CertVersion.__table__.update()
            .where(CertVersion.id == version.id)
            .values(source="imported")
        )


@pytest.mark.parametrize("values", [{"expiry_notify_days": 0}, {"tags": {"a": 1}}])
async def test_certificate_checks(
    factory: Factory, db: AsyncSession, values: dict[str, Any]
) -> None:
    tenant = await factory.tenant("acme")
    db.add(Certificate(tenant_id=tenant.id, name="www", **values))
    with pytest.raises(IntegrityError):
        await db.commit()


async def test_deleting_a_site_only_unlinks(factory: Factory, db: AsyncSession) -> None:
    tenant = await factory.tenant("acme")
    site = await factory.site(tenant, "dc-a")
    cert = await _cert(db, tenant)
    db.add(CertificateSite(certificate_id=cert.id, site_id=site.id, tenant_id=tenant.id))
    await db.commit()
    await db.execute(delete(Site).where(Site.id == site.id))
    await db.commit()
    assert await db.get(Certificate, cert.id) is not None
    assert (await db.scalars(select(CertificateSite))).all() == []


async def test_tenant_with_certificates_cannot_be_deleted(
    factory: Factory, db: AsyncSession
) -> None:
    tenant = await factory.tenant("acme")
    await _cert(db, tenant)
    await db.commit()
    with pytest.raises(IntegrityError):
        await db.execute(delete(Tenant).where(Tenant.id == tenant.id))


async def test_certificate_with_versions_cannot_be_deleted(
    factory: Factory, db: AsyncSession
) -> None:
    """Deleting or retiring certificates is not in M2 (M2-Q14); versions keep them alive."""
    tenant = await factory.tenant("acme")
    cert = await _cert(db, tenant)
    db.add(_version(cert))
    await db.commit()
    cert_id: uuid.UUID = cert.id
    with pytest.raises(IntegrityError):
        await db.execute(delete(Certificate).where(Certificate.id == cert_id))
