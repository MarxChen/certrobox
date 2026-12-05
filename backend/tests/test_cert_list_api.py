"""Certificate list (M2 WP-7a): expiry status (Q-27 E2), filters, sort, counts, issuers, chain.

Certificates are inserted directly so their expiry can be set to the day; the expiry status is
computed by the database and must match ``app.certs.expiry.expiry_status``.
"""

import hashlib
import uuid
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.certs.expiry import ExpiryStatus, days_remaining, expiry_status
from app.models import (
    Certificate,
    CertificateSite,
    CertSource,
    CertVersion,
    Role,
    Site,
    Tenant,
)
from tests import cert_fixtures as f
from tests.cert_api_helpers import hierarchy
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

ISSUER = "CN=Test Issuing CA"
OTHER_ISSUER = "CN=Other CA,O=Other"
SPEC: dict[str, Any] = {
    "algorithm": "ec_p256",
    "subject": {"cn": "pending.example.com"},
    "san": [{"type": "dns", "value": "pending.example.com"}],
}


@dataclass
class Store:
    sm: async_sessionmaker[AsyncSession]
    serials: dict[str, str] = field(default_factory=dict)

    async def cert(
        self,
        tenant: Tenant,
        name: str,
        *,
        days: float | None,
        issuer: str = ISSUER,
        subject: str | None = None,
        san: tuple[str, ...] = (),
        sites: tuple[Site, ...] = (),
        notify: int | None = None,
        tags: tuple[str, ...] = (),
        chain: tuple[bytes, ...] = (),
        leaf: bytes = b"\x00",
        versions: int = 1,
    ) -> Certificate:
        """A certificate whose current version expires ``days`` days from now (plus an hour,
        so whole days survive the time the request takes)."""
        async with self.sm() as db:
            cert = Certificate(
                tenant_id=tenant.id, name=name, tags=list(tags), expiry_notify_days=notify
            )
            db.add(cert)
            await db.flush()
            for site in sites:
                db.add(
                    CertificateSite(certificate_id=cert.id, site_id=site.id, tenant_id=tenant.id)
                )
            now = datetime.now(UTC)
            current = None
            for no in range(1, versions + 1 if days is not None else 1):
                assert days is not None
                serial = hashlib.sha256(f"{name}-{no}".encode()).hexdigest()[:16].lstrip("0")
                self.serials[name] = serial
                current = CertVersion(
                    tenant_id=tenant.id,
                    certificate_id=cert.id,
                    version_no=no,
                    leaf_der=leaf,
                    chain_der=list(chain),
                    private_key_enc=b"sealed",
                    fingerprint_sha256=hashlib.sha256(f"{name}-{no}".encode()).hexdigest(),
                    subject_dn=subject or f"CN={name}",
                    issuer_dn=issuer,
                    serial_number=serial,
                    not_before=now - timedelta(days=400),
                    not_after=now + timedelta(days=days, hours=1),
                    san=[{"type": "dns", "value": v} for v in san],
                    source=CertSource.UPLOAD,
                )
                db.add(current)
                await db.flush()
            if current is not None:
                cert.current_version_id = current.id
            await db.commit()
            await db.refresh(cert)
            return cert


@dataclass
class World:
    store: Store
    acme: Tenant
    beta: Tenant
    site1: Site
    site2: Site
    admin: AsyncClient


@pytest.fixture
async def world(
    make_client: ClientFactory, factory: Factory, sessionmaker: async_sessionmaker[AsyncSession]
) -> World:
    acme, beta = await factory.tenant("Acme"), await factory.tenant("Beta")
    site1, site2 = await factory.site(acme, "S1"), await factory.site(acme, "S2")
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    admin = make_client()
    await login(admin, "acme-admin")
    return World(Store(sessionmaker), acme, beta, site1, site2, admin)


async def _list(client: AsyncClient, **params: Any) -> dict[str, Any]:
    response = await client.get("/api/certificates", params=params)
    assert response.status_code == 200, response.text
    body: dict[str, Any] = response.json()
    return body


def _names(body: dict[str, Any]) -> list[str]:
    return [item["name"] for item in body["items"]]


# --- expiry status -----------------------------------------------------------------------


def test_expiry_status_rules() -> None:
    now = datetime(2026, 12, 5, 12, tzinfo=UTC)
    assert days_remaining(now + timedelta(days=1, hours=23), now) == 1
    assert days_remaining(now - timedelta(hours=1), now) == -1
    assert days_remaining(now, now) == 0
    cases = [
        (None, 30, 7, ExpiryStatus.NO_VERSION),
        (-1, 30, 7, ExpiryStatus.EXPIRED),
        (0, 30, 7, ExpiryStatus.URGENT),
        (7, 30, 7, ExpiryStatus.URGENT),
        (8, 30, 7, ExpiryStatus.SOON),
        (30, 30, 7, ExpiryStatus.SOON),
        (31, 30, 7, ExpiryStatus.VALID),
        # A threshold at or below the urgent days leaves no "soon" band.
        (6, 5, 7, ExpiryStatus.URGENT),
        (7, 5, 7, ExpiryStatus.URGENT),
        (8, 5, 7, ExpiryStatus.VALID),
    ]
    for days, threshold, urgent, expected in cases:
        assert expiry_status(days, threshold, urgent) is expected, (days, threshold, urgent)


async def test_database_status_matches_the_rules(world: World) -> None:
    days_list = [-2, -1, 0, 6, 7, 8, 29, 30, 31, 90]
    for days in days_list:
        await world.store.cert(world.acme, f"d{days:+04d}", days=days)
    # Own threshold (10 days) overrides the tenant's 30; below the urgent days (5 < 7).
    await world.store.cert(world.acme, "own-10", days=10, notify=10)
    await world.store.cert(world.acme, "own-11", days=11, notify=10)
    await world.store.cert(world.acme, "own-5", days=6, notify=5)
    await world.store.cert(world.acme, "none", days=None)
    body = await _list(world.admin, sort="name", limit=200)
    assert body["total"] == len(days_list) + 4
    by_name = {item["name"]: item for item in body["items"]}
    for days in days_list:
        item = by_name[f"d{days:+04d}"]
        assert item["days_remaining"] == days
        assert (item["threshold_days"], item["urgent_days"]) == (30, 7)
        assert item["expiry_status"] == expiry_status(days, 30, 7).value, item
        assert item["version_count"] == 1
        assert item["pending_csr"] is False
    assert by_name["own-10"]["expiry_status"] == "soon"
    assert by_name["own-10"]["threshold_days"] == 10
    assert by_name["own-11"]["expiry_status"] == "valid"
    assert by_name["own-5"]["expiry_status"] == "urgent"
    none = by_name["none"]
    assert (none["days_remaining"], none["expiry_status"], none["version_count"]) == (
        None,
        "no_version",
        0,
    )


async def test_tenant_urgent_days_change_the_status(world: World, factory: Factory) -> None:
    await world.store.cert(world.acme, "ten", days=10)
    assert (await _list(world.admin))["items"][0]["expiry_status"] == "soon"
    response = await world.admin.patch(
        f"/api/tenants/{world.acme.id}", json={"expiry_urgent_days": 14}
    )
    assert response.status_code == 200
    item = (await _list(world.admin))["items"][0]
    assert (item["expiry_status"], item["urgent_days"]) == ("urgent", 14)
    detail = (await world.admin.get(f"/api/certificates/{item['id']}")).json()
    assert (detail["expiry_status"], detail["days_remaining"]) == ("urgent", 10)


# --- filters, sort and counts ------------------------------------------------------------


async def test_sort_by_days_puts_certificates_without_version_last(world: World) -> None:
    await world.store.cert(world.acme, "b-none", days=None)
    await world.store.cert(world.acme, "c-60", days=60)
    await world.store.cert(world.acme, "a-expired", days=-3)
    await world.store.cert(world.acme, "d-5", days=5)
    assert _names(await _list(world.admin)) == ["a-expired", "d-5", "c-60", "b-none"]
    assert _names(await _list(world.admin, sort="name")) == ["a-expired", "b-none", "c-60", "d-5"]
    page = await _list(world.admin, limit=2, offset=1)
    assert (_names(page), page["total"]) == (["d-5", "c-60"], 4)
    assert (await world.admin.get("/api/certificates", params={"sort": "x"})).status_code == 422


async def test_status_filter_and_summary(world: World) -> None:
    for name, days in (("e1", -1), ("e2", -5), ("u", 3), ("s", 20), ("v", 100)):
        await world.store.cert(world.acme, name, days=days)
    await world.store.cert(world.acme, "n", days=None)
    assert _names(await _list(world.admin, status="expired", sort="name")) == ["e1", "e2"]
    body = await _list(world.admin, status=["urgent", "no_version"], sort="name")
    assert _names(body) == ["n", "u"]
    summary = (await world.admin.get("/api/certificates/summary")).json()
    assert summary == {
        "expired": 2,
        "urgent": 1,
        "soon": 1,
        "valid": 1,
        "no_version": 1,
        "total": 6,
    }
    # The summary ignores its own status filter but keeps the others.
    summary = (
        await world.admin.get("/api/certificates/summary", params={"status": "valid", "q": "e"})
    ).json()
    assert summary == {
        "expired": 2,
        "urgent": 0,
        "soon": 0,
        "valid": 0,
        "no_version": 0,
        "total": 2,
    }
    bad = await world.admin.get("/api/certificates", params={"status": "red"})
    assert bad.status_code == 422


async def test_search_covers_name_subject_san_serial_and_fingerprint(world: World) -> None:
    await world.store.cert(world.acme, "web", days=50, san=("www.example.com", "api.example.com"))
    await world.store.cert(world.acme, "mail", days=50, subject="CN=mx.example.org,O=Mail Corp")
    await world.store.cert(world.acme, "vpn", days=50)
    assert _names(await _list(world.admin, q="WEB")) == ["web"]
    assert _names(await _list(world.admin, q="api.example")) == ["web"]
    assert _names(await _list(world.admin, q="mail corp")) == ["mail"]
    serial = world.store.serials["vpn"]
    spaced = ":".join(serial[i : i + 2] for i in range(0, len(serial), 2)).upper()
    assert _names(await _list(world.admin, q=spaced)) == ["vpn"]
    assert _names(await _list(world.admin, q="00" + serial)) == ["vpn"]
    fp = hashlib.sha256(b"mail-1").hexdigest()
    assert _names(await _list(world.admin, q=fp[:20])) == ["mail"]
    # LIKE wildcards are matched literally.
    assert _names(await _list(world.admin, q="%")) == []
    # The SAN type is not searched, only the value.
    assert _names(await _list(world.admin, q="dns")) == []


async def test_other_filters(world: World) -> None:
    h = hierarchy()
    inter = f.der(h.inter)
    await world.store.cert(world.acme, "chained", days=50, chain=(inter,), tags=("web",))
    await world.store.cert(world.acme, "other", days=200, issuer=OTHER_ISSUER, sites=(world.site1,))
    await world.store.cert(world.acme, "self", days=100, issuer="CN=self", subject="CN=self")
    await world.store.cert(world.acme, "none", days=None, sites=(world.site2,))
    fp = hashlib.sha256(inter).hexdigest()
    assert _names(await _list(world.admin, intermediate=fp.upper())) == ["chained"]
    assert _names(await _list(world.admin, intermediate="0" * 64)) == []
    bad = await world.admin.get("/api/certificates", params={"intermediate": "abc"})
    assert bad.status_code == 422
    assert _names(await _list(world.admin, issuer=OTHER_ISSUER)) == ["other"]
    assert _names(await _list(world.admin, issuer="self_signed")) == ["self"]
    assert _names(await _list(world.admin, tag="web")) == ["chained"]
    assert _names(await _list(world.admin, site_id=str(world.site1.id))) == ["other"]
    now = datetime.now(UTC)
    window = {
        "expires_after": (now + timedelta(days=60)).isoformat(),
        "expires_before": (now + timedelta(days=150)).isoformat(),
    }
    assert _names(await _list(world.admin, **window)) == ["self"]
    assert _names(await _list(world.admin, tenant_id=str(world.acme.id), sort="name")) == [
        "chained",
        "none",
        "other",
        "self",
    ]


async def test_issuer_counts(world: World) -> None:
    await world.store.cert(world.acme, "a", days=50)
    await world.store.cert(world.acme, "b", days=50)
    await world.store.cert(world.acme, "c", days=-1, issuer=OTHER_ISSUER)
    await world.store.cert(world.acme, "s1", days=50, issuer="CN=s1", subject="CN=s1")
    await world.store.cert(world.acme, "s2", days=50, issuer="CN=s2", subject="CN=s2")
    await world.store.cert(world.acme, "n", days=None)
    rows = (await world.admin.get("/api/certificates/issuers")).json()
    assert rows == [
        {"issuer_dn": None, "self_signed": True, "count": 2},
        {"issuer_dn": ISSUER, "self_signed": False, "count": 2},
        {"issuer_dn": OTHER_ISSUER, "self_signed": False, "count": 1},
    ]
    # Other filters apply; the issuer filter itself does not.
    rows = (
        await world.admin.get(
            "/api/certificates/issuers", params={"status": "expired", "issuer": ISSUER}
        )
    ).json()
    assert rows == [{"issuer_dn": OTHER_ISSUER, "self_signed": False, "count": 1}]


async def test_version_count_and_pending_csr(world: World) -> None:
    await world.store.cert(world.acme, "renewed", days=50, versions=3)
    response = await world.admin.post("/api/certificates/csr", json={"name": "pending", **SPEC})
    assert response.status_code == 201, response.text
    by_name = {i["name"]: i for i in (await _list(world.admin))["items"]}
    assert (by_name["renewed"]["version_count"], by_name["renewed"]["pending_csr"]) == (3, False)
    assert by_name["renewed"]["current_version"]["version_no"] == 3
    pending = by_name["pending"]
    assert (pending["version_count"], pending["pending_csr"], pending["expiry_status"]) == (
        0,
        True,
        "no_version",
    )
    # Responses of the write endpoints carry the same columns.
    assert response.json()["certificate"]["pending_csr"] is True


# --- chain -------------------------------------------------------------------------------


async def test_version_chain(world: World) -> None:
    h = hierarchy()
    cert = await world.store.cert(
        world.acme, "web", days=50, leaf=f.der(h.leaf), chain=(f.der(h.inter),)
    )
    url = f"/api/certificates/{cert.id}/versions/{cert.current_version_id}/chain"
    response = await world.admin.get(url)
    assert response.status_code == 200
    leaf, inter = response.json()
    assert leaf["kind"] == "leaf"
    assert leaf["subject_dn"] == h.leaf.subject.rfc4514_string()
    assert leaf["issuer_dn"] == h.inter.subject.rfc4514_string()
    assert leaf["fingerprint_sha256"] == hashlib.sha256(f.der(h.leaf)).hexdigest()
    assert leaf["serial_number"] == format(h.leaf.serial_number, "x")
    assert leaf["self_signed"] is False
    assert inter["kind"] == "intermediate"
    assert inter["subject_dn"] == h.inter.subject.rfc4514_string()
    other = await world.store.cert(world.acme, "other", days=50, leaf=f.der(h.leaf))
    wrong = f"/api/certificates/{cert.id}/versions/{other.current_version_id}/chain"
    assert (await world.admin.get(wrong)).status_code == 404


async def test_self_signed_chain_entry(world: World) -> None:
    response = await world.admin.post(
        "/api/certificates/self-signed", json={"name": "self", **SPEC}
    )
    assert response.status_code == 201, response.text
    cert = response.json()["certificate"]
    url = f"/api/certificates/{cert['id']}/versions/{cert['current_version']['id']}/chain"
    entries = (await world.admin.get(url)).json()
    assert [(e["kind"], e["self_signed"]) for e in entries] == [("leaf", True)]
    rows = (await world.admin.get("/api/certificates/issuers")).json()
    assert rows == [{"issuer_dn": None, "self_signed": True, "count": 1}]


# --- scope -------------------------------------------------------------------------------


async def test_other_tenant_sees_nothing(
    world: World, make_client: ClientFactory, factory: Factory
) -> None:
    h = hierarchy()
    cert = await world.store.cert(world.acme, "web", days=5, leaf=f.der(h.leaf))
    await world.store.cert(world.beta, "beta-only", days=100)
    await factory.user("beta-admin", tenant=world.beta, roles=[(Role.TENANT_ADMIN, None)])
    beta = make_client()
    await login(beta, "beta-admin")
    assert _names(await _list(beta)) == ["beta-only"]
    assert _names(await _list(beta, tenant_id=str(world.acme.id))) == []
    assert _names(await _list(beta, q="web")) == []
    summary = (await beta.get("/api/certificates/summary")).json()
    assert (summary["valid"], summary["total"]) == (1, 1)
    acme_only = {"tenant_id": str(world.acme.id)}
    assert (await beta.get("/api/certificates/summary", params=acme_only)).json()["total"] == 0
    rows = (await beta.get("/api/certificates/issuers")).json()
    assert rows == [{"issuer_dn": ISSUER, "self_signed": False, "count": 1}]
    chain = f"/api/certificates/{cert.id}/versions/{cert.current_version_id}/chain"
    assert (await beta.get(chain)).status_code == 404
    assert (await beta.get(f"/api/certificates/{cert.id}")).status_code == 404
    # The Acme admin does not see Beta's certificate either.
    assert _names(await _list(world.admin)) == ["web"]


async def test_site_scope(world: World, make_client: ClientFactory, factory: Factory) -> None:
    await world.store.cert(world.acme, "s1", days=5, sites=(world.site1,))
    await world.store.cert(world.acme, "s2", days=-1, sites=(world.site2,), issuer=OTHER_ISSUER)
    await world.store.cert(world.acme, "shared", days=100)
    await world.store.cert(world.acme, "both", days=20, sites=(world.site1, world.site2))
    await factory.user("s1-ops", tenant=world.acme, roles=[(Role.OPERATOR, world.site1)])
    ops = make_client()
    await login(ops, "s1-ops")
    assert _names(await _list(ops, sort="name")) == ["both", "s1", "shared"]
    assert _names(await _list(ops, site_id=str(world.site2.id))) == ["both"]
    summary = (await ops.get("/api/certificates/summary")).json()
    assert summary == {
        "expired": 0,
        "urgent": 1,
        "soon": 1,
        "valid": 1,
        "no_version": 0,
        "total": 3,
    }
    rows = (await ops.get("/api/certificates/issuers")).json()
    assert rows == [{"issuer_dn": ISSUER, "self_signed": False, "count": 3}]


async def test_reads_are_not_audited(world: World, factory: Factory) -> None:
    cert = await world.store.cert(world.acme, "web", days=5)
    before = len(await factory.audit())
    await world.admin.get("/api/certificates")
    await world.admin.get("/api/certificates/summary")
    await world.admin.get("/api/certificates/issuers")
    await world.admin.get(f"/api/certificates/{cert.id}")
    assert len(await factory.audit()) == before


async def test_unknown_ids_are_404(world: World) -> None:
    missing = uuid.uuid4()
    url = f"/api/certificates/{missing}/versions/{missing}/chain"
    assert (await world.admin.get(url)).status_code == 404
