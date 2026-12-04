"""Chain completion API (M2 WP-5): offline from the tenant, then AIA through the worker.

Decisions: M2-Q05 (worker + one action), M2-Q22 P2, M2-Q06b S1 / M2-Q06c C1, V1 (rewrite the
version's chain only), Q-33 B (one audit record per Site). AIA answers come from respx; the
test resolver sends every name to the test address.
"""

import uuid
from collections.abc import Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from cryptography import x509
from httpx import AsyncClient
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.audit.log import verify_chain
from app.certs.parse import fingerprint
from app.core.config import Settings
from app.egress.client import AIA_JOB_NAME, AUTH_QUEUE, ArqEgressClient, InlineEgressClient
from app.egress.errors import EgressError
from app.egress.jobs import EgressDeps, run_aia_fetch
from app.models import AuditResult, CertVersion, Role, Site, Tenant
from app.services.chain_completion import tenant_intermediates
from app.worker import build_workers
from tests import cert_fixtures as f
from tests.cert_api_helpers import create, files, key_upload_on
from tests.conftest import EGRESS_TEST_IP, ClientFactory
from tests.helpers import Factory, login

INTER_URL = "http://pki.example.test/inter.crt"
ROOT_URL = "http://pki.example.test/root.crt"


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings)


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    # Every request must match a route: an unexpected connection fails the test.
    with respx.mock(assert_all_called=False) as mock:
        yield mock


@dataclass
class Pki:
    root_key: Any
    root: x509.Certificate
    inter: x509.Certificate
    inter_key: Any
    leaf: x509.Certificate
    leaf_key: Any

    def another_leaf(self) -> tuple[x509.Certificate, Any]:
        """A second leaf from the same intermediate, without AIA."""
        key = f.ec_key()
        return _leaf(self.inter, self.inter_key, key, ()), key


def _window(days: int = 365) -> dict[str, datetime]:
    now = datetime.now(UTC)
    return {"not_before": now - timedelta(days=1), "not_after": now + timedelta(days=days)}


def _pki(*, leaf_aia: tuple[str, ...] = (INTER_URL,), root_key: Any = None) -> Pki:
    root_key = root_key or f.ec_key()
    inter_key, leaf_key = f.ec_key(), f.ec_key()
    root = f.make_cert(
        "AIA Root CA", root_key.public_key(), issuer_key=root_key, ca=True, san=None, **_window()
    )
    inter = f.make_cert(
        "AIA Issuing CA",
        inter_key.public_key(),
        issuer=root,
        issuer_key=root_key,
        ca=True,
        san=None,
        aia=(ROOT_URL,),
        **_window(),
    )
    leaf = _leaf(inter, inter_key, leaf_key, leaf_aia)
    return Pki(root_key, root, inter, inter_key, leaf, leaf_key)


def _leaf(inter: x509.Certificate, inter_key: Any, key: Any, aia: tuple[str, ...]) -> Any:
    return f.make_cert(
        "www.example.com",
        key.public_key(),
        issuer=inter,
        issuer_key=inter_key,
        aia=aia,
        **_window(90),
    )


def _serve(router: respx.MockRouter, pki: Pki, inter: x509.Certificate | None = None) -> None:
    router.get(f"http://{EGRESS_TEST_IP}/inter.crt").mock(
        return_value=httpx.Response(200, content=f.der(inter or pki.inter))
    )
    router.get(f"http://{EGRESS_TEST_IP}/root.crt").mock(
        return_value=httpx.Response(200, content=f.der(pki.root))
    )


@dataclass
class World:
    tenant: Tenant
    other: Tenant
    site1: Site
    site2: Site
    admin: AsyncClient


async def _client(
    make_client: ClientFactory, factory: Factory, name: str, tenant: Tenant, role: Role, site: Any
) -> AsyncClient:
    user = await factory.user(name, tenant=tenant, roles=[(role, site)])
    client = make_client()
    await login(client, name, factory=factory, user=user)
    return client


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory) -> World:
    tenant, other = await factory.tenant("Tenant A"), await factory.tenant("Tenant B")
    site1, site2 = await factory.site(tenant, "A-1"), await factory.site(tenant, "A-2")
    admin = await _client(make_client, factory, "admin-a", tenant, Role.TENANT_ADMIN, None)
    return World(tenant, other, site1, site2, admin)


async def _import(
    client: AsyncClient,
    name: str,
    leaf: x509.Certificate,
    key: Any,
    *chain: x509.Certificate,
    site_ids: tuple[uuid.UUID, ...] = (),
) -> tuple[str, str]:
    upload = files(f.pem(leaf, *chain), f.key_bytes(key))
    response = await create(client, name, site_ids, upload=upload)
    assert response.status_code == 201, response.text
    body = response.json()
    return body["certificate"]["id"], body["version"]["id"]


def _url(cert_id: str, version_id: str) -> str:
    return f"/api/certificates/{cert_id}/versions/{version_id}/complete-chain"


async def _version(sm: async_sessionmaker[AsyncSession], version_id: str) -> CertVersion:
    async with sm() as db:
        version = await db.get(CertVersion, uuid.UUID(version_id))
        assert version is not None
        return version


# --- completion -------------------------------------------------------------------------------


async def test_completes_from_aia_and_rewrites_only_the_chain(
    world: World,
    factory: Factory,
    router: respx.MockRouter,
    sessionmaker: async_sessionmaker[AsyncSession],
    egress: InlineEgressClient,
) -> None:
    pki = _pki()
    _serve(router, pki)
    cert_id, version_id = await _import(
        world.admin, "www", pki.leaf, pki.leaf_key, site_ids=(world.site1.id, world.site2.id)
    )
    before = await _version(sessionmaker, version_id)
    assert before.chain_der == []

    response = await world.admin.post(_url(cert_id, version_id))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["changed"] is True
    assert body["root_reached"] is True
    assert body["before"] == []
    inter_fp, root_fp = fingerprint(pki.inter), fingerprint(pki.root)
    assert [(c["fingerprint_sha256"], c["source"]) for c in body["after"]] == [(inter_fp, "aia")]
    assert body["after"][0]["subject_dn"] == "CN=AIA Issuing CA"
    assert (body["root"]["fingerprint_sha256"], body["root"]["source"]) == (root_fp, "aia")
    assert [(a["host"], a["code"]) for a in body["aia"]] == [("pki.example.test", "ok")] * 2
    assert {x["code"] for x in body["findings"]} == {"root_not_stored"}
    assert body["excluded"] == []
    assert body["version"]["chain_length"] == 1
    # The worker was asked with the version id only.
    assert egress.aia_calls == [{"version_id": version_id}]

    after = await _version(sessionmaker, version_id)
    assert after.chain_der == [f.der(pki.inter)]
    for column in ("leaf_der", "fingerprint_sha256", "version_no", "private_key_enc", "source"):
        assert getattr(after, column) == getattr(before, column), column

    # Again: nothing left to change, still audited.
    again = await world.admin.post(_url(cert_id, version_id))
    assert again.status_code == 200, again.text
    assert again.json()["changed"] is False
    assert [c["source"] for c in again.json()["after"]] == ["stored"]

    records = await factory.audit("certificate.chain_complete")
    assert [r.result for r in records] == [AuditResult.SUCCESS] * 4  # two Sites, two calls
    assert {r.site_id for r in records} == {world.site1.id, world.site2.id}
    sites = sorted(str(s) for s in (world.site1.id, world.site2.id))
    assert records[0].details == {
        "version_no": 1,
        "before": [],
        "after": [inter_fp],
        "root_reached": True,
        "sources": {"tenant": 0, "aia": 2},
        "aia_hosts": [{"host": "pki.example.test", "result": "ok"}] * 2,
        "findings": ["root_not_stored"],
        "excluded": [],
        "changed": True,
        "site_ids": sites,
    }
    assert records[2].details["changed"] is False
    assert records[2].details["before"] == [inter_fp]
    async with sessionmaker() as db:
        assert (await verify_chain(db)).ok


async def test_offline_from_the_tenants_stored_intermediates(
    world: World, router: respx.MockRouter, egress: InlineEgressClient
) -> None:
    pki = _pki(leaf_aia=())
    await _import(world.admin, "first", pki.leaf, pki.leaf_key, pki.inter)
    cert_id, version_id = await _import(world.admin, "second", *pki.another_leaf())
    response = await world.admin.post(_url(cert_id, version_id))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["changed"] is True
    assert [(c["fingerprint_sha256"], c["source"]) for c in body["after"]] == [
        (fingerprint(pki.inter), "tenant")
    ]
    # No root yet, so the worker was asked; nothing to follow, nothing fetched (no routes).
    assert body["root_reached"] is False
    assert body["aia"] == []
    assert not router.calls


async def test_other_tenants_intermediates_are_never_used(
    world: World, make_client: ClientFactory, factory: Factory, router: respx.MockRouter
) -> None:
    pki = _pki(leaf_aia=())
    admin_b = await _client(make_client, factory, "admin-b", world.other, Role.TENANT_ADMIN, None)
    await _import(admin_b, "b-cert", pki.leaf, pki.leaf_key, pki.inter)
    cert_id, version_id = await _import(world.admin, "a-cert", *pki.another_leaf())
    body = (await world.admin.post(_url(cert_id, version_id))).json()
    assert body["changed"] is False
    assert body["after"] == []


@pytest.mark.parametrize("problem", ["expired", "rsa_1024", "sha1"])
async def test_downloaded_certificates_must_pass_the_checks(
    world: World, factory: Factory, router: respx.MockRouter, problem: str
) -> None:
    # SHA-1 needs an RSA issuer (tests.cert_fixtures.weak_signed).
    pki = _pki(root_key=f.rsa_key() if problem == "sha1" else None)
    if problem == "expired":
        old = datetime.now(UTC) - timedelta(days=10)
        # Signed by the real root: only the dates are wrong.
        bad = f.make_cert(
            "AIA Issuing CA",
            pki.inter_key.public_key(),
            issuer=pki.root,
            issuer_key=pki.root_key,
            ca=True,
            san=None,
            not_before=old - timedelta(days=30),
            not_after=old,
        )
        expected = "expired"
    elif problem == "rsa_1024":
        weak = f.rsa_key(1024)
        bad = f.make_cert(
            "AIA Issuing CA",
            weak.public_key(),
            issuer=pki.root,
            issuer_key=pki.root_key,
            ca=True,
            san=None,
            **_window(),
        )
        pki.leaf = _leaf(bad, weak, pki.leaf_key, (INTER_URL,))
        expected = "rsa_key_too_small"
    else:
        bad = f.weak_signed(pki.inter, pki.root_key, "sha1")
        expected = "weak_signature_algorithm"
    _serve(router, pki, bad)
    cert_id, version_id = await _import(world.admin, "www", pki.leaf, pki.leaf_key)
    response = await world.admin.post(_url(cert_id, version_id))
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["changed"] is False
    assert body["after"] == []
    assert [(x["code"], x["fingerprint"]) for x in body["excluded"]] == [
        (expected, fingerprint(bad))
    ]
    (record,) = await factory.audit("certificate.chain_complete")
    assert record.details["excluded"] == [expected]


async def test_signature_mismatch_is_not_linked(world: World, router: respx.MockRouter) -> None:
    pki = _pki()
    impostor_key = f.ec_key()
    # Same name, no key identifiers (so the names match), another key: the leaf's signature
    # does not verify with it.
    impostor = f.make_cert(
        "AIA Issuing CA",
        impostor_key.public_key(),
        issuer=pki.root,
        issuer_key=impostor_key,
        ca=True,
        san=None,
        key_ids=False,
        **_window(),
    )
    _serve(router, pki, impostor)
    cert_id, version_id = await _import(world.admin, "www", pki.leaf, pki.leaf_key)
    body = (await world.admin.post(_url(cert_id, version_id))).json()
    assert body["changed"] is False
    assert ("signature_mismatch", fingerprint(impostor)) in [
        (x["code"], x["fingerprint"]) for x in body["findings"]
    ]


async def test_blocked_aia_address_leaves_the_chain(
    world: World, factory: Factory, router: respx.MockRouter
) -> None:
    pki = _pki(leaf_aia=("http://127.0.0.1/inter.crt", "ldap://ldap.example.test/cn=ca"))
    cert_id, version_id = await _import(world.admin, "www", pki.leaf, pki.leaf_key)
    body = (await world.admin.post(_url(cert_id, version_id))).json()
    assert body["changed"] is False
    assert [(a["host"], a["code"]) for a in body["aia"]] == [
        ("127.0.0.1", "egress_not_allowed"),
        ("ldap.example.test", "aia_unsupported_scheme"),
    ]
    assert not router.calls
    (record,) = await factory.audit("certificate.chain_complete")
    assert record.result is AuditResult.SUCCESS
    assert record.details["aia_hosts"] == [
        {"host": "127.0.0.1", "result": "egress_not_allowed"},
        {"host": "ldap.example.test", "result": "aia_unsupported_scheme"},
    ]


async def test_chain_changed_while_waiting(
    world: World,
    factory: Factory,
    router: respx.MockRouter,
    sessionmaker: async_sessionmaker[AsyncSession],
    egress: InlineEgressClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pki = _pki()
    _serve(router, pki)
    cert_id, version_id = await _import(world.admin, "www", pki.leaf, pki.leaf_key)
    fetch = egress.fetch_aia

    async def meanwhile(vid: uuid.UUID) -> dict[str, Any]:
        result = await fetch(vid)
        async with sessionmaker() as db:
            await db.execute(
                update(CertVersion).where(CertVersion.id == vid).values(chain_der=[f.der(pki.root)])
            )
            await db.commit()
        return result

    monkeypatch.setattr(egress, "fetch_aia", meanwhile)
    response = await world.admin.post(_url(cert_id, version_id))
    assert response.status_code == 409
    assert response.json()["detail"] == "chain_changed"
    assert (await _version(sessionmaker, version_id)).chain_der == [f.der(pki.root)]
    (record,) = await factory.audit("certificate.chain_complete")
    assert (record.result, record.reason) == (AuditResult.FAILURE, "chain_changed")


async def test_worker_unavailable(
    world: World, factory: Factory, egress: InlineEgressClient
) -> None:
    pki = _pki()
    cert_id, version_id = await _import(world.admin, "www", pki.leaf, pki.leaf_key)
    egress.deps = None
    response = await world.admin.post(_url(cert_id, version_id))
    assert response.status_code == 503
    assert response.json()["detail"] == "egress_unavailable"
    (record,) = await factory.audit("certificate.chain_complete")
    assert (record.result, record.reason) == (AuditResult.FAILURE, "egress_unavailable")
    assert record.details == {"version_no": 1, "site_ids": []}


async def test_wait_timeout(
    world: World, factory: Factory, egress: InlineEgressClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    pki = _pki()
    cert_id, version_id = await _import(world.admin, "www", pki.leaf, pki.leaf_key)

    async def late(vid: uuid.UUID) -> dict[str, Any]:
        raise EgressError("egress_timeout")

    monkeypatch.setattr(egress, "fetch_aia", late)
    response = await world.admin.post(_url(cert_id, version_id))
    assert response.status_code == 504
    (record,) = await factory.audit("certificate.chain_complete")
    assert record.reason == "egress_timeout"


# --- permissions and scope ----------------------------------------------------------------------


@pytest.mark.parametrize("role", [Role.OPERATOR, Role.READONLY])
async def test_read_roles_cannot_complete(
    world: World, make_client: ClientFactory, factory: Factory, role: Role, router: Any
) -> None:
    pki = _pki()
    cert_id, version_id = await _import(world.admin, "www", pki.leaf, pki.leaf_key)
    client = await _client(make_client, factory, "reader", world.tenant, role, None)
    response = await client.post(_url(cert_id, version_id))
    assert response.status_code == 403
    (record,) = await factory.audit("certificate.chain_complete")
    assert (record.result, record.reason) == (AuditResult.FAILURE, "forbidden")
    assert not router.calls


async def test_site_admin_needs_every_site(
    world: World, make_client: ClientFactory, factory: Factory, router: respx.MockRouter
) -> None:
    pki = _pki(leaf_aia=())
    one = await _import(world.admin, "one", pki.leaf, pki.leaf_key, site_ids=(world.site1.id,))
    both = await _import(
        world.admin, "both", *pki.another_leaf(), site_ids=(world.site1.id, world.site2.id)
    )
    shared = await _import(world.admin, "shared", *pki.another_leaf())
    two = await _import(world.admin, "two", *pki.another_leaf(), site_ids=(world.site2.id,))
    client = await _client(make_client, factory, "sa1", world.tenant, Role.SITE_ADMIN, world.site1)
    assert (await client.post(_url(*one))).status_code == 200
    assert (await client.post(_url(*both))).status_code == 403
    assert (await client.post(_url(*shared))).status_code == 403
    assert (await client.post(_url(*two))).status_code == 404
    assert (await world.admin.post(_url(*shared))).status_code == 200


async def test_other_tenant_gets_not_found(
    world: World, make_client: ClientFactory, factory: Factory
) -> None:
    pki = _pki()
    cert_id, version_id = await _import(world.admin, "www", pki.leaf, pki.leaf_key)
    client = await _client(make_client, factory, "admin-b", world.other, Role.TENANT_ADMIN, None)
    assert (await client.post(_url(cert_id, version_id))).status_code == 404
    # A version of another certificate is not found either.
    other_cert, _ = await _import(world.admin, "other", *pki.another_leaf())
    assert (await world.admin.post(_url(other_cert, version_id))).status_code == 404
    records = await factory.audit("certificate.chain_complete")
    assert [r.reason for r in records] == ["not_found", "not_found"]


# --- worker -------------------------------------------------------------------------------------


async def test_job_reads_and_never_writes(
    world: World,
    factory: Factory,
    router: respx.MockRouter,
    sessionmaker: async_sessionmaker[AsyncSession],
    egress: InlineEgressClient,
) -> None:
    pki = _pki()
    _serve(router, pki)
    _, version_id = await _import(world.admin, "www", pki.leaf, pki.leaf_key)
    audit_before = len(await factory.audit())
    assert egress.deps is not None
    result = await run_aia_fetch(egress.deps, {"version_id": version_id})
    assert result["certificates"] == [f.der(pki.inter), f.der(pki.root)]
    assert (await _version(sessionmaker, version_id)).chain_der == []
    assert len(await factory.audit()) == audit_before
    with pytest.raises(EgressError):
        await run_aia_fetch(egress.deps, {"version_id": str(uuid.uuid4())})


def test_aia_jobs_run_on_the_general_queue(settings: Settings) -> None:
    deps = EgressDeps(None, None, settings)  # type: ignore[arg-type]
    general, auth = build_workers(settings, deps)
    assert AIA_JOB_NAME in general.functions
    assert AIA_JOB_NAME not in auth.functions
    assert general.functions[AIA_JOB_NAME].max_tries == 1


async def test_client_enqueues_on_the_general_queue(
    settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    class FakeRedis:
        async def enqueue_job(self, name: str, *args: Any, **options: Any) -> None:
            seen.update(name=name, args=args, options=options)

    client = ArqEgressClient(settings)

    async def fake_redis() -> FakeRedis:
        return FakeRedis()

    monkeypatch.setattr(client, "_redis", fake_redis)
    version_id = uuid.uuid4()
    with pytest.raises(EgressError) as exc:
        await client.fetch_aia(version_id)
    assert exc.value.code == "egress_unavailable"
    assert seen["name"] == AIA_JOB_NAME
    assert seen["args"] == ({"version_id": str(version_id)},)
    assert "_queue_name" not in seen["options"]
    assert AUTH_QUEUE not in str(seen)


async def test_tenant_pool_query_is_tenant_bound(
    world: World,
    make_client: ClientFactory,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    """The tenant pool query only returns the asked tenant's intermediates, once each."""
    pki = _pki(leaf_aia=())
    admin_b = await _client(make_client, factory, "admin-b", world.other, Role.TENANT_ADMIN, None)
    await _import(admin_b, "b1", pki.leaf, pki.leaf_key, pki.inter)
    leaf, key = pki.another_leaf()
    await _import(admin_b, "b2", leaf, key, pki.inter)
    async with sessionmaker() as db:
        assert await tenant_intermediates(db, world.tenant.id) == []
        assert await tenant_intermediates(db, world.other.id) == [f.der(pki.inter)]
