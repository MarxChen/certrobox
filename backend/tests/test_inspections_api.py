"""Inspection API (M3 WP-4a): online inspections, scope (M3-Q04), permissions (M3-Q05),
tenant and Site isolation, audit, limits, lost jobs, fullchain.

The worker runs in-process (``InlineEgressClient``); the TLS probe is replaced by a fixed
result for the requested host, so nothing connects anywhere.
"""

import hashlib
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.egress import inspection
from app.egress.client import InlineEgressClient
from app.egress.errors import EgressError
from app.egress.jobs import EgressDeps
from app.models import (
    AuditResult,
    Certificate,
    CertificateSite,
    CertSource,
    CertVersion,
    ProbeResultRecord,
    Role,
    Site,
    Tenant,
)
from app.probe import parse_target
from app.services import inspections as svc
from app.services.system_settings import DEFAULT_WILDCARD_SUBDOMAINS
from tests import checker_fixtures as c
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

ONLINE = "/api/inspections/online"


@dataclass
class Probes:
    """The fake probe: what was asked, and what it answers."""

    pki: c.Pki
    seen: list[str]
    fail_with: str | None = None


@pytest.fixture
def probes(monkeypatch: pytest.MonkeyPatch) -> Probes:
    state = Probes(c.pki(), [])

    async def fake_probe(deps: EgressDeps, payload: dict[str, Any]) -> dict[str, Any]:
        state.seen.append(payload["target"])
        if state.fail_with is not None:
            raise EgressError(state.fail_with)
        host = parse_target(payload["target"]).host
        sent = c.address(state.pki.leaf.cert, state.pki.inter.cert)
        return c.probe(sent, host=host).to_payload()

    monkeypatch.setattr(inspection, "run_probe", fake_probe)
    return state


@dataclass
class World:
    acme: Tenant
    beta: Tenant
    site1: Site
    site2: Site


@pytest.fixture
async def world(factory: Factory) -> World:
    acme = await factory.tenant("Acme")
    beta = await factory.tenant("Beta")
    site1 = await factory.site(acme, "DC1")
    site2 = await factory.site(acme, "DC2")
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("acme-ro", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.user("acme-audit", tenant=acme, roles=[(Role.AUDITOR, None)])
    await factory.user("site1-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site1)])
    await factory.user("site2-op", tenant=acme, roles=[(Role.OPERATOR, site2)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    return World(acme, beta, site1, site2)


async def library(
    sm: async_sessionmaker[AsyncSession],
    tenant: Tenant,
    name: str,
    dns: Sequence[str] = (),
    ips: Sequence[str] = (),
    sites: Sequence[Site] = (),
) -> None:
    """A certificate in the library with these SAN entries (only the SAN matters here)."""
    async with sm() as db:
        cert = Certificate(tenant_id=tenant.id, name=name)
        db.add(cert)
        await db.flush()
        for site in sites:
            db.add(CertificateSite(certificate_id=cert.id, site_id=site.id, tenant_id=tenant.id))
        now = datetime.now(UTC)
        version = CertVersion(
            tenant_id=tenant.id,
            certificate_id=cert.id,
            version_no=1,
            leaf_der=b"\x00",
            chain_der=[],
            private_key_enc=b"sealed",
            fingerprint_sha256=hashlib.sha256(name.encode()).hexdigest(),
            subject_dn=f"CN={name}",
            issuer_dn="CN=Test CA",
            serial_number="01",
            not_before=now - timedelta(days=1),
            not_after=now + timedelta(days=90),
            san=[{"type": "dns", "value": d} for d in dns]
            + [{"type": "ip", "value": i} for i in ips],
            source=CertSource.UPLOAD,
        )
        db.add(version)
        await db.flush()
        cert.current_version_id = version.id
        await db.commit()


async def as_user(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


# --- running ---------------------------------------------------------------------------------


async def test_batch_with_wildcard_runs_and_is_stored(
    make_client: ClientFactory, world: World, probes: Probes, factory: Factory
) -> None:
    client = await as_user(make_client, "root")
    response = await client.post(ONLINE, json={"targets": ["www.example.com", "", "*.example.org"]})
    assert response.status_code == 202, response.text
    body = response.json()
    targets = [i["target"] for i in body["items"]]
    assert targets == ["www.example.com"] + [
        f"{s}.example.org" for s in DEFAULT_WILDCARD_SUBDOMAINS
    ]
    assert probes.seen == targets
    assert {(i["status"], i["tenant_id"], i["kind"]) for i in body["items"]} == {
        ("done", None, "online")
    }
    first = body["items"][0]
    detail = (await client.get(f"/api/inspections/{first['id']}")).json()
    assert detail["report"]["host"] == "www.example.com"
    assert detail["verdict"] == detail["report"]["verdict"]
    page = (await client.get("/api/inspections", params={"batch_id": body["batch_id"]})).json()
    assert page["total"] == len(targets)

    [run] = await factory.audit("inspection.run")
    assert run.result == AuditResult.SUCCESS
    assert run.object_id == body["batch_id"]
    assert run.details["targets"] == targets
    complete = await factory.audit("inspection.complete")
    assert len(complete) == len(targets)
    assert {(a.actor_label, a.result, a.trace_id) for a in complete} == {
        ("system", AuditResult.SUCCESS, run.trace_id)
    }


async def test_probe_failure_is_stored_and_audited(
    make_client: ClientFactory, world: World, probes: Probes, factory: Factory
) -> None:
    probes.fail_with = "egress_timeout"
    client = await as_user(make_client, "root")
    response = await client.post(ONLINE, json={"targets": ["www.example.com"]})
    assert response.status_code == 202
    [item] = response.json()["items"]
    assert (item["status"], item["error_code"], item["verdict"]) == (
        "failed",
        "egress_timeout",
        None,
    )
    [complete] = await factory.audit("inspection.complete")
    assert (complete.result, complete.reason) == (AuditResult.FAILURE, "egress_timeout")


async def test_invalid_input_and_limits(
    make_client: ClientFactory, world: World, probes: Probes, factory: Factory
) -> None:
    client = await as_user(make_client, "root")
    response = await client.post(ONLINE, json={"targets": ["ok.example.com", "bad host", "*.com"]})
    assert response.status_code == 422
    assert response.json()["detail"] == {"code": "invalid_target", "lines": [2, 3]}
    many = [f"h{i}.example.com" for i in range(svc.MAX_LINES + 1)]
    response = await client.post(ONLINE, json={"targets": many})
    assert response.json()["detail"]["code"] == "too_many_lines"
    patch = await client.patch(
        "/api/settings",
        json={"inspection_wildcard_subdomains": [f"s{i}" for i in range(29)] + ["s0"]},
    )
    assert patch.status_code == 200, patch.text
    assert patch.json()["inspection_wildcard_subdomains"] == [f"s{i}" for i in range(29)]
    response = await client.post(ONLINE, json={"targets": ["*.a.example", "*.b.example"]})
    assert response.json()["detail"]["code"] == "too_many_targets"
    assert (
        await client.patch("/api/settings", json={"inspection_wildcard_subdomains": ["Bad_Label"]})
    ).status_code == 422
    options = (await client.get("/api/inspections/options")).json()
    assert options["wildcard_subdomains"][:2] == ["s0", "s1"]
    assert probes.seen == []
    failures = await factory.audit("inspection.run")
    assert {a.result for a in failures} == {AuditResult.FAILURE}
    assert [a.reason for a in failures] == ["invalid_target", "too_many_lines", "too_many_targets"]


async def test_queue_down_fails_the_rows(
    make_client: ClientFactory,
    world: World,
    probes: Probes,
    egress: InlineEgressClient,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    egress.queue_down = True
    client = await as_user(make_client, "root")
    response = await client.post(ONLINE, json={"targets": ["www.example.com"]})
    assert response.status_code == 503
    async with sessionmaker() as db:
        [row] = (await db.scalars(select(ProbeResultRecord))).all()
    assert (row.status, row.error_code) == ("failed", "egress_unavailable")
    [run] = await factory.audit("inspection.run")
    assert (run.result, run.reason) == (AuditResult.FAILURE, "egress_unavailable")


async def test_outstanding_limit_and_lost_jobs(
    make_client: ClientFactory,
    world: World,
    probes: Probes,
    egress: InlineEgressClient,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    egress.run_inspections = False
    monkeypatch.setattr(svc, "MAX_OUTSTANDING", 2)
    client = await as_user(make_client, "root")
    first = await client.post(ONLINE, json={"targets": ["a.example.com", "b.example.com"]})
    assert first.status_code == 202
    assert {i["status"] for i in first.json()["items"]} == {"queued"}
    second = await client.post(ONLINE, json={"targets": ["c.example.com"]})
    assert (second.status_code, second.json()["detail"]) == (429, "inspection_queue_full")

    # Ten minutes later the jobs count as lost: shown as failed, and no longer counted.
    async with sessionmaker() as db:
        await db.execute(
            update(ProbeResultRecord).values(created_at=datetime.now(UTC) - timedelta(minutes=11))
        )
        await db.commit()
    item = first.json()["items"][0]
    shown = (await client.get(f"/api/inspections/{item['id']}")).json()
    assert (shown["status"], shown["error_code"]) == ("failed", "inspection_lost")
    assert (await client.post(ONLINE, json={"targets": ["c.example.com"]})).status_code == 202

    # A worker that takes the lost job late records it as lost instead of running it.
    deps = egress.deps
    assert deps is not None
    result = await inspection.run_stored(deps, {"id": item["id"], "trace_id": "t"})
    assert result == {"status": "failed"}
    assert probes.seen == []
    lost = [a for a in await factory.audit("inspection.complete") if a.object_id == item["id"]]
    assert [(a.result, a.reason) for a in lost] == [(AuditResult.FAILURE, "inspection_lost")]
    # Done or unknown rows are skipped.
    assert await inspection.run_stored(deps, {"id": item["id"]}) == {"status": "skipped"}
    assert await inspection.run_stored(deps, {"id": str(uuid.uuid4())}) == {"status": "skipped"}
    assert await inspection.run_stored(deps, {"id": "nope"}) == {"status": "invalid"}


# --- scope (M3-Q04) --------------------------------------------------------------------------


async def test_tenant_accounts_inspect_only_their_certificate_names(
    make_client: ClientFactory,
    world: World,
    probes: Probes,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await library(
        sessionmaker, world.acme, "web", dns=["*.acme.test", "acme.test"], ips=["192.0.2.5"]
    )
    await library(sessionmaker, world.beta, "beta", dns=["beta.test"])
    client = await as_user(make_client, "acme-admin")
    allowed = [
        "www.acme.test",
        "acme.test:8443",
        "192.0.2.5",
        # Pinned addresses (M3-Q04 as changed for WP-6b): the name decides, any address.
        "www.acme.test@192.0.2.9",
        "acme.test@10.20.30.40:8443",
    ]
    response = await client.post(ONLINE, json={"targets": allowed})
    assert response.status_code == 202, response.text
    assert {i["tenant_id"] for i in response.json()["items"]} == {str(world.acme.id)}

    refused = [
        "a.b.acme.test",  # a wildcard covers one label only
        "example.com@192.0.2.5",  # an allowed address does not allow another name
        "192.0.2.6",
        "beta.test",  # another tenant's certificate
        "example.com",
    ]
    response = await client.post(ONLINE, json={"targets": ["www.acme.test", *refused]})
    assert response.status_code == 403
    assert response.json()["detail"] == {
        "code": "inspection_target_not_allowed",
        "targets": refused,
    }
    failure = (await factory.audit("inspection.run"))[-1]
    assert (failure.result, failure.reason) == (
        AuditResult.FAILURE,
        "inspection_target_not_allowed",
    )
    assert failure.details["refused"] == refused
    assert probes.seen == allowed


async def test_site_accounts_use_their_site_and_its_certificates(
    make_client: ClientFactory,
    world: World,
    probes: Probes,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await library(sessionmaker, world.acme, "dc1", dns=["dc1.acme.test"], sites=[world.site1])
    await library(sessionmaker, world.acme, "dc2", dns=["dc2.acme.test"], sites=[world.site2])
    await library(sessionmaker, world.acme, "shared", dns=["shared.acme.test"])
    client = await as_user(make_client, "site1-admin")
    response = await client.post(ONLINE, json={"targets": ["dc1.acme.test", "shared.acme.test"]})
    assert response.status_code == 202, response.text
    assert {i["site_id"] for i in response.json()["items"]} == {str(world.site1.id)}
    response = await client.post(ONLINE, json={"targets": ["dc2.acme.test"]})
    assert response.status_code == 403
    response = await client.post(
        ONLINE, json={"targets": ["dc1.acme.test"], "site_id": str(world.site2.id)}
    )
    assert response.status_code == 404
    response = await client.post(
        ONLINE, json={"targets": ["dc1.acme.test"], "tenant_id": str(world.beta.id)}
    )
    assert response.status_code == 404


async def test_system_admin_may_choose_the_owner(
    make_client: ClientFactory, world: World, probes: Probes
) -> None:
    client = await as_user(make_client, "root")
    response = await client.post(
        ONLINE,
        json={
            "targets": ["anything.example.net@203.0.113.7"],
            "tenant_id": str(world.acme.id),
            "site_id": str(world.site1.id),
        },
    )
    assert response.status_code == 202, response.text
    [item] = response.json()["items"]
    assert (item["tenant_id"], item["site_id"]) == (str(world.acme.id), str(world.site1.id))
    assert item["target"] == "anything.example.net@203.0.113.7"
    response = await client.post(
        ONLINE, json={"targets": ["a.example.net"], "site_id": str(world.site1.id)}
    )
    assert (response.status_code, response.json()["detail"]) == (422, "tenant_required")
    response = await client.post(
        ONLINE,
        json={
            "targets": ["a.example.net"],
            "tenant_id": str(world.beta.id),
            "site_id": str(world.site1.id),
        },
    )
    assert (response.status_code, response.json()["detail"]) == (422, "unknown_site")


# --- permissions and isolation (M3-Q05) ------------------------------------------------------


async def test_permissions_by_role(
    make_client: ClientFactory,
    world: World,
    probes: Probes,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await library(sessionmaker, world.acme, "web", dns=["www.acme.test"])
    admin = await as_user(make_client, "acme-admin")
    assert (await admin.post(ONLINE, json={"targets": ["www.acme.test"]})).status_code == 202

    readonly = await as_user(make_client, "acme-ro")
    assert (await readonly.post(ONLINE, json={"targets": ["www.acme.test"]})).status_code == 403
    assert (await readonly.get("/api/inspections/options")).status_code == 403
    assert (await readonly.get("/api/inspections")).json()["total"] == 1

    auditor = await as_user(make_client, "acme-audit")
    assert (await auditor.post(ONLINE, json={"targets": ["www.acme.test"]})).status_code == 403
    assert (await auditor.get("/api/inspections")).status_code == 403


async def test_results_are_isolated_by_tenant_and_site(
    make_client: ClientFactory,
    world: World,
    probes: Probes,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    await library(sessionmaker, world.acme, "dc1", dns=["dc1.acme.test"], sites=[world.site1])
    await library(sessionmaker, world.acme, "dc2", dns=["dc2.acme.test"], sites=[world.site2])
    site1 = await as_user(make_client, "site1-admin")
    site2 = await as_user(make_client, "site2-op")
    root = await as_user(make_client, "root")
    r1 = (await site1.post(ONLINE, json={"targets": ["dc1.acme.test"]})).json()["items"][0]
    r2 = (await site2.post(ONLINE, json={"targets": ["dc2.acme.test"]})).json()["items"][0]
    platform = (await root.post(ONLINE, json={"targets": ["x.example.com"]})).json()["items"][0]

    def ids(page: Any) -> set[str]:
        return {i["id"] for i in page.json()["items"]}

    acme = await as_user(make_client, "acme-admin")
    beta = await as_user(make_client, "beta-admin")
    assert ids(await acme.get("/api/inspections")) == {r1["id"], r2["id"]}
    assert ids(await site1.get("/api/inspections")) == {r1["id"]}
    assert ids(await beta.get("/api/inspections")) == set()
    assert ids(await root.get("/api/inspections")) == {r1["id"], r2["id"], platform["id"]}
    for client, hidden in (
        (site1, r2["id"]),
        (beta, r1["id"]),
        (acme, platform["id"]),
    ):
        assert (await client.get(f"/api/inspections/{hidden}")).status_code == 404
        assert (await client.get(f"/api/inspections/{hidden}/fullchain")).status_code == 404


# --- fullchain -------------------------------------------------------------------------------


async def test_fullchain_in_the_expected_order(
    make_client: ClientFactory, world: World, probes: Probes, factory: Factory
) -> None:
    client = await as_user(make_client, "root")
    [item] = (await client.post(ONLINE, json={"targets": ["www.example.com"]})).json()["items"]
    response = await client.get(f"/api/inspections/{item['id']}/fullchain")
    assert response.status_code == 200, response.text
    pems = x509.load_pem_x509_certificates(response.content)
    assert [p.public_bytes(serialization.Encoding.DER) for p in pems] == [
        c.der(probes.pki.leaf.cert),
        c.der(probes.pki.inter.cert),
    ]
    assert "www.example.com-fullchain.pem" in response.headers["content-disposition"]
    [download] = await factory.audit("inspection.fullchain_download")
    assert download.result == AuditResult.SUCCESS
    assert download.details["certificates"] == [
        hashlib.sha256(c.der(n.cert)).hexdigest() for n in (probes.pki.leaf, probes.pki.inter)
    ]
    assert (
        await client.get(f"/api/inspections/{item['id']}/fullchain", params={"ip": "192.0.2.99"})
    ).status_code == 404
