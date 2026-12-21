"""What each pinned management certificate is (M5 WP-2c, approved 2026-12-21).

``target.tls_pin_info`` is filled from the worker's fetch result and from the certificate version
a push pins, pruned with every pin change, and never taken from the client. Pins with nothing
stored are looked up in the caller's readable certificate library of the target's own tenant.
"""

import uuid
from datetime import UTC, datetime, timedelta

from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.protocol import Outcome
from app.models import Certificate, CertVersion, PushJob, Target
from app.push import pin_info
from app.push.run import PushDeps, _unpin_removed, finish_job
from tests.agent_fixtures import Device, FakeConnector
from tests.cert_api_helpers import bundle, create
from tests.conftest import ClientFactory
from tests.helpers import Factory
from tests.test_push_jobs import FAKE, World, as_user, push_url, setup_binding
from tests.test_push_pins_rollback import (  # noqa: F401 (fixtures)
    connector,
    deps,
    device,
    fingerprint_of,
    settings,
    target_row,
    versions,
    world,
)


async def version_of(
    sessionmaker: async_sessionmaker[AsyncSession], version_id: str
) -> CertVersion:
    async with sessionmaker() as db:
        version = await db.get(CertVersion, uuid.UUID(version_id))
        assert version is not None
        return version


async def certificate_in(
    admin: AsyncClient,
    name: str,
    site_ids: list[uuid.UUID],
    sessionmaker: async_sessionmaker[AsyncSession],
) -> CertVersion:
    created = await create(admin, name, site_ids, upload=bundle()[1])
    assert created.status_code == 201, created.text
    async with sessionmaker() as db:
        version_id = await db.scalar(
            select(Certificate.current_version_id).where(
                Certificate.id == created.json()["certificate"]["id"]
            )
        )
        version = await db.get(CertVersion, version_id)
        assert version is not None
        return version


def blank(fingerprint: str) -> dict[str, object]:
    return {
        "fingerprint": fingerprint,
        "subject": None,
        "issuer": None,
        "not_after": None,
        "expiry_status": None,
        "source": None,
    }


def row(body: dict[str, object], fingerprint: str) -> dict[str, object]:
    rows = body["tls_pin_info"]
    assert isinstance(rows, list)
    [found] = [r for r in rows if r["fingerprint"] == fingerprint]
    return found


# --- fetch and pin --------------------------------------------------------------------------


async def test_fetch_stores_info_and_pins_keep_only_what_is_pinned(
    make_client: ClientFactory,
    world: World,  # noqa: F811
    device: Device,  # noqa: F811
    deps: PushDeps,  # noqa: F811
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    url = f"/api/targets/{s.target_id}"
    fp = device.fingerprints["old-object"]
    manual = "d" * 64

    response = await s.admin.post(f"{url}/pins/fetch")
    assert response.status_code == 200, response.text
    [address] = response.json()["addresses"]
    stored = (await target_row(sessionmaker, s.target_id)).tls_pin_info
    assert set(stored) == {fp}
    assert stored[fp]["source"] == "fetch"
    assert stored[fp]["subject"] == address["subject"]
    assert stored[fp]["issuer"] == address["issuer"]
    assert datetime.fromisoformat(stored[fp]["not_after"]) == datetime.fromisoformat(
        address["not_after"]
    )
    # Still nothing pinned, so nothing to show; no new audit action (P-f).
    assert (await s.admin.get(url)).json()["tls_pin_info"] == []
    assert len(await factory.audit("target.pins_fetch")) == 1

    # One pin from the fetch, one typed by hand: rows in pin order, the typed one blank.
    response = await s.admin.put(f"{url}/pins", json={"pins": [manual, fp]})
    assert response.status_code == 200, response.text
    body = response.json()
    assert [r["fingerprint"] for r in body["tls_pin_info"]] == [manual, fp]
    assert row(body, manual) == blank(manual)
    assert row(body, fp)["subject"] == address["subject"]
    assert row(body, fp)["source"] == "fetch"
    # The audit record still holds the fingerprints only (P-f).
    [updated] = await factory.audit("target.pins_update")
    assert updated.details["tls_pins"] == {"old": [], "new": [manual, fp]}

    # Unpinned: its information goes too.
    response = await s.admin.put(f"{url}/pins", json={"pins": [manual]})
    assert response.status_code == 200, response.text
    assert (await target_row(sessionmaker, s.target_id)).tls_pin_info == {}

    # A new fetch keeps the current pins and what it saw, nothing older.
    async with sessionmaker() as db:
        target = await db.get(Target, uuid.UUID(s.target_id))
        assert target is not None
        target.tls_pin_info = {
            manual: pin_info.entry("CN=kept", None, None, "fetch"),
            "e" * 64: pin_info.entry("CN=stale", None, None, "fetch"),
        }
        await db.commit()
    assert (await s.admin.post(f"{url}/pins/fetch")).status_code == 200
    assert set((await target_row(sessionmaker, s.target_id)).tls_pin_info) == {manual, fp}


async def test_pins_take_no_text_from_the_client(
    make_client: ClientFactory,
    world: World,  # noqa: F811
    device: Device,  # noqa: F811
    deps: PushDeps,  # noqa: F811
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    fp = "f" * 64
    forged = {fp: {"subject": "CN=forged", "issuer": "CN=forged", "source": "fetch"}}
    for body in (
        {"pins": [fp], "tls_pin_info": forged},
        {"pins": [fp], "tls_pin_info": [{"fingerprint": fp, "subject": "CN=forged"}]},
    ):
        response = await s.admin.put(f"/api/targets/{s.target_id}/pins", json=body)
        assert response.status_code == 422, body
    response = await s.admin.put(f"/api/targets/{s.target_id}/pins", json={"pins": [fp]})
    assert row(response.json(), fp)["subject"] is None
    assert (await target_row(sessionmaker, s.target_id)).tls_pin_info == {}


# --- push -----------------------------------------------------------------------------------


async def test_push_stores_the_pinned_versions_names(
    make_client: ClientFactory,
    world: World,  # noqa: F811
    device: Device,  # noqa: F811
    connector: FakeConnector,  # noqa: F811
    deps: PushDeps,  # noqa: F811
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    url = f"/api/targets/{s.target_id}"
    old = device.fingerprints["old-object"]
    assert (await s.admin.post(f"{url}/pins/fetch")).status_code == 200
    await s.admin.put(f"{url}/pins", json={"pins": [old]})
    version = await version_of(sessionmaker, s.version_id)
    new = version.fingerprint_sha256

    response = await s.admin.post(push_url(s.binding_id), json={"accept_no_rollback": True})
    assert response.json()["outcome"] == "success"
    stored = (await target_row(sessionmaker, s.target_id)).tls_pin_info
    assert set(stored) == {new}
    assert stored[new] == pin_info.entry(
        version.subject_dn, version.issuer_dn, version.not_after, "push"
    )
    shown = row((await s.admin.get(url)).json(), new)
    assert (shown["subject"], shown["issuer"], shown["source"]) == (
        version.subject_dn,
        version.issuer_dn,
        "push",
    )
    assert datetime.fromisoformat(str(shown["not_after"])) == version.not_after
    assert shown["expiry_status"] in {"expired", "urgent", "soon", "valid"}


async def test_push_outcomes_keep_info_for_every_pin(
    make_client: ClientFactory,
    world: World,  # noqa: F811
    device: Device,  # noqa: F811
    deps: PushDeps,  # noqa: F811
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    old = device.fingerprints["old-object"]
    await s.admin.put(f"/api/targets/{s.target_id}/pins", json={"pins": [old]})
    new = await fingerprint_of(sessionmaker, s.version_id)
    response = await s.admin.post(push_url(s.binding_id), json={"accept_no_rollback": True})
    job_id = uuid.UUID(response.json()["id"])
    old_info = pin_info.entry("CN=old", "CN=old ca", datetime(2027, 1, 1, tzinfo=UTC), "fetch")

    for outcome, expected in [
        (Outcome.ROLLED_BACK, {old}),
        (Outcome.ROLLBACK_FAILED, {old, new}),
        (Outcome.UNCONFIRMED, {old, new}),
        (Outcome.SUCCESS, {new}),
    ]:
        async with sessionmaker() as db:
            target = await db.get(Target, uuid.UUID(s.target_id))
            assert target is not None
            target.tls_pins = [old]
            target.tls_pin_info = {old: old_info}
            job = await db.get(PushJob, job_id)
            assert job is not None
            await finish_job(
                db,
                job,
                now=job.created_at,
                outcome=outcome,
                code=None,
                result=None,
                trace_id=None,
                devices=deps.devices,
            )
            assert set(target.tls_pin_info) == expected, outcome
            if old in expected:
                assert target.tls_pin_info[old] == old_info
            if new in expected:
                assert target.tls_pin_info[new]["source"] == "push"
            await db.rollback()


async def test_removal_drops_the_unpinned_info(
    make_client: ClientFactory,
    world: World,  # noqa: F811
    device: Device,  # noqa: F811
    deps: PushDeps,  # noqa: F811
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    response = await s.admin.post(push_url(s.binding_id), json={"accept_no_rollback": True})
    assert response.json()["outcome"] == "success"
    job_id = uuid.UUID(response.json()["id"])
    new = await fingerprint_of(sessionmaker, s.version_id)
    other = "a" * 64
    async with sessionmaker() as db:
        target = await db.get(Target, uuid.UUID(s.target_id))
        job = await db.get(PushJob, job_id)
        assert target is not None
        assert job is not None
        target.tls_pins = [new, other]
        target.tls_pin_info = {
            new: pin_info.entry("CN=new", None, None, "push"),
            other: pin_info.entry("CN=other", None, None, "fetch"),
        }
        change = await _unpin_removed(db, deps.devices, target, job, Outcome.SUCCESS)
        assert change == {"old": [new, other], "new": [other]}
        assert set(target.tls_pin_info) == {other}
        await db.rollback()


# --- library lookup (P-c) -------------------------------------------------------------------


async def test_old_pins_are_looked_up_in_the_readable_library(
    make_client: ClientFactory,
    world: World,  # noqa: F811
    device: Device,  # noqa: F811
    deps: PushDeps,  # noqa: F811
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    url = f"/api/targets/{s.target_id}"
    shared = await version_of(sessionmaker, s.version_id)
    # A certificate only for the other Site of the same tenant.
    elsewhere = await certificate_in(s.admin, "dc2.example.com", [world.site2.id], sessionmaker)
    pins = [shared.fingerprint_sha256, elsewhere.fingerprint_sha256]
    # Pinned before WP-2c: nothing stored.
    async with sessionmaker() as db:
        target = await db.get(Target, uuid.UUID(s.target_id))
        assert target is not None
        target.tls_pins = pins
        await db.commit()

    for body in ((await s.admin.get(url)).json(), (await s.admin.get("/api/targets")).json()[0]):
        found = row(body, shared.fingerprint_sha256)
        assert (found["subject"], found["source"]) == (shared.subject_dn, "library")
        assert row(body, elsewhere.fingerprint_sha256)["source"] == "library"
    # Nothing was written by reading.
    assert (await target_row(sessionmaker, s.target_id)).tls_pin_info == {}

    # A Site administrator of DC1 cannot read the DC2 certificate: it stays blank for them.
    site1 = await as_user(make_client, "site1-admin")
    body = (await site1.get(url)).json()
    assert row(body, shared.fingerprint_sha256)["source"] == "library"
    hidden = row(body, elsewhere.fingerprint_sha256)
    assert (hidden["subject"], hidden["source"]) == (None, None)


async def test_library_lookup_never_crosses_tenants(
    make_client: ClientFactory,
    world: World,  # noqa: F811
    device: Device,  # noqa: F811
    deps: PushDeps,  # noqa: F811
    app: FastAPI,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    s = await setup_binding(make_client, world, device, sessionmaker)
    acme_fp = await fingerprint_of(sessionmaker, s.version_id)
    beta = await as_user(make_client, "beta-admin")
    response = await beta.post(
        "/api/targets",
        json={
            "site_id": str(world.beta_site.id),
            "name": "beta-dev",
            "kind": FAKE.kind,
            "host": "beta.example",
            "port": device.port,
        },
    )
    assert response.status_code == 201, response.text
    beta_target = response.json()["id"]
    # Beta pins the same fingerprint Acme has in its library.
    response = await beta.put(f"/api/targets/{beta_target}/pins", json={"pins": [acme_fp]})
    assert response.status_code == 200, response.text
    for body in (
        response.json(),
        (await beta.get(f"/api/targets/{beta_target}")).json(),
        (await beta.get("/api/targets")).json()[0],
    ):
        assert row(body, acme_fp) == blank(acme_fp)
    # Acme's own target with the same pin is filled from Acme's library.
    await s.admin.put(f"/api/targets/{s.target_id}/pins", json={"pins": [acme_fp]})
    body = (await s.admin.get(f"/api/targets/{s.target_id}")).json()
    assert row(body, acme_fp)["source"] == "library"


# --- helpers --------------------------------------------------------------------------------


def test_pin_rows_ignore_what_does_not_fit() -> None:
    target = Target(
        tenant_id=uuid.uuid4(),
        tls_pins=["1" * 64, "2" * 64, "3" * 64, "4" * 64],
        tls_pin_info={
            "1" * 64: "not an object",
            "2" * 64: {"subject": 7, "issuer": "CN=x", "not_after": "never", "source": "push"},
            "3" * 64: {"subject": "CN=y", "source": "typed"},
            "9" * 64: pin_info.entry("CN=unpinned", None, None, "fetch"),
        },
    )
    rows = pin_info.pin_rows(target)
    assert [r["fingerprint"] for r in rows] == ["1" * 64, "2" * 64, "3" * 64, "4" * 64]
    assert (rows[0]["subject"], rows[0]["source"]) == (None, None)
    assert (rows[1]["subject"], rows[1]["issuer"], rows[1]["not_after"], rows[1]["source"]) == (
        None,
        "CN=x",
        None,
        "push",
    )
    # An unknown source is not trusted as stored information.
    assert (rows[2]["subject"], rows[2]["source"]) == (None, None)
    assert rows[3]["source"] is None


def test_expiry_status_follows_the_tenants_rule() -> None:
    tenant = uuid.uuid4()
    now = datetime(2027, 1, 1, tzinfo=UTC)
    dates = [now - timedelta(hours=1), now + timedelta(days=3), now + timedelta(days=20)]
    dates.append(now + timedelta(days=200))
    pins = [f"{i}" * 64 for i in range(1, 6)]
    target = Target(
        tenant_id=tenant,
        tls_pins=pins,
        tls_pin_info={
            fp: pin_info.entry("CN=x", None, when, "fetch")
            for fp, when in zip(pins, dates, strict=False)
        },
    )
    ctx = pin_info.PinContext(rules={tenant: (30, 7)}, now=now)
    assert [r["expiry_status"] for r in pin_info.pin_rows(target, ctx)] == [
        "expired",
        "urgent",
        "soon",
        "valid",
        None,  # no date known
    ]
    # Without the tenant's rule (no context) there is no status.
    assert {r["expiry_status"] for r in pin_info.pin_rows(target)} == {None}


def test_entry_and_fetch_bounds() -> None:
    long = "CN=" + "x" * 5000
    stored = pin_info.entry(long, None, None, "fetch")
    assert len(stored["subject"]) == pin_info.TEXT_MAX
    info = pin_info.after_fetch(
        {"a" * 64: stored, "b" * 64: stored},
        ["a" * 64],
        [
            ("c" * 64, "CN=c", "CN=ca", None),
            ("d" * 64, None, None, None),  # not parsed
            (None, "CN=none", None, None),  # no certificate
        ],
    )
    assert set(info) == {"a" * 64, "c" * 64}
    assert pin_info.kept(None, ["a" * 64]) == {}
