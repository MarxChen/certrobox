"""A FortiADC certificate group used by several virtual servers, each with its own SSL Check
address (M5 WP-4m, approved 2026-12-26): through the API, the worker's built-in agent and the
real Connector, against the fake FortiADC and a second TLS service."""

from collections.abc import AsyncIterator
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from httpx import AsyncClient, Response
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.models import AuditResult, Binding, BindingCheck, Certificate
from app.push.run import PushDeps
from tests import test_push_fortiadc as base
from tests.agent_fixtures import Device, Versions
from tests.cert_api_helpers import bundle, create
from tests.conftest import ClientFactory
from tests.fortiadc_fake import PROFILE, VIRTUAL_SERVER, FakeFortiADC
from tests.helpers import Factory
from tests.test_push_fortiadc import SCOPE, pinned_target
from tests.test_push_jobs import World, as_user, push_url

settings = base.settings
world = base.world
adc = base.adc
deps = base.deps

SECOND = "second-vs"
SECOND_PROFILE = "second-ssl"
Sessions = async_sessionmaker[AsyncSession]


@dataclass
class Lab:
    admin: AsyncClient
    adc: FakeFortiADC
    second: Device
    target_id: str
    certificate_id: str
    sessions: Sessions

    @property
    def confirms(self) -> list[dict[str, str | None]]:
        return [
            {"server": VIRTUAL_SERVER, "confirm": self.adc.confirm()},
            {"server": SECOND, "confirm": self.second.confirm()},
        ]

    async def bind(self, **body: Any) -> Response:
        return await self.admin.post(
            f"/api/targets/{self.target_id}/bindings",
            json={
                "service": "cert_group",
                "scope": SCOPE,
                "certificate_id": self.certificate_id,
                **body,
            },
        )

    async def bound(self) -> str:
        response = await self.bind(confirms=self.confirms)
        assert response.status_code == 201, response.text
        return str(response.json()["id"])

    async def binding(self) -> dict[str, Any]:
        [found] = (await self.admin.get(f"/api/targets/{self.target_id}/bindings")).json()
        assert isinstance(found, dict)
        return found

    async def states(self) -> dict[str, str]:
        return {c["server"]: c["check_state"] for c in (await self.binding())["checks"]}

    async def read(self) -> None:
        response = await self.admin.post(f"/api/targets/{self.target_id}/inventory")
        assert response.status_code == 200, response.text


@pytest.fixture
async def second(tmp_path: Path) -> AsyncIterator[Device]:
    """What ``second-vs`` presents: always the same old certificate, whatever is pushed."""
    device = Device(tmp_path, Versions.make())
    async with device.serve():
        yield device


@pytest.fixture
async def lab(
    make_client: ClientFactory,
    world: World,
    adc: FakeFortiADC,
    second: Device,
    deps: PushDeps,
    sessionmaker: Sessions,
) -> Lab:
    adc.root.profiles[SECOND_PROFILE] = adc.root.profiles[PROFILE]
    adc.root.servers[SECOND] = SECOND_PROFILE
    adc.root.listens[SECOND] = {"address": "127.0.0.1", "port": f"{second.port} "}
    admin = await as_user(make_client, "acme-admin")
    response = await create(admin, "www.example.com", [world.site1.id], upload=bundle()[1])
    lab = Lab(
        admin,
        adc,
        second,
        await pinned_target(admin, world, adc),
        response.json()["certificate"]["id"],
        sessionmaker,
    )
    await lab.read()
    return lab


async def test_addresses_per_server(lab: Lab, factory: Factory) -> None:
    [kind] = (await lab.admin.get("/api/device-kinds")).json()
    assert kind["checks_per_server"] == ["cert_group"]

    # Refused: one address too, a server twice, one that does not use the group, a wrong
    # address, and addresses per server for the GUI.
    one = lab.confirms[0]
    for body, code in (
        ({"confirms": [one], "confirm": "www.example.com:443"}, "binding_confirms_invalid"),
        ({"confirms": [one, one]}, "binding_confirms_invalid"),
        ({"confirms": [{**one, "server": "other-vs"}]}, "binding_server_unknown"),
        ({"confirms": [{**one, "confirm": "ftp://x"}]}, None),
        ({"confirms": [one], "service": "management", "scope": {}}, "binding_confirms_invalid"),
    ):
        response = await lab.bind(**body)
        assert response.status_code == 422, response.text
        if code is not None:
            assert response.json()["detail"] == code

    response = await lab.bind(confirms=lab.confirms)
    assert response.status_code == 201, response.text
    made = response.json()
    assert (made["confirm"], made["check_state"]) == (None, "not_checked")
    assert [(c["server"], c["confirm"], c["check_state"]) for c in made["checks"]] == [
        (VIRTUAL_SERVER, lab.adc.confirm(), "not_checked"),
        (SECOND, lab.second.confirm(), "not_checked"),
    ]
    # R-2: the client SSL profile of each.
    assert made["usage"]["used_by"] == [VIRTUAL_SERVER, SECOND]
    assert made["usage"]["profiles"] == [PROFILE, SECOND_PROFILE]
    entry = next(e for e in await factory.audit() if e.action == "binding.create" and e.object_id)
    assert entry.details["confirms"] == sorted(lab.confirms, key=lambda c: str(c["server"]))

    url = f"/api/bindings/{made['id']}"
    # An emptied one is not checked; the other keeps its row.
    response = await lab.admin.patch(url, json={"confirms": [one, {"server": SECOND}]})
    assert response.status_code == 200, response.text
    assert await lab.states() == {VIRTUAL_SERVER: "not_checked", SECOND: "not_set"}
    # Nothing about the addresses: they stay.
    response = await lab.admin.patch(url, json={"certificate_id": lab.certificate_id})
    assert len(response.json()["checks"]) == 2
    entry = next(e for e in await factory.audit() if e.action == "binding.update")
    assert entry.details["changes"]["confirms"]["new"][1] == {"server": SECOND, "confirm": None}

    # A virtual server that left the group is not shown, and cannot be entered again.
    del lab.adc.root.servers[SECOND]
    await lab.read()
    assert await lab.states() == {VIRTUAL_SERVER: "not_checked"}
    response = await lab.admin.patch(url, json={"confirms": lab.confirms})
    assert response.json()["detail"] == "binding_server_unknown"

    # One address for the binding again (what an older client sends).
    response = await lab.admin.patch(url, json={"confirm": lab.adc.confirm()})
    assert (response.json()["confirm"], response.json()["checks"]) == (lab.adc.confirm(), [])


async def test_only_who_may(lab: Lab, make_client: ClientFactory, factory: Factory) -> None:
    binding_id = await lab.bound()
    url = f"/api/bindings/{binding_id}"
    other = await as_user(make_client, "beta-admin")
    assert (await other.patch(url, json={"confirms": []})).status_code == 404
    response = await other.post(f"{url}/check", params={"server": VIRTUAL_SERVER})
    assert response.status_code == 404
    assert (await other.get(f"/api/targets/{lab.target_id}/bindings")).status_code == 404
    viewer = await as_user(make_client, "acme-ro")
    assert (await viewer.patch(url, json={"confirms": []})).status_code == 403
    response = await viewer.post(f"{url}/check", params={"server": VIRTUAL_SERVER})
    assert response.status_code == 403
    assert len((await lab.binding())["checks"]) == 2
    refused = [e for e in await factory.audit() if e.result is not AuditResult.SUCCESS]
    assert {"binding.update", "binding.check"} <= {e.action for e in refused}


async def test_check_one_server(lab: Lab, factory: Factory) -> None:
    """S-3: each has its own check, state and 30 seconds."""
    binding_id = await lab.bound()
    url = f"/api/bindings/{binding_id}/check"
    # The binding itself has no address.
    response = await lab.admin.post(url)
    assert response.json()["detail"] == "binding_check_not_set"
    response = await lab.admin.post(url, params={"server": "other-vs"})
    assert response.json()["detail"] == "binding_check_not_set"

    response = await lab.admin.post(url, params={"server": VIRTUAL_SERVER})
    assert response.status_code == 200, response.text
    assert await lab.states() == {VIRTUAL_SERVER: "mismatch", SECOND: "not_checked"}
    assert (await lab.binding())["check_state"] == "mismatch"
    response = await lab.admin.post(url, params={"server": VIRTUAL_SERVER})
    assert response.json()["detail"] == "binding_check_too_soon"

    lab.second.up = False
    response = await lab.admin.post(url, params={"server": SECOND})
    assert response.status_code == 200, response.text
    assert await lab.states() == {VIRTUAL_SERVER: "mismatch", SECOND: "unreachable"}
    checked = [e for e in await factory.audit() if e.action == "binding.check"]
    assert {e.details.get("server") for e in checked} >= {VIRTUAL_SERVER, SECOND}

    # Another address: its last check was somewhere else.
    [first, _] = lab.confirms
    changed = {"server": SECOND, "confirm": f"127.0.0.1:{lab.second.port}"}
    response = await lab.admin.patch(
        f"/api/bindings/{binding_id}", json={"confirms": [first, changed]}
    )
    assert response.status_code == 200, response.text
    assert await lab.states() == {VIRTUAL_SERVER: "mismatch", SECOND: "not_checked"}


async def test_one_server_without_the_new_certificate(lab: Lab, factory: Factory) -> None:
    """WP-4u (2026-12-31 15:43): the device's setting decides, so the new certificate stays, and
    the result names the server whose SSL Check did not see it."""
    binding_id = await lab.bound()
    before = lab.adc.member()["local_cert"]
    response = await lab.admin.post(push_url(binding_id), json={})
    job = response.json()
    assert (job["outcome"], job["code"]) == ("written_unconfirmed", "binding_verified")
    assert lab.adc.member()["local_cert"] != before
    assert await lab.states() == {VIRTUAL_SERVER: "match", SECOND: "mismatch"}
    shown = await lab.binding()
    assert shown["check_state"] == "mismatch"
    async with lab.sessions() as db:
        certificate = await db.get(Certificate, lab.certificate_id)
    assert certificate is not None
    assert shown["current_version_id"] == str(certificate.current_version_id)

    detail = (await lab.admin.get(f"/api/push-jobs/{job['id']}")).json()
    servers = {s["server"]: s for s in detail["result"]["servers"]}
    assert servers[VIRTUAL_SERVER]["postcheck"]["verdict"] == "match"
    assert servers[SECOND]["postcheck"]["verdict"] == "mismatch"
    assert "shared_check_failed" in detail["result"]["warnings"]
    entry = [e for e in await factory.audit() if e.action == "push.complete"][-1]
    assert entry.details["outcome"] == "written_unconfirmed"
    assert "shared_check_failed" in entry.details["warnings"]
    assert entry.details["servers"] == [
        {"server": VIRTUAL_SERVER, "result": "match"},
        {"server": SECOND, "result": "mismatch"},
    ]
    # The device has it: like a forced push, not among those that need a person. The binding shows
    # what the SSL Check saw.
    notes = await lab.admin.get("/api/notifications")
    assert notes.json()["push"]["total"] == 0

    # The binding keeps what it has when the certificate is taken off.
    response = await lab.admin.post(f"/api/bindings/{binding_id}/remove")
    assert response.json()["outcome"] == "success", response.text
    async with lab.sessions() as db:
        assert await db.get(Binding, binding_id) is None
        assert (await db.scalars(select(BindingCheck))).all() == []


async def test_a_silent_server_does_not_stop_the_push(lab: Lab) -> None:
    """S-6."""
    lab.second.up = False
    binding_id = await lab.bound()
    response = await lab.admin.post(push_url(binding_id), json={})
    job = response.json()
    assert job["outcome"] == "success", response.text
    detail = (await lab.admin.get(f"/api/push-jobs/{job['id']}")).json()
    assert "confirm_server_unreachable" in detail["result"]["warnings"]
    assert await lab.states() == {VIRTUAL_SERVER: "match", SECOND: "unreachable"}


async def test_the_address_of_another_server_is_told(lab: Lab) -> None:
    """S-4; since WP-4u it does not hold the other server back."""
    address = lab.adc.confirm()
    response = await lab.bind(
        confirms=[
            {"server": VIRTUAL_SERVER, "confirm": address},
            {"server": SECOND, "confirm": address},
        ]
    )
    before = lab.adc.member()["local_cert"]
    response = await lab.admin.post(push_url(response.json()["id"]), json={})
    job = response.json()
    assert (job["outcome"], job["code"]) == ("success", None)
    assert lab.adc.member()["local_cert"] != before
    detail = (await lab.admin.get(f"/api/push-jobs/{job['id']}")).json()
    [found] = [s for s in detail["result"]["steps"] if s["code"] == "confirm_wrong_address"]
    assert found["detail"].startswith(f"{SECOND} · ")


async def test_one_address_for_the_binding_still_works(lab: Lab) -> None:
    """A binding whose address the migration could not give to a virtual server."""
    response = await lab.bind(confirm=lab.adc.confirm())
    assert response.json()["checks"] == []
    response = await lab.admin.post(push_url(response.json()["id"]), json={})
    assert response.json()["outcome"] == "success", response.text
    assert (await lab.binding())["check_state"] == "match"
