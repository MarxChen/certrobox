"""A certificate group of its own for a FortiADC virtual server that uses a shared one, and where
its certificate is kept (M5 WP-4p): through the API, the worker's built-in agent and the real
Connector, against the fake FortiADC."""

from dataclasses import dataclass
from typing import Any

import pytest
from httpx import AsyncClient, Response

from app.connectors.fortiadc import profile_group_name
from app.models import AuditResult
from app.push.run import PushDeps
from tests import cert_fixtures as cf
from tests import test_push_fortiadc as base
from tests.cert_api_helpers import bundle, create
from tests.conftest import ClientFactory
from tests.fortiadc_fake import (
    FACTORY,
    GLOBAL,
    PROFILE,
    ROOT,
    VIRTUAL_SERVER,
    FakeFortiADC,
    Group,
    group_of,
    member,
)
from tests.helpers import Factory
from tests.test_push_fortiadc import pinned_target
from tests.test_push_jobs import World, as_user, push_url

settings = base.settings
world = base.world
adc = base.adc
deps = base.deps

VDOM = "vd-a"
SHARED = "shared-group"
OWN = profile_group_name(PROFILE, VDOM)
SCOPE = {"group": OWN, "member": 1, "vdom": VDOM}
SERVER = f"{VDOM}: {VIRTUAL_SERVER}"


@dataclass
class Lab:
    admin: AsyncClient
    adc: FakeFortiADC
    target_id: str
    certificate_id: str

    async def bind(self, **body: Any) -> Response:
        return await self.admin.post(
            f"/api/targets/{self.target_id}/bindings",
            json={
                "service": "cert_group",
                "scope": SCOPE,
                "certificate_id": self.certificate_id,
                "confirms": [{"server": SERVER, "confirm": self.adc.confirm()}],
                **body,
            },
        )

    async def bound(self, **body: Any) -> str:
        response = await self.bind(**body)
        assert response.status_code == 201, response.text
        return str(response.json()["id"])

    async def push(self, binding_id: str) -> dict[str, Any]:
        response = await self.admin.post(push_url(binding_id), json={})
        assert response.status_code == 202, response.text
        job = response.json()
        assert isinstance(job, dict)
        return job

    async def read(self) -> None:
        response = await self.admin.post(f"/api/targets/{self.target_id}/inventory")
        assert response.status_code == 200, response.text

    async def users(self, group: str) -> list[list[str]]:
        """Who uses the group, as the stored read tells for each of its members."""
        response = await self.admin.get(f"/api/targets/{self.target_id}/inventory")
        options = response.json()["inventory"]["scopes"]["cert_group"]
        return [o["used_by"] for o in options if o["scope"]["group"] == group]

    async def check(self, binding_id: str) -> tuple[Any, ...]:
        found = (await self.admin.get(f"/api/bindings/{binding_id}/removal")).json()
        keys = ("mode", "removable", "reason", "restore_object", "restore_group")
        return tuple(found[key] for key in keys)


@pytest.fixture
async def lab(make_client: ClientFactory, world: World, adc: FakeFortiADC, deps: PushDeps) -> Lab:
    """The virtual servers of ``root`` and of a VDOM use one group of ``global``."""
    adc.enable_vdoms(VDOM)
    adc.serve_vdom = VDOM
    adc.views[GLOBAL].groups[SHARED] = Group({"1": member(FACTORY)})
    for vdom in (ROOT, VDOM):
        adc.views[vdom].profiles[PROFILE] = SHARED
        del adc.views[vdom].groups[group_of(vdom)]
    admin = await as_user(make_client, "acme-admin")
    response = await create(admin, "www.example.com", [world.site1.id], upload=bundle()[1])
    assert response.status_code == 201, response.text
    certificate_id = response.json()["certificate"]["id"]
    found = Lab(admin, adc, await pinned_target(admin, world, adc), certificate_id)
    await found.read()
    return found


async def test_push_and_remove(lab: Lab, factory: Factory) -> None:
    """The stored read is right after each of them, without another one."""
    both = [f"{ROOT}: {VIRTUAL_SERVER}", SERVER]
    assert await lab.users(SHARED) == [both]
    binding_id = await lab.bound()
    assert await lab.check(binding_id) == ("unused", True, None, None, None)

    job = await lab.push(binding_id)
    assert (job["outcome"], job["code"]) == ("success", None), job
    view = lab.adc.views[VDOM]
    assert view.profiles == {PROFILE: OWN}
    assert await lab.users(SHARED) == [both[:1]]
    assert await lab.users(OWN) == [both[1:]]
    # After a renewal's push too: what counts is what the created group replaced.
    assert (await lab.push(binding_id))["outcome"] == "already_current"
    back = (FACTORY, SHARED)
    assert await lab.check(binding_id) == ("restore", True, None, *back)

    # Another domain since, by hand: it would lose its place.
    key = cf.ec_key()
    leaf = cf.make_cert("shop.example.org", key.public_key(), issuer_key=key)
    lab.adc.add_local("by-hand", leaf, key, vdom=VDOM)
    view.groups[OWN].members["2"] = member("by-hand", default=False)
    await lab.read()
    assert await lab.check(binding_id) == ("restore", False, "group_shared", *back)
    del view.groups[OWN].members["2"]
    # The shared group was deleted since.
    lab.adc.root.profiles[PROFILE] = OWN
    shared = lab.adc.views[GLOBAL].groups.pop(SHARED)
    await lab.read()
    assert await lab.check(binding_id) == ("restore", False, "previous_gone", *back)
    lab.adc.root.profiles[PROFILE] = SHARED
    lab.adc.views[GLOBAL].groups[SHARED] = shared
    del view.local["by-hand"]
    await lab.read()

    response = await lab.admin.post(f"/api/bindings/{binding_id}/remove")
    assert response.json()["outcome"] == "success", response.text
    assert (view.profiles, view.groups, view.local) == ({PROFILE: SHARED}, {}, {})
    assert await lab.users(SHARED) == [both]
    assert "binding.delete" in [e.action for e in await factory.audit()]


async def test_the_added_certificate_creates_the_group(lab: Lab) -> None:
    """The shared group's own certificate stays the default (WP-4k). The removal takes the group
    away as well, or only the member when the group has got another certificate."""
    binding_id = await lab.bound(scope={**SCOPE, "member": 2}, adds_entry=True)
    job = await lab.push(binding_id)
    assert (job["outcome"], job["code"]) == ("success", None), job
    view = lab.adc.views[VDOM]
    assert view.groups[OWN].members["1"] == member(FACTORY)
    assert set(view.groups[OWN].members) == {"1", "2"}
    assert (await lab.push(binding_id))["outcome"] == "already_current"
    assert await lab.check(binding_id) == ("take_back", True, None, None, SHARED)

    key = cf.ec_key()
    leaf = cf.make_cert("shop.example.org", key.public_key(), issuer_key=key)
    lab.adc.add_local("by-hand", leaf, key, vdom=VDOM)
    view.groups[OWN].members["3"] = member("by-hand", default=False)
    await lab.read()
    assert await lab.check(binding_id) == ("take_back", True, None, None, None)
    del view.groups[OWN].members["3"]
    del view.local["by-hand"]

    response = await lab.admin.post(f"/api/bindings/{binding_id}/remove")
    assert response.json()["outcome"] == "success", response.text
    assert (view.profiles, view.groups, view.local) == ({PROFILE: SHARED}, {}, {})


async def test_the_certificate_in_global(lab: Lab, factory: Factory) -> None:
    [kind] = (await lab.admin.get("/api/device-kinds")).json()
    assert kind["shared_places"] == {"cert_group": ["vdom", GLOBAL]}
    binding_id = await lab.bound(shared_store=True)
    entry = next(e for e in await factory.audit() if e.action == "binding.create")
    assert entry.details["shared_store"] is True
    [bound] = (await lab.admin.get(f"/api/targets/{lab.target_id}/bindings")).json()
    assert bound["shared_store"] is True

    assert (await lab.push(binding_id))["outcome"] == "success"
    everywhere = lab.adc.views[GLOBAL]
    name = lab.adc.member(VDOM, OWN)["local_cert"]
    assert name in everywhere.local
    assert lab.adc.views[VDOM].local == {}
    # O-9: it cannot be moved.
    url = f"/api/bindings/{binding_id}"
    response = await lab.admin.patch(url, json={"shared_store": False})
    assert response.status_code == 422
    response = await lab.admin.post(f"{url}/remove")
    assert response.json()["outcome"] == "success", response.text
    assert set(everywhere.local) == {FACTORY}


async def test_refused(lab: Lab, make_client: ClientFactory, factory: Factory) -> None:
    async def refusal(**body: Any) -> tuple[int, str]:
        response = await lab.bind(shared_store=True, **body)
        return response.status_code, response.json()["detail"]

    # A group of ``global`` keeps its certificates there anyway; the GUI has no choice.
    expected = (422, "binding_shared_store_unsupported")
    assert await refusal(scope={**SCOPE, "group": SHARED, "vdom": GLOBAL}) == expected
    assert await refusal(service="management", scope={}, confirms=[]) == expected

    for user, code in (("beta-admin", 404), ("acme-ro", 403)):
        client = await as_user(make_client, user)
        response = await Lab(client, lab.adc, lab.target_id, lab.certificate_id).bind()
        assert response.status_code == code
    refused = [e for e in await factory.audit() if e.action == "binding.create"]
    assert [e.result for e in refused] == [AuditResult.FAILURE] * 4
    assert refused[0].details["shared_store"] is True
