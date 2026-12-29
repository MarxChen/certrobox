"""A certificate added to a FortiADC certificate group for another domain (M5 WP-4k, approved
2026-12-29): through the API, the worker's built-in agent and the real Connector, against the
fake FortiADC."""

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import AsyncClient, Response

from app.models import AuditResult
from app.push.run import PushDeps
from tests import cert_fixtures as f
from tests import test_push_fortiadc as base
from tests.cert_api_helpers import bundle, create, hierarchy
from tests.conftest import ClientFactory
from tests.fortiadc_fake import FACTORY, GROUP, ROOT, VIRTUAL_SERVER, FakeFortiADC, member
from tests.helpers import Factory
from tests.test_push_fortiadc import pinned_target
from tests.test_push_jobs import World, as_user, push_url

settings = base.settings
world = base.world
adc = base.adc
deps = base.deps

SHOP = "shop.example.org"
SCOPE = {"group": GROUP, "member": 2, "vdom": ROOT}


def shop_bundle() -> list[dict[str, str]]:
    h = hierarchy()
    now = datetime.now(UTC)
    leaf = f.make_cert(
        SHOP,
        h.leaf_key.public_key(),
        issuer=h.inter,
        issuer_key=h.inter_key,
        san=(SHOP,),
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=90),
    )
    return bundle(f.Hierarchy(h.root_key, h.root, h.inter_key, h.inter, h.leaf_key, leaf))[1]


@dataclass
class Lab:
    admin: AsyncClient
    adc: FakeFortiADC
    target_id: str
    certificate_id: str
    shop_id: str

    @property
    def confirms(self) -> list[dict[str, str]]:
        return [{"server": VIRTUAL_SERVER, "confirm": self.adc.confirm()}]

    async def bind(self, **body: Any) -> Response:
        return await self.admin.post(
            f"/api/targets/{self.target_id}/bindings",
            json={
                "service": "cert_group",
                "scope": SCOPE,
                "adds_entry": True,
                "certificate_id": self.certificate_id,
                "confirms": self.confirms,
                **body,
            },
        )

    async def bound(self) -> str:
        response = await self.bind()
        assert response.status_code == 201, response.text
        return str(response.json()["id"])

    async def read(self) -> None:
        response = await self.admin.post(f"/api/targets/{self.target_id}/inventory")
        assert response.status_code == 200, response.text

    async def push(self, binding_id: str) -> dict[str, Any]:
        response = await self.admin.post(push_url(binding_id), json={})
        assert response.status_code == 202, response.text
        job = response.json()
        assert isinstance(job, dict)
        return job


@pytest.fixture
async def lab(make_client: ClientFactory, world: World, adc: FakeFortiADC, deps: PushDeps) -> Lab:
    admin = await as_user(make_client, "acme-admin")
    ids = []
    for name, upload in (("www.example.com", bundle()[1]), (SHOP, shop_bundle())):
        response = await create(admin, name, [world.site1.id], upload=upload)
        assert response.status_code == 201, response.text
        ids.append(response.json()["certificate"]["id"])
    return Lab(admin, adc, await pinned_target(admin, world, adc), ids[0], ids[1])


async def test_refused_bindings(lab: Lab) -> None:
    async def refusal(**body: Any) -> tuple[int, str]:
        response = await lab.bind(**body)
        return response.status_code, response.json()["detail"]

    # The group was never read; then a group the device does not have.
    assert await refusal(confirms=[]) == (422, "binding_entry_list_unknown")
    await lab.read()
    missing = {**SCOPE, "group": "missing"}
    assert await refusal(confirms=[], scope=missing) == (422, "binding_entry_list_unknown")
    # K-3: a number the device uses.
    assert await refusal(scope={**SCOPE, "member": 1}) == (409, "binding_entry_taken")
    # K-5: the SSL Check address has another domain, or none.
    for confirm in (f"{SHOP}@127.0.0.1:443", "127.0.0.1:443"):
        for address in (
            {"confirms": [{"server": VIRTUAL_SERVER, "confirm": confirm}]},
            {"confirms": [], "confirm": confirm},
        ):
            assert await refusal(**address) == (422, "binding_confirm_name")
    # The GUI has one certificate.
    gui = {"service": "management", "scope": {}, "confirms": []}
    assert await refusal(**gui) == (422, "binding_adds_entry_unsupported")

    await lab.bound()
    assert await refusal() == (409, "binding_service_taken")


async def test_only_who_may(lab: Lab, make_client: ClientFactory, factory: Factory) -> None:
    await lab.read()
    for user, expected in (("beta-admin", 404), ("acme-ro", 403)):
        client = await as_user(make_client, user)
        response = await Lab(client, lab.adc, lab.target_id, lab.certificate_id, lab.shop_id).bind()
        assert response.status_code == expected
    refused = [e for e in await factory.audit() if e.action == "binding.create"]
    assert [e.result for e in refused] == [AuditResult.FAILURE] * 2


async def test_add_push_and_remove(lab: Lab, factory: Factory) -> None:
    [kind] = (await lab.admin.get("/api/device-kinds")).json()
    assert kind["adds_entry"] == {"cert_group": "member"}
    await lab.read()
    binding_id = await lab.bound()
    [bound] = (await lab.admin.get(f"/api/targets/{lab.target_id}/bindings")).json()
    assert (bound["adds_entry"], bound["scope"]) == (True, SCOPE)
    # The virtual servers of the group, although the member is not there yet.
    assert bound["usage"]["used_by"] == [VIRTUAL_SERVER]
    entry = next(e for e in await factory.audit() if e.action == "binding.create")
    assert entry.details["adds_entry"] is True

    # Nothing to take back before the push.
    url = f"/api/bindings/{binding_id}"
    assert (await lab.admin.get(f"{url}/removal")).json()["mode"] == "unused"

    job = await lab.push(binding_id)
    assert (job["outcome"], job["code"]) == ("success", None), job
    assert (job["usage"]["used_by"], job["adds_entry"]) == ([VIRTUAL_SERVER], True)
    members = lab.adc.root.groups[GROUP].members
    assert members["1"] == member(FACTORY)
    name = members["2"]["local_cert"]
    # Its own member from now on.
    assert (await lab.push(binding_id))["outcome"] == "already_current"

    # K-9: another certificate, but only with a domain the address asks for.
    response = await lab.admin.patch(url, json={"certificate_id": lab.shop_id})
    assert (response.status_code, response.json()["detail"]) == (422, "binding_confirm_name")
    shop = [{"server": VIRTUAL_SERVER, "confirm": lab.adc.confirm(SHOP)}]
    response = await lab.admin.patch(url, json={"confirms": shop})
    assert response.json()["detail"] == "binding_confirm_name"
    both = {"certificate_id": lab.shop_id, "confirms": shop}
    response = await lab.admin.patch(url, json=both)
    assert response.status_code == 200, response.text
    assert response.json()["adds_entry"] is True
    assert (await lab.push(binding_id))["outcome"] == "success"
    assert set(members) == {"1", "2"}
    second = members["2"]["local_cert"]
    assert second != name

    # K-7: the member goes, the other stays, and both certificates this binding pushed.
    await lab.read()
    check = (await lab.admin.get(f"{url}/removal")).json()
    [bound] = (await lab.admin.get(f"/api/targets/{lab.target_id}/bindings")).json()
    assert bound["usage"]["is_default"] is False
    # The other one counts without a binding (M5 WP-4q).
    assert bound["usage"]["certificates"] == 2
    response = await lab.bind(scope={**SCOPE, "member": 1}, adds_entry=False)
    assert response.json()["usage"]["is_default"] is True
    await lab.admin.delete(f"/api/bindings/{response.json()['id']}")
    assert (check["mode"], check["removable"], check["reason"]) == ("take_back", True, None)
    assert check["restore_object"] is None
    response = await lab.admin.post(f"{url}/remove")
    assert response.status_code == 202, response.text
    assert response.json()["outcome"] == "success", response.text
    assert members == {"1": member(FACTORY)}
    assert lab.adc.root.local == {}
    assert (await lab.admin.get(f"/api/targets/{lab.target_id}/bindings")).json() == []


async def test_a_number_used_since_the_read(lab: Lab) -> None:
    await lab.read()
    binding_id = await lab.bound()
    lab.adc.root.groups[GROUP].members["2"] = member(FACTORY, default=False)
    job = await lab.push(binding_id)
    assert (job["outcome"], job["code"]) == ("failed_unchanged", "entry_taken"), job
    assert lab.adc.root.groups[GROUP].members["2"] == member(FACTORY, default=False)
