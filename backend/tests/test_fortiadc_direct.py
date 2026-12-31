"""FortiADC settings that name one certificate themselves (M5 WP-4n): real server SSL profiles, and
the certificate DNS over TLS and DNS over HTTPS share. Against the in-process fake, whose answers
follow write probe 9 (7.6.8 and 8.0.4, 2026-12-31).

The four scenarios of ``.claude/rules/connectors.md`` run for the DNS service, which clients see;
a real server SSL profile's certificate is only read back.
"""

from collections.abc import Sequence
from dataclasses import replace
from typing import Any

import pytest
from fastapi import FastAPI
from httpx import AsyncClient
from pydantic import ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.protocol import (
    BindingRecord,
    Fault,
    JobMessage,
    Outcome,
    RemoveJobMessage,
    RemovePayload,
    ResultMessage,
)
from app.agent.runner import (
    BINDING_VERIFIED,
    CONFIRM_WRONG_CERTIFICATE,
    REMOVE_PREVIOUS_GONE,
    REMOVE_STILL_USED,
)
from app.checker.certs import allows_client_auth
from app.connectors.base import (
    DEVICE_API_ERROR,
    DEVICE_INVALID_PARAMS,
    DEVICE_UNSUPPORTED,
    EMPTY_DETAIL,
    PUBLIC_KEY_DETAIL,
    SERVES_DETAIL,
    SERVES_LISTED,
    ConnectorError,
    DeviceBinding,
    UploadedObject,
)
from app.connectors.devices import DefinitionError, DeviceDefinition, validate_scope
from app.connectors.fortiadc import (
    DEFINITION,
    DNS_TLS,
    GROUP_DETAIL,
    SERVER_SSL,
    object_name,
    vdom_object_name,
)
from app.models import Binding
from tests import test_fortiadc_connector as base
from tests import test_push_fortiadc as console
from tests.agent_fixtures import Versions, identity
from tests.cert_api_helpers import bundle, create
from tests.checker_fixtures import CLIENT_AUTH, SERVER_AUTH, issue
from tests.conftest import ClientFactory
from tests.fortiadc_fake import (
    BUILT_IN_SERVER_PROFILE,
    DNS_GENERAL,
    DNS_SECURITY,
    FACTORY,
    GLOBAL,
    GROUP,
    MARKER,
    ROOT,
    VIRTUAL_SERVER,
    FakeFortiADC,
    member,
    spki,
)
from tests.helpers import Factory
from tests.test_fortiadc_connector import (
    agent,
    cert_material,
    connector,
    job,
    no_secrets,
    remove_unused_job,
    target,
    views_written,
    writes,
)
from tests.test_push_jobs import World, as_user, push_url

adc = base.adc
versions = base.versions
settings = console.settings
world = console.world
deps = console.deps

BACKEND = "crx-lab-backend"
POOL = "crx-lab-pool"
VDOM = "vd-a"
PROFILES = "load_balance_real_server_ssl_profile"
SERVER: dict[str, str | int] = {"profile": BACKEND, "vdom": ROOT}
DNS: dict[str, str | int] = {"vdom": ROOT}
OLD = "www-old"
# What each names before a push. DNS over TLS cannot be enabled without a certificate.
FORMER = {SERVER_SSL: "", DNS_TLS: FACTORY}


def prepare(adc: FakeFortiADC, vdom: str = ROOT) -> None:
    """A profile of the administrator's, used by the virtual server's pool, and DNS over TLS."""
    view = adc.views[vdom]
    view.dns.update({"certificate": FACTORY, "dot_status": "enable"})
    view.server_profiles[BACKEND] = ""
    view.pools[POOL] = [BACKEND]
    view.pool_of[VIRTUAL_SERVER] = POOL


@pytest.fixture
def lab(adc: FakeFortiADC) -> FakeFortiADC:
    prepare(adc)
    return adc


@pytest.fixture
def dns(adc: FakeFortiADC, versions: Versions) -> FakeFortiADC:
    """DNS over TLS answers with a certificate imported by hand."""
    adc.serve_dns = True
    adc.add_local(OLD, versions.old, versions.old_key)
    adc.root.dns.update({"certificate": OLD, "dot_status": "enable"})
    return adc


def scope_of(service: str, vdom: str = ROOT) -> dict[str, str | int]:
    return {**(SERVER if service == SERVER_SSL else DNS), "vdom": vdom}


def held(adc: FakeFortiADC, service: str, vdom: str = ROOT) -> str:
    view = adc.views[vdom]
    return view.server_profiles[BACKEND] if service == SERVER_SSL else view.dns["certificate"]


def push(
    versions: Versions,
    adc: FakeFortiADC,
    service: str,
    *,
    confirm: bool = False,
    vdom: str = ROOT,
    faults: Sequence[Fault] = (),
    **changes: Any,
) -> JobMessage:
    message = job(versions, adc, service, scope=scope_of(service, vdom), faults=faults)
    spec = message.push.target.model_copy(update=changes)
    update = {"target": spec, "confirm": message.push.confirm if confirm else None}
    return message.model_copy(update={"push": message.push.model_copy(update=update)})


def removal(
    adc: FakeFortiADC,
    versions: Versions,
    service: str,
    pushed: ResultMessage,
    *,
    confirm: str | None = None,
    vdom: str = ROOT,
    **changes: Any,
) -> RemoveJobMessage:
    assert pushed.uploaded is not None
    message = remove_unused_job(
        adc, versions, [str(pushed.uploaded.object_name)], scope=scope_of(service, vdom)
    )
    fields = message.remove.model_dump() | {
        "target": message.remove.target.model_copy(update=changes),
        "service": service,
        "default": pushed.previous,
        "confirm": confirm,
    }
    return message.model_copy(update={"remove": RemovePayload(**fields)})


# --- formats --------------------------------------------------------------------------------


def test_scopes_and_services() -> None:
    assert validate_scope(DEFINITION, SERVER_SSL, {"profile": BACKEND}) == SERVER
    assert validate_scope(DEFINITION, DNS_TLS, {}) == DNS
    bad: list[tuple[str, dict[str, Any]]] = [
        (SERVER_SSL, {}),
        (SERVER_SSL, {"profile": 'a"b'}),
        (SERVER_SSL, {**SERVER, "vdom": GLOBAL}),
        (SERVER_SSL, {**SERVER, "member": 1}),
        (DNS_TLS, {"vdom": GLOBAL}),
        (DNS_TLS, {"vdom": "a b"}),
    ]
    for service, scope in bad:
        with pytest.raises(DefinitionError):
            validate_scope(DEFINITION, service, scope)
    # Only the back end sees a real server SSL profile's certificate.
    assert DEFINITION.unseen == (SERVER_SSL,)
    values = {name: getattr(DEFINITION, name) for name in DEFINITION.__dataclass_fields__}
    for wrong in (("management",), ("nothing",), ("cert_group",)):
        with pytest.raises(ValueError, match="unseen"):
            DeviceDefinition(**{**values, "unseen": wrong})


def test_certificates_for_clients() -> None:
    """N-11: the binding form warns when the certificate is not for clients."""
    for usages, allowed in (
        ((SERVER_AUTH,), False),
        ((SERVER_AUTH, CLIENT_AUTH), True),
        ((), True),
    ):
        assert allows_client_auth(issue("www.example.com", eku=usages).cert) is allowed


def test_a_removal_without_a_former_certificate_says_so(
    lab: FakeFortiADC, versions: Versions
) -> None:
    message = remove_unused_job(lab, versions, ["www-20270101"], scope=SERVER)
    fields = message.remove.model_dump() | {"target": message.remove.target}
    for details, objects in (({}, ["x"]), ({EMPTY_DETAIL: "1"}, [])):
        before = BindingRecord(service=SERVER_SSL, details=details)
        with pytest.raises(ValidationError, match="needs a name"):
            RemovePayload(**{**fields, "default": before, "objects": objects})


# --- the Connector --------------------------------------------------------------------------


@pytest.mark.parametrize("service", [SERVER_SSL, DNS_TLS])
async def test_set_and_put_back(lab: FakeFortiADC, versions: Versions, service: str) -> None:
    c, t = connector(), target(lab, scope_of(service))
    serves = {SERVES_DETAIL: SERVES_LISTED} if service == DNS_TLS else {}
    former = FORMER[service]
    empty = identity(lab.factory.leaf) if former else {EMPTY_DETAIL: "1"}
    before = await c.read_binding(t, service)
    assert before == DeviceBinding(
        service, former or None, None, {**empty, GROUP_DETAIL: "", **serves}
    )
    material = cert_material(versions.material())
    assert material.chain_pem
    obj = await c.upload(t, service, material)
    assert obj.object_name == object_name(material)
    # N-13: neither setting can name intermediates, so none are imported.
    assert (lab.root.cas, lab.root.ca_groups) == ({}, {})
    assert held(lab, service) == former
    await c.bind(t, service, obj)
    assert held(lab, service) == obj.object_name
    now = await c.read_binding(t, service)
    values = identity(versions.new)
    assert (now.object_name, now.details) == (
        obj.object_name,
        {GROUP_DETAIL: "", **serves, **values},
    )
    # In use: kept.
    assert await c.cleanup(t, service, []) == []
    await c.rollback(t, service, before)
    assert held(lab, service) == former
    assert await c.cleanup(t, service, [before]) == [obj.object_name]
    # A name the device did not tell is not "none".
    with pytest.raises(ConnectorError) as exc:
        await c.rollback(t, service, DeviceBinding(service))
    assert exc.value.code == DEVICE_UNSUPPORTED


async def test_only_the_administrators_own_profiles(lab: FakeFortiADC, versions: Versions) -> None:
    c = connector()
    for profile, code in (
        (BUILT_IN_SERVER_PROFILE, DEVICE_UNSUPPORTED),
        ("missing", DEVICE_INVALID_PARAMS),
    ):
        with pytest.raises(ConnectorError) as exc:
            await c.upload(
                target(lab, {**SERVER, "profile": profile}),
                SERVER_SSL,
                cert_material(versions.material()),
            )
        assert exc.value.code == code
    assert writes(lab) == []


async def test_a_version_without_the_dns_certificate(adc: FakeFortiADC, versions: Versions) -> None:
    adc.dns_path = None
    with pytest.raises(ConnectorError) as exc:
        await connector().upload(target(adc, DNS), DNS_TLS, cert_material(versions.material()))
    assert exc.value.code == DEVICE_UNSUPPORTED
    assert writes(adc) == []
    # N-14: the other services are listed all the same.
    found = await connector().inventory(target(adc, {}))
    assert found.scopes[DNS_TLS] == []
    assert found.scopes["cert_group"]


@pytest.mark.parametrize("path", [DNS_GENERAL, DNS_SECURITY])
async def test_the_dns_certificate_of_both_versions(
    lab: FakeFortiADC, versions: Versions, path: str
) -> None:
    lab.dns_path = path
    c, t = connector(), target(lab, DNS)
    obj = await c.upload(t, DNS_TLS, cert_material(versions.material()))
    await c.bind(t, DNS_TLS, obj)
    assert held(lab, DNS_TLS) == obj.object_name
    assert [p for m, p in writes(lab) if "dns" in p] == [path]


async def test_dns_while_both_protocols_are_off(lab: FakeFortiADC, versions: Versions) -> None:
    """The device would answer 0 and keep no certificate: stopped before anything is written."""
    c, t = connector(), target(lab, DNS)
    pushed = await agent().run(push(versions, lab, DNS_TLS))
    name = held(lab, DNS_TLS)
    lab.root.dns["dot_status"] = "disable"
    lab.requests.clear()
    now = await c.read_binding(t, DNS_TLS)
    # What the field still names is not in use.
    assert (now.object_name, now.details[EMPTY_DETAIL]) == (None, "1")
    [option] = (await c.inventory(target(lab, {}))).scopes[DNS_TLS]
    assert option.details == {}
    result = await agent().run(push(versions, lab, DNS_TLS))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_UNSUPPORTED), result
    assert any("enable DNS over TLS" in (step.detail or "") for step in result.steps)
    # Switched off between the upload and the change.
    obj = UploadedObject(object_name=name, details={})
    with pytest.raises(ConnectorError) as exc:
        await c.bind(t, DNS_TLS, obj)
    assert exc.value.code == DEVICE_UNSUPPORTED
    await c.rollback(t, DNS_TLS, now)
    assert writes(lab) == []
    # A removal has nothing to put back.
    done = await agent().run_remove(removal(lab, versions, DNS_TLS, pushed))
    assert (done.outcome, done.deleted) == (Outcome.SUCCESS, [name]), done
    lab.root.dns["dohs_status"] = "enable"
    assert (await c.read_binding(t, DNS_TLS)).object_name == name


@pytest.mark.parametrize("service", [SERVER_SSL, DNS_TLS])
async def test_a_change_the_device_did_not_make(
    lab: FakeFortiADC, versions: Versions, service: str
) -> None:
    c, t = connector(), target(lab, scope_of(service))
    lab.add_local(OLD, versions.old, versions.old_key)
    lab.root.server_profiles[BACKEND] = lab.root.dns["certificate"] = OLD
    obj = await c.upload(t, service, cert_material(versions.material()))
    lab.bind_noop = True
    with pytest.raises(ConnectorError) as exc:
        await c.bind(t, service, obj)
    assert (exc.value.code, held(lab, service)) == (DEVICE_API_ERROR, OLD)
    # Something else is there now: the former certificate is put back.
    lab.bind_noop, lab.stores_instead = False, FACTORY
    with pytest.raises(ConnectorError) as exc:
        await c.bind(t, service, obj)
    assert (exc.value.code, held(lab, service)) == (DEVICE_API_ERROR, OLD)


async def test_a_lost_answer_is_read_again(lab: FakeFortiADC, versions: Versions) -> None:
    c, t = connector(), target(lab, SERVER)
    obj = await c.upload(t, SERVER_SSL, cert_material(versions.material()))
    lab.drop_on_bind = True
    await c.bind(t, SERVER_SSL, obj)
    assert held(lab, SERVER_SSL) == obj.object_name


# --- what the device offers -----------------------------------------------------------------


async def test_inventory(lab: FakeFortiADC, versions: Versions) -> None:
    lab.root.server_profiles["spare"] = ""
    # Set on a member of the pool only, and a pool that no virtual server names itself.
    lab.root.server_profiles["on-member"] = ""
    lab.root.pools["routed"] = [BUILT_IN_SERVER_PROFILE, "on-member"]
    lab.root.dns.update({"dot_status": "enable", "dot_port": "8853"})
    result = await agent().run(push(versions, lab, SERVER_SSL))
    name = held(lab, SERVER_SSL)
    lab.root.dns["certificate"] = name
    lab.requests.clear()
    found = await connector().inventory(target(lab, {}))
    assert writes(lab) == []
    options = {o.scope["profile"]: o for o in found.scopes[SERVER_SSL]}
    # N-4: the built-in profiles cannot be changed, so they are not offered.
    assert set(options) == {BACKEND, "spare", "on-member"}
    certificate = {"certificate": name, PUBLIC_KEY_DETAIL: spki(versions.new)}
    assert options[BACKEND].scope == SERVER
    assert options[BACKEND].details == {**certificate, "pools": POOL}
    assert options[BACKEND].used_by == (VIRTUAL_SERVER,)
    assert (options["spare"].details, options["spare"].used_by) == ({}, ())
    assert (options["on-member"].details, options["on-member"].used_by) == ({"pools": "routed"}, ())
    [one] = found.scopes[DNS_TLS]
    assert (one.scope, one.details) == (DNS, {**certificate, "dot": "8853"})
    [obj] = [o for o in found.objects if o.name == name]
    assert obj.used_by == (f"Real Server SSL Profile: {BACKEND}", "DNS over TLS/HTTPS")
    # Taking it off one of them does not delete what the other uses.
    lab.root.server_profiles[BACKEND] = ""
    gone = await agent().run_remove(removal(lab, versions, SERVER_SSL, result))
    assert (gone.outcome, gone.code) == (Outcome.REJECTED, REMOVE_STILL_USED)


async def test_pools_are_read_only_when_a_profile_needs_them(adc: FakeFortiADC) -> None:
    await connector().inventory(target(adc, {}))
    assert not any("pool" in path for _, path, _, _ in adc.requests)


# --- pushes and removals ----------------------------------------------------------------------


@pytest.mark.parametrize("former", ["", OLD])
async def test_a_profile_is_pushed_and_given_back(
    lab: FakeFortiADC, versions: Versions, former: str
) -> None:
    lab.add_local(OLD, versions.old, versions.old_key)
    lab.root.server_profiles[BACKEND] = former
    result = await agent().run(push(versions, lab, SERVER_SSL))
    # Read back from the device: nobody else can tell.
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    assert held(lab, SERVER_SSL) == name
    assert lab.root.local[name].comments == MARKER
    no_secrets(result)
    assert result.previous is not None
    assert (result.previous.object_name or "") == former

    done = await agent().run_remove(removal(lab, versions, SERVER_SSL, result))
    assert (done.outcome, done.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), done
    assert done.deleted == [name]
    assert held(lab, SERVER_SSL) == former
    assert set(lab.root.local) == {OLD}


async def test_a_removal_leaves_what_was_changed_since(
    lab: FakeFortiADC, versions: Versions
) -> None:
    lab.add_local(OLD, versions.old, versions.old_key)
    result = await agent().run(push(versions, lab, SERVER_SSL))
    lab.root.server_profiles[BACKEND] = OLD
    done = await agent().run_remove(removal(lab, versions, SERVER_SSL, result))
    assert done.outcome is Outcome.SUCCESS, done
    assert held(lab, SERVER_SSL) == OLD
    assert set(lab.root.local) == {OLD}


async def test_a_removal_whose_former_certificate_is_gone(
    lab: FakeFortiADC, versions: Versions
) -> None:
    lab.add_local(OLD, versions.old, versions.old_key)
    lab.root.server_profiles[BACKEND] = OLD
    result = await agent().run(push(versions, lab, SERVER_SSL))
    del lab.root.local[OLD]
    name = held(lab, SERVER_SSL)
    done = await agent().run_remove(removal(lab, versions, SERVER_SSL, result))
    assert (done.outcome, done.code) == (Outcome.REJECTED, REMOVE_PREVIOUS_GONE)
    assert held(lab, SERVER_SSL) == name


async def test_dns_success_and_removal(dns: FakeFortiADC, versions: Versions) -> None:
    result = await agent().run(push(versions, dns, DNS_TLS, confirm=True))
    assert result.outcome is Outcome.SUCCESS, result
    assert held(dns, DNS_TLS) != OLD
    message = removal(dns, versions, DNS_TLS, result, confirm=dns.confirm())
    done = await agent().run_remove(message)
    assert (done.outcome, done.code) == (Outcome.SUCCESS, None), done
    assert held(dns, DNS_TLS) == OLD
    assert set(dns.root.local) == {OLD}


async def test_dns_rolled_back(dns: FakeFortiADC, versions: Versions) -> None:
    faults = [Fault.POSTCHECK_MISMATCH]
    result = await agent().run(push(versions, dns, DNS_TLS, confirm=True, faults=faults))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert held(dns, DNS_TLS) == OLD


async def test_dns_rollback_failed(dns: FakeFortiADC, versions: Versions) -> None:
    faults = [Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK]
    result = await agent().run(push(versions, dns, DNS_TLS, confirm=True, faults=faults))
    assert result.outcome is Outcome.ROLLBACK_FAILED, result


async def test_an_address_that_is_not_the_dns_service(
    dns: FakeFortiADC, versions: Versions
) -> None:
    """The virtual server answers at the address with another certificate: nothing is changed."""
    dns.serve_dns = False
    dns.member().update(member(FACTORY))
    result = await agent().run(push(versions, dns, DNS_TLS, confirm=True))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, CONFIRM_WRONG_CERTIFICATE)
    assert writes(dns) == []


# --- virtual domains ----------------------------------------------------------------------------


@pytest.mark.parametrize("service", [SERVER_SSL, DNS_TLS])
@pytest.mark.parametrize("shared", [False, True])
async def test_in_a_vdom(adc: FakeFortiADC, versions: Versions, service: str, shared: bool) -> None:
    """N-3: the certificate in the VDOM or in ``global``; ``root`` keeps what it has."""
    adc.enable_vdoms(VDOM)
    adc.dns_path = DNS_SECURITY
    for vdom in (ROOT, VDOM):
        prepare(adc, vdom)
    message = push(versions, adc, service, vdom=VDOM, shared_store=shared)
    result = await agent().run(message)
    assert result.outcome is Outcome.WRITTEN_UNCONFIRMED, result
    material = cert_material(versions.material())
    name = vdom_object_name(material, GLOBAL if shared else VDOM)
    assert held(adc, service, VDOM) == name
    assert held(adc, service) == FORMER[service]
    assert name in adc.views[GLOBAL if shared else VDOM].local
    if not shared:
        assert views_written(adc) == {VDOM}

    found = await connector().inventory(target(adc, {}))
    options = {str(o.scope["vdom"]): o for o in found.scopes[service]}
    assert set(options) == {ROOT, VDOM}
    assert options[VDOM].details["certificate"] == name
    assert options[ROOT].details.get("certificate", "") == FORMER[service]
    label = f"Real Server SSL Profile: {BACKEND}" if service == SERVER_SSL else "DNS over TLS/HTTPS"
    [obj] = [o for o in found.objects if o.name == name]
    assert obj.used_by == (f"{VDOM}: {label}",)
    if service == SERVER_SSL:
        assert options[VDOM].used_by == (f"{VDOM}: {VIRTUAL_SERVER}",)

    # A cleanup in ``global`` knows that a VDOM uses it, even if the device would delete it.
    if shared:
        gui = replace(target(adc, {}), shared_store=False)
        adc.requests.clear()
        assert await connector().cleanup(gui, "management", []) == []
        assert writes(adc) == []

    done = await agent().run_remove(
        removal(adc, versions, service, result, vdom=VDOM, shared_store=shared)
    )
    assert (done.outcome, done.deleted) == (Outcome.WRITTEN_UNCONFIRMED, [name]), done
    assert held(adc, service, VDOM) == FORMER[service]


async def test_a_vdom_the_device_does_not_have(adc: FakeFortiADC) -> None:
    adc.enable_vdoms(VDOM)
    for service in (SERVER_SSL, DNS_TLS):
        with pytest.raises(ConnectorError) as exc:
            await connector().read_binding(target(adc, scope_of(service, "vd-x")), service)
        assert exc.value.code == DEVICE_INVALID_PARAMS


# --- in the console -----------------------------------------------------------------------------


async def test_console_end_to_end(
    make_client: ClientFactory,
    world: World,
    lab: FakeFortiADC,
    app: FastAPI,
    deps: Any,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    admin: AsyncClient = await as_user(make_client, "acme-admin")
    [kind] = (await admin.get("/api/device-kinds")).json()
    assert kind["unseen"] == [SERVER_SSL]
    response = await create(admin, "www.example.com", [world.site1.id], upload=bundle()[1])
    certificate = response.json()["certificate"]
    target_id = await console.pinned_target(admin, world, lab)
    url = f"/api/targets/{target_id}"
    assert (await admin.post(f"{url}/inventory")).status_code == 200

    body = {"service": SERVER_SSL, "scope": SERVER, "certificate_id": certificate["id"]}
    response = await admin.post(f"{url}/bindings", json={**body, "confirm": lab.confirm()})
    assert (response.status_code, response.json()["detail"]) == (422, "binding_confirm_unseen")
    response = await admin.post(f"{url}/bindings", json=body)
    assert response.status_code == 201, response.text
    binding = response.json()
    assert (binding["check_state"], binding["check_address"]) == ("not_set", None)
    assert binding["usage"]["used_by"] == [VIRTUAL_SERVER]
    binding_url = f"/api/bindings/{binding['id']}"
    response = await admin.patch(binding_url, json={"confirm": lab.confirm()})
    assert (response.status_code, response.json()["detail"]) == (422, "binding_confirm_unseen")

    response = await admin.post(push_url(binding["id"]), json={})
    assert response.json()["outcome"] == "written_unconfirmed", response.text
    name = held(lab, SERVER_SSL)
    assert name

    other = await as_user(make_client, "beta-admin")
    assert (await other.get(f"{binding_url}/removal")).status_code == 404
    await admin.post(f"{url}/inventory")
    check = (await admin.get(f"{binding_url}/removal")).json()
    assert (check["mode"], check["removable"], check["reason"]) == ("restore", True, None)
    assert (check["restore_empty"], check["restore_object"]) == (True, None)
    response = await admin.post(f"{binding_url}/remove")
    assert response.json()["outcome"] == "written_unconfirmed", response.text
    assert held(lab, SERVER_SSL) == ""
    assert lab.root.local == {}
    async with sessionmaker() as db:
        left = await db.scalar(select(Binding.id).where(Binding.id == binding["id"]))
    actions = [entry.action for entry in await factory.audit()]
    assert "binding.create" in actions
    assert (left is None) == ("binding.delete" in actions)
    assert lab.member(group=GROUP)["local_cert"] == FACTORY
