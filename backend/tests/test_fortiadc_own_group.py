"""FortiADC: a certificate group of its own for a virtual server that uses a shared one, and where
its certificate is kept (M5 WP-4p O-1..O-9), against the in-process fake, whose answers follow
write probe 7 (8.0.4, 2026-12-30).

The four scenarios of ``.claude/rules/connectors.md`` run for the push that creates the group;
"unreachable before the push" does not depend on the scope and is in ``test_fortiadc_connector``.
"""

import re
from collections.abc import Sequence
from typing import Any

import pytest

from app.agent.protocol import (
    BindingRecord,
    Fault,
    JobMessage,
    Outcome,
    RemoveJobMessage,
    RemovePayload,
    ServerConfirm,
    Step,
)
from app.agent.runner import BINDING_VERIFIED, CONFIRM_NEEDS_NAME, SHARED_CHECK_FAILED
from app.connectors.base import (
    DEVICE_INVALID_PARAMS,
    DEVICE_REJECTED,
    DEVICE_UNSUPPORTED,
    REPLACED_DETAIL,
    USED_BY_MAX,
    ConnectorError,
    TargetInfo,
)
from app.connectors.devices import DeviceDefinition, validate_scope
from app.connectors.fortiadc import (
    CERT_GROUP,
    DEFINITION,
    UNSUPPORTED_OCSP,
    UNSUPPORTED_TOO_MANY,
    VDOM_NAME_MAX,
    ca_names,
    group_name,
    object_name,
    profile_group_name,
    vdom_object_name,
)
from tests import cert_fixtures as cf
from tests import test_fortiadc_connector as base
from tests.agent_fixtures import Versions
from tests.fortiadc_fake import (
    BUILT_IN_GROUP,
    FACTORY,
    GLOBAL,
    MARKER,
    PROFILE,
    ROOT,
    SERVICE_HOST,
    VIRTUAL_SERVER,
    FakeFortiADC,
    Group,
    group_of,
    member,
)
from tests.test_fortiadc_connector import (
    MEMBERS,
    Scope,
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

adc = base.adc
versions = base.versions

VDOM = "vd-a"
SHARED = "shared-group"
SHOP = "shop.example.org"
OWN = profile_group_name(PROFILE, VDOM)
SCOPE: dict[str, str | int] = {"group": OWN, "member": 1, "vdom": VDOM}
# The third certificate of a group that holds two.
ADDED: dict[str, str | int] = {**SCOPE, "member": 3}
GROUPS = "system_certificate_local_cert_group"
PROFILES = "load_balance_client_ssl_profile"
OLD = "www-old"


def add_shop(adc: FakeFortiADC, name: str = "shop", *, vdom: str = GLOBAL) -> None:
    key = cf.ec_key()
    leaf = cf.make_cert(SHOP, key.public_key(), issuer_key=key, san=(SHOP,))
    adc.add_local(name, leaf, key, vdom=vdom)


@pytest.fixture
def shared(adc: FakeFortiADC, versions: Versions) -> FakeFortiADC:
    """The virtual servers of ``root`` and a VDOM use one group of ``global``, with the
    certificates of two domains (SNI)."""
    adc.enable_vdoms(VDOM)
    adc.serve_vdom = VDOM
    adc.add_local(OLD, versions.old, versions.old_key, vdom=GLOBAL)
    add_shop(adc)
    adc.views[GLOBAL].groups[SHARED] = Group({"1": member(OLD), "2": member("shop", default=False)})
    for vdom in (ROOT, VDOM):
        adc.views[vdom].profiles[PROFILE] = SHARED
        del adc.views[vdom].groups[group_of(vdom)]
    return adc


def as_before(adc: FakeFortiADC) -> bool:
    view = adc.views[VDOM]
    return (
        [adc.views[v].profiles for v in (ROOT, VDOM)] == [{PROFILE: SHARED}] * 2
        and view.groups == {}
        and adc.views[GLOBAL].groups[SHARED].members
        == {"1": member(OLD), "2": member("shop", default=False)}
    )


def with_target(message: JobMessage, **changes: Any) -> JobMessage:
    """The job, with other fields of its target."""
    spec = message.push.target.model_copy(update=changes)
    return message.model_copy(update={"push": message.push.model_copy(update={"target": spec})})


def adding(adc: FakeFortiADC, versions: Versions) -> JobMessage:
    return with_target(job(versions, adc, scope=ADDED), adds_entry="member")


def removal(
    adc: FakeFortiADC,
    versions: Versions,
    objects: Sequence[str],
    before: BindingRecord | None,
    scope: Scope = SCOPE,
    **changes: Any,
) -> RemoveJobMessage:
    message = remove_unused_job(adc, versions, objects, scope=scope, confirm=adc.confirm())
    # Built again, which checks it: a record without a name needs ``adds_entry``.
    fields = dict(message.remove) | {
        "target": message.remove.target.model_copy(update=changes),
        "default": before,
    }
    return message.model_copy(update={"remove": RemovePayload(**fields)})


def users(result_inventory: Any, group: str) -> list[tuple[str, ...]]:
    return [
        tuple(o.used_by) for o in result_inventory.scopes[CERT_GROUP] if o.scope["group"] == group
    ]


# --- the name -------------------------------------------------------------------------------------


def test_the_group_has_the_vdom_in_its_name() -> None:
    """O-6: two VDOMs may have a profile of the same name. WP-4r: the VDOM is at the end."""
    assert profile_group_name("web", "804-vd1") == "crx-web_804-vd1_certgrp"
    cases = [
        ("v804-crx-lab-ssl", "804-vd1"),
        ("v804-crx-lab-ssl-2", "804-vd1"),
        ("v804-crx-lab-ssl", "customer-with-a-long-name-aaaaa"),
        ("v804-crx-lab-ssl", "customer-with-a-long-name-aaaab"),
        ("www site", "vd.b"),
        ("www-site", "vd-b"),
    ]
    names = [profile_group_name(profile, vdom) for profile, vdom in cases]
    assert len(set(names)) == len(cases)
    assert names[0] == "crx-v804-crx-lab-ssl_804-vd1_certgrp"
    # Longer than 63: only the profile's name is cut.
    long = profile_group_name("a-client-ssl-profile-with-a-long-name", cases[2][1])
    assert re.fullmatch(rf"crx-a-client-ssl-p[a-z]*-[0-9a-f]{{4}}_{cases[2][1]}_certgrp", long)
    for name in (*names, long):
        assert len(name) <= VDOM_NAME_MAX
        assert validate_scope(DEFINITION, CERT_GROUP, {"group": name, "member": 1})
        assert name.startswith("crx-")
        assert name.endswith("_certgrp")
        assert " " not in name


# --- the push and its rollback --------------------------------------------------------------------


async def test_push_splits_a_server_off(shared: FakeFortiADC, versions: Versions) -> None:
    """O-1, O-3, O-6, O-8: the new group is the VDOM's and takes over the other domain; the
    virtual server of ``root`` keeps the group and the certificate it had."""
    result = await agent().run(job(versions, shared, scope=SCOPE))
    assert result.outcome is Outcome.SUCCESS, result
    assert result.previous is not None
    assert result.previous.object_name == OLD
    assert result.previous.details[REPLACED_DETAIL] == SHARED
    material = cert_material(versions.material())
    name = vdom_object_name(material, VDOM)
    assert result.uploaded is not None
    assert result.uploaded.object_name == name
    view = shared.views[VDOM]
    assert view.groups[OWN].members == {
        "1": member(name, group_name(name, VDOM)),
        "2": member("shop", default=False),
    }
    assert view.profiles == {PROFILE: OWN}
    assert view.local[name].comments == MARKER
    assert shared.root.profiles == {PROFILE: SHARED}
    assert shared.views[GLOBAL].groups[SHARED].members["1"] == member(OLD)
    # The default member last, then the profile: nothing changes for the clients before that.
    assert writes(shared)[-4:] == [
        ("POST", GROUPS),
        ("POST", MEMBERS),
        ("POST", MEMBERS),
        ("PUT", PROFILES),
    ]
    assert views_written(shared) == {VDOM}
    for asked, served in ((SERVICE_HOST, name), (SHOP, "shop"), (None, name)):
        assert shared.serving(asked) is shared._find(VDOM, served)
    no_secrets(result)
    # The console's read is up to date: the shared group has lost a virtual server.
    assert result.inventory is not None
    assert users(result.inventory, SHARED) == [(f"{ROOT}: {VIRTUAL_SERVER}",)] * 2
    assert users(result.inventory, OWN) == [(f"{VDOM}: {VIRTUAL_SERVER}",)] * 2

    # An ordinary member from now on.
    again = await agent().run(job(versions, shared, scope=SCOPE))
    assert again.outcome is Outcome.ALREADY_CURRENT, again
    assert again.inventory is None


async def test_a_group_named_before_wp4r(shared: FakeFortiADC, versions: Versions) -> None:
    """R-7: a binding with the name of then still creates, uses and gives back that group."""
    former = f"crx-{PROFILE}-{VDOM}_certgrp"
    scope: Scope = {**SCOPE, "group": former}
    result = await agent().run(job(versions, shared, scope=scope))
    assert result.outcome is Outcome.SUCCESS, result
    assert shared.views[VDOM].profiles == {PROFILE: former}
    # No other group is offered for a profile that has its own already.
    assert result.inventory is not None
    assert users(result.inventory, former) == [(f"{VDOM}: {VIRTUAL_SERVER}",)] * 2
    assert users(result.inventory, OWN) == []
    assert (await agent().run(job(versions, shared, scope=scope))).outcome is (
        Outcome.ALREADY_CURRENT
    )
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    done = await agent().run_remove(removal(shared, versions, [name], result.previous, scope))
    assert (done.outcome, done.deleted) == (Outcome.SUCCESS, [name]), done
    assert as_before(shared)


async def test_an_address_without_a_domain_where_sni_is_required(
    shared: FakeFortiADC, versions: Versions
) -> None:
    """R-12: the check would never get an answer, so the push stops before any change."""
    shared.views[VDOM].client_sni[PROFILE] = "enable"
    server = f"{VDOM}: {VIRTUAL_SERVER}"
    plain = f"127.0.0.1:{shared.service_port}"

    def message(address: str | None, *, per_server: bool = True) -> JobMessage:
        made = job(versions, shared, scope=SCOPE)
        confirms = [ServerConfirm(server=server, address=address)] if address else []
        changes = {"confirm": None, "confirms": confirms} if per_server else {"confirm": address}
        return made.model_copy(update={"push": made.push.model_copy(update=changes)})

    for per_server in (True, False):
        result = await agent().run(message(plain, per_server=per_server))
        assert (result.outcome, result.code) == (
            Outcome.FAILED_UNCHANGED,
            CONFIRM_NEEDS_NAME,
        ), result
        assert plain in (result.steps[-1].detail or "")
    assert writes(shared) == []
    assert as_before(shared)

    # The same profile without the setting: an address alone is enough.
    shared.views[VDOM].client_sni.clear()
    result = await agent().run(message(plain))
    assert result.outcome is Outcome.SUCCESS, result
    # With the setting: a domain, or no address at all.
    shared.views[VDOM].client_sni[PROFILE] = "enable"
    for address, outcome in (
        (shared.confirm(), Outcome.SUCCESS),
        (None, Outcome.WRITTEN_UNCONFIRMED),
    ):
        shared.views[VDOM].groups.pop(OWN, None)
        shared.views[VDOM].profiles[PROFILE] = SHARED
        result = await agent().run(message(address))
        assert result.outcome is outcome, result


async def test_rollback(shared: FakeFortiADC, versions: Versions) -> None:
    """O-5: back to the shared group."""
    faults = [Fault.POSTCHECK_MISMATCH]
    result = await agent().run(job(versions, shared, scope=SCOPE, faults=faults))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert as_before(shared)

    # Without the rollback the created group stays in use: a person has to look.
    faults.append(Fault.SKIP_ROLLBACK)
    result = await agent().run(job(versions, shared, scope=SCOPE, faults=faults))
    assert result.outcome is Outcome.ROLLBACK_FAILED, result
    assert shared.views[VDOM].profiles == {PROFILE: OWN}


@pytest.mark.parametrize("step", [("POST", GROUPS), ("POST", MEMBERS), ("PUT", PROFILES)])
async def test_a_failed_creation_leaves_nothing(
    shared: FakeFortiADC, versions: Versions, step: tuple[str, str]
) -> None:
    shared.refuse = {step: -37}
    result = await agent().run(job(versions, shared, scope=SCOPE))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_REJECTED), result
    assert as_before(shared)


async def test_a_group_left_by_an_interrupted_push(
    shared: FakeFortiADC, versions: Versions
) -> None:
    """It may hold what it takes over, and nothing else that is not ours."""
    view = shared.views[VDOM]
    view.groups[OWN] = Group({"2": member("shop", default=False)})
    result = await agent().run(job(versions, shared, scope=SCOPE))
    assert result.outcome is Outcome.SUCCESS, result
    assert set(view.groups[OWN].members) == {"1", "2"}

    view.profiles[PROFILE] = SHARED
    add_shop(shared, "by-hand")
    view.groups[OWN] = Group({"1": member("by-hand")})
    with pytest.raises(ConnectorError) as exc:
        await connector().read_binding(target(shared, SCOPE), CERT_GROUP)
    assert exc.value.code == DEVICE_REJECTED


async def test_the_certificate_the_shared_group_has(
    shared: FakeFortiADC, versions: Versions
) -> None:
    """The virtual server presents the certificate already, from the shared group: it still gets
    its own group. After the removal it presents it again, which is right."""
    material = cert_material(versions.material())
    entry = shared.views[GLOBAL].groups[SHARED].members["1"]
    shared.add_local(
        object_name(material), versions.new, versions.new_key, comments=MARKER, vdom=GLOBAL
    )
    entry["local_cert"] = object_name(material)
    result = await agent().run(job(versions, shared, scope=SCOPE))
    assert result.outcome is Outcome.SUCCESS, result
    name = vdom_object_name(material, VDOM)
    assert shared.member(VDOM, OWN)["local_cert"] == name

    done = await agent().run_remove(removal(shared, versions, [name], result.previous))
    assert (done.outcome, done.code) == (Outcome.SUCCESS, None), done
    assert done.deleted == [name]
    assert shared.views[VDOM].profiles == {PROFILE: SHARED}
    assert shared.views[VDOM].groups == {}
    assert entry["local_cert"] == object_name(material)
    # Nothing is left to do a second time.
    done = await agent().run_remove(removal(shared, versions, [name], result.previous))
    assert done.outcome is Outcome.SUCCESS, done


# --- the removal ----------------------------------------------------------------------------------


async def test_remove_gives_the_shared_group_back(shared: FakeFortiADC, versions: Versions) -> None:
    """O-5; also when that group got another certificate since."""
    result = await agent().run(job(versions, shared, scope=SCOPE))
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    add_shop(shared, "newer")
    shared.views[GLOBAL].groups[SHARED].members["1"] = member("newer")
    del shared.views[GLOBAL].local[OLD]
    done = await agent().run_remove(removal(shared, versions, [name], result.previous))
    assert (done.outcome, done.code) == (Outcome.SUCCESS, None), done
    assert done.deleted == [name]
    view = shared.views[VDOM]
    assert (view.profiles, view.groups) == ({PROFILE: SHARED}, {})
    assert (view.local, view.cas, view.ca_groups) == ({}, {}, {})
    assert done.inventory is not None
    both = (f"{ROOT}: {VIRTUAL_SERVER}", f"{VDOM}: {VIRTUAL_SERVER}")
    assert users(done.inventory, SHARED) == [both] * 2
    assert name not in {o.name for o in done.inventory.objects}


async def test_remove_is_refused_before_any_change(
    shared: FakeFortiADC, versions: Versions
) -> None:
    result = await agent().run(job(versions, shared, scope=SCOPE))
    assert result.uploaded is not None
    message = removal(shared, versions, [str(result.uploaded.object_name)], result.previous)
    view = shared.views[VDOM]

    # A certificate the shared group does not have was added since.
    add_shop(shared, "by-hand", vdom=VDOM)
    view.groups[OWN].members["3"] = member("by-hand", default=False)
    shared.requests.clear()
    done = await agent().run_remove(message)
    assert (done.outcome, done.code) == (Outcome.FAILED_UNCHANGED, DEVICE_REJECTED), done
    assert writes(shared) == []
    del view.groups[OWN].members["3"]

    # Nobody else uses the shared group any more, and it was deleted.
    shared.root.profiles[PROFILE] = OWN
    del shared.views[GLOBAL].groups[SHARED]
    done = await agent().run_remove(
        removal(shared, versions, [str(result.uploaded.object_name)], result.previous)
    )
    assert (done.outcome, done.code) == (Outcome.FAILED_UNCHANGED, DEVICE_REJECTED), done
    assert writes(shared) == []
    assert view.profiles == {PROFILE: OWN}


# --- together with another domain (SNI, WP-4k) ----------------------------------------------------


async def test_the_added_certificate_creates_the_group(
    shared: FakeFortiADC, versions: Versions
) -> None:
    """The shared group has the domains of other certificates only: the new group has theirs and
    the new one, which is not the default."""
    add_shop(shared, "other")
    held = {"1": member("other"), "2": member(FACTORY, default=False)}
    shared.views[GLOBAL].groups[SHARED].members = {k: dict(v) for k, v in held.items()}
    result = await agent().run(adding(shared, versions))
    assert result.outcome is Outcome.SUCCESS, result
    assert result.previous is not None
    assert result.previous.object_name is None
    assert result.previous.details[REPLACED_DETAIL] == SHARED
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    view = shared.views[VDOM]
    own = view.groups[OWN]
    assert own.members == {**held, "3": member(name, group_name(name, VDOM), default=False)}
    assert shared.views[GLOBAL].groups[SHARED].members == held

    before = BindingRecord(service=CERT_GROUP, details={REPLACED_DETAIL: SHARED})
    message = removal(shared, versions, [name], before, ADDED, adds_entry="member")
    # Another certificate since: only the member goes (K-7).
    add_shop(shared, "by-hand", vdom=VDOM)
    own.members["4"] = member("by-hand", default=False)
    done = await agent().run_remove(message)
    assert done.outcome is Outcome.SUCCESS, done
    assert (set(own.members), view.profiles) == ({"1", "2", "4"}, {PROFILE: OWN})

    # Else the group goes with it.
    del own.members["4"]
    del view.local["by-hand"]
    shared.imported.clear()
    assert (await agent().run(adding(shared, versions))).outcome is Outcome.SUCCESS
    message = removal(shared, versions, [name], before, ADDED, adds_entry="member")
    done = await agent().run_remove(message)
    assert done.outcome is Outcome.SUCCESS, done
    assert (view.profiles, view.groups, view.local) == ({PROFILE: SHARED}, {}, {})


# --- where the certificate is kept ----------------------------------------------------------------


async def test_the_certificate_in_global(shared: FakeFortiADC, versions: Versions) -> None:
    """O-7: the group is still the VDOM's; its certificate and intermediate are in ``global``,
    the group of the intermediate in the VDOM too (WP-4s S-6), and the removal deletes them all."""
    message = with_target(job(versions, shared, scope=SCOPE), shared_store=True)
    result = await agent().run(message)
    assert result.outcome is Outcome.SUCCESS, result
    name = vdom_object_name(cert_material(versions.material()), GLOBAL)
    view, everywhere = shared.views[VDOM], shared.views[GLOBAL]
    chain, [ca] = group_name(name, VDOM), ca_names(name, 1, GLOBAL)
    assert view.groups[OWN].members["1"] == member(name, chain)
    assert (view.local, view.cas, view.ca_groups) == ({}, {}, {chain: {"1": ca}})
    assert everywhere.local[name].comments == MARKER
    assert (set(everywhere.cas), everywhere.ca_groups) == ({ca}, {})
    assert name.startswith("g_")
    assert ca.startswith("g_")
    assert chain.endswith(f"_{VDOM}_chaincagrp")

    # A second place uses the same copy; neither cleanup takes it from the other.
    everywhere.groups[SHARED].members["1"].update(member(name))
    c = connector()
    kept = TargetInfo(**{**vars(target(shared, SCOPE)), "shared_store": True})
    view.profiles[PROFILE] = SHARED
    assert await c.cleanup(kept, CERT_GROUP, []) == []
    view.profiles[PROFILE] = OWN
    everywhere.groups[SHARED].members["1"] = member(OLD)
    assert await c.cleanup(kept, CERT_GROUP, []) == []

    message = removal(shared, versions, [name], result.previous, shared_store=True)
    done = await agent().run_remove(message)
    assert (done.outcome, done.deleted) == (Outcome.SUCCESS, [name]), done
    assert as_before(shared)
    assert set(everywhere.local) == {FACTORY, OLD, "shop"}
    assert (everywhere.cas, everywhere.ca_groups) == ({}, {})
    assert (view.cas, view.ca_groups) == ({}, {})


async def test_two_vdoms_use_one_certificate_in_global(
    shared: FakeFortiADC, versions: Versions
) -> None:
    """S-6: each VDOM has its own group of the one intermediate. The first removal leaves what
    the other one uses; the last cleanup finds the groups in both."""
    name = vdom_object_name(cert_material(versions.material()), GLOBAL)
    everywhere = shared.views[GLOBAL]
    c = connector()
    places = {}
    for vdom in (ROOT, VDOM):
        scope = {**SCOPE, "group": profile_group_name(PROFILE, vdom), "vdom": vdom}
        places[vdom] = TargetInfo(**{**vars(target(shared, scope)), "shared_store": True})
        obj = await c.upload(places[vdom], CERT_GROUP, cert_material(versions.material()))
        await c.bind(places[vdom], CERT_GROUP, obj)
        assert set(shared.views[vdom].ca_groups) == {group_name(name, vdom)}
    assert len(shared.imported) == 1
    assert len(everywhere.cas) == 1

    shared.views[ROOT].profiles[PROFILE] = SHARED
    del shared.views[ROOT].groups[profile_group_name(PROFILE, ROOT)]
    assert await c.cleanup(places[ROOT], CERT_GROUP, []) == []
    shared.views[VDOM].profiles[PROFILE] = SHARED
    del shared.views[VDOM].groups[OWN]
    assert await c.cleanup(places[ROOT], CERT_GROUP, []) == [name]
    assert (everywhere.cas, everywhere.ca_groups) == ({}, {})
    assert [shared.views[v].ca_groups for v in (ROOT, VDOM)] == [{}, {}]


async def test_a_group_of_before_wp4s_in_global(shared: FakeFortiADC, versions: Versions) -> None:
    """S-6, S-8: the certificate pushed before keeps its name, the next push gives it a group in
    the VDOM, and the one in ``global`` goes with the certificate."""
    plain = object_name(cert_material(versions.material()))
    everywhere, view = shared.views[GLOBAL], shared.views[VDOM]
    shared.add_local(plain, versions.new, versions.new_key, comments=MARKER, vdom=GLOBAL)
    [ca] = ca_names(plain, 1, GLOBAL)
    everywhere.cas[ca] = versions.pki.inter
    everywhere.ca_groups[group_name(plain, GLOBAL)] = {"1": ca}
    place = TargetInfo(**{**vars(target(shared, SCOPE)), "shared_store": True})
    c = connector()
    obj = await c.upload(place, CERT_GROUP, cert_material(versions.material()))
    assert (obj.object_name, shared.imported) == (plain, [])
    assert view.ca_groups == {group_name(plain, VDOM): {"1": ca}}
    assert await c.cleanup(place, CERT_GROUP, []) == [plain]
    assert (view.ca_groups, everywhere.ca_groups, everywhere.cas) == ({}, {}, {})


def test_where_a_certificate_may_be_kept() -> None:
    services = (CERT_GROUP, "server_ssl", "dns_tls")
    assert dict(DEFINITION.shared_places) == dict.fromkeys(services, ("vdom", GLOBAL))
    values = {name: getattr(DEFINITION, name) for name in DEFINITION.__dataclass_fields__}
    for wrong in ({CERT_GROUP: ("place", GLOBAL)}, {"management": ("vdom", GLOBAL)}):
        with pytest.raises(ValueError, match="shared_places"):
            DeviceDefinition(**{**values, "shared_places": wrong})


async def test_global_needs_virtual_domains(adc: FakeFortiADC, versions: Versions) -> None:
    kept = TargetInfo(**{**vars(target(adc)), "shared_store": True})
    with pytest.raises(ConnectorError) as exc:
        await connector().upload(kept, CERT_GROUP, cert_material(versions.material()))
    assert exc.value.code == DEVICE_INVALID_PARAMS
    assert writes(adc) == []


# --- what is offered and refused ------------------------------------------------------------------


async def test_what_the_read_offers(shared: FakeFortiADC) -> None:
    """One option for each certificate the created group would have, beside the shared group's."""
    found = await connector().inventory(target(shared, {}))
    offered = [o for o in found.scopes[CERT_GROUP] if REPLACED_DETAIL in o.details]
    assert [(o.scope["group"], o.scope["vdom"], o.scope["member"]) for o in offered] == [
        (profile_group_name(PROFILE, vdom), vdom, number)
        for vdom in (ROOT, VDOM)
        for number in (1, 2)
    ]
    for option in offered:
        assert option.used_by == (f"{option.scope['vdom']}: {VIRTUAL_SERVER}",)
        assert option.details[REPLACED_DETAIL] == SHARED
        assert option.unsupported is None
    assert [o.details["certificate"] for o in offered] == [OLD, "shop"] * 2
    assert [o.details.get("default") for o in offered] == ["enable", None] * 2
    assert writes(shared) == []

    # Two profiles whose groups would have one name: neither is guessed.
    view = shared.views[VDOM]
    view.profiles[f"{PROFILE}_{VDOM}"] = SHARED
    found = await connector().inventory(target(shared, {}))
    assert users(found, OWN) == []
    with pytest.raises(ConnectorError) as exc:
        await connector().read_binding(target(shared, SCOPE), CERT_GROUP)
    assert exc.value.code == DEVICE_INVALID_PARAMS


# --- a profile of several virtual servers (WP-4u) -------------------------------------------------

SECOND = "second-vs"


@pytest.fixture
def two(shared: FakeFortiADC) -> FakeFortiADC:
    """A second virtual server of the VDOM uses the profile; it listens elsewhere."""
    shared.views[VDOM].servers[SECOND] = PROFILE
    shared.views[VDOM].listens[SECOND] = {"address": "172.16.0.166", "port": "443"}
    return shared


async def test_one_group_for_a_shared_profile(two: FakeFortiADC, versions: Versions) -> None:
    """U-1, U-5: created once, used by both, and given back for both."""
    both = tuple(sorted(f"{VDOM}: {name}" for name in (VIRTUAL_SERVER, SECOND)))
    found = await connector().inventory(target(two, {}))
    offered = [o for o in found.scopes[CERT_GROUP] if o.scope["group"] == OWN]
    assert [(tuple(sorted(o.used_by)), o.unsupported) for o in offered] == [(both, None)] * 2
    # The virtual server of ``root`` has a profile of the same name, not the same profile.
    assert users(found, profile_group_name(PROFILE, ROOT)) == [(f"{ROOT}: {VIRTUAL_SERVER}",)] * 2

    result = await agent().run(job(versions, two, scope=SCOPE))
    assert result.outcome is Outcome.SUCCESS, result
    view = two.views[VDOM]
    assert (view.profiles, set(view.groups)) == ({PROFILE: OWN}, {OWN})
    assert view.servers == {VIRTUAL_SERVER: PROFILE, SECOND: PROFILE}
    assert two.root.profiles == {PROFILE: SHARED}
    assert result.inventory is not None
    assert [tuple(sorted(u)) for u in users(result.inventory, OWN)] == [both] * 2

    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    done = await agent().run_remove(removal(two, versions, [name], result.previous))
    assert (done.outcome, done.deleted) == (Outcome.SUCCESS, [name]), done
    assert as_before(two)


async def test_the_built_in_group_of_a_shared_profile(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """The case of 2026-12-31: before WP-4u no binding was possible at all."""
    adc.enable_vdoms(VDOM)
    adc.serve_vdom = VDOM
    view = adc.views[VDOM]
    view.profiles[PROFILE] = BUILT_IN_GROUP
    view.servers[SECOND] = PROFILE
    found = await connector().inventory(target(adc, {}))
    [option] = [o for o in found.scopes[CERT_GROUP] if o.scope["group"] == OWN]
    assert (len(option.used_by), option.unsupported) == (2, None)
    result = await agent().run(job(versions, adc, scope=SCOPE))
    assert result.outcome is Outcome.SUCCESS, result
    assert view.profiles[PROFILE] == OWN


async def test_the_ssl_check_does_not_undo_it(two: FakeFortiADC, versions: Versions) -> None:
    """U-4: neither a check that sees another certificate nor an address that can never be
    confirmed holds the profile's servers back."""
    faults = [Fault.POSTCHECK_MISMATCH]
    result = await agent().run(job(versions, two, scope=SCOPE, faults=faults))
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert SHARED_CHECK_FAILED in result.warnings
    assert two.views[VDOM].profiles == {PROFILE: OWN}
    assert result.inventory is not None

    two.views[VDOM].groups.pop(OWN)
    two.views[VDOM].profiles[PROFILE] = SHARED
    two.views[VDOM].client_sni[PROFILE] = "enable"
    message = job(versions, two, scope=SCOPE)
    plain = f"127.0.0.1:{two.service_port}"
    made = message.push.model_copy(update={"confirm": plain})
    result = await agent().run(message.model_copy(update={"push": made}))
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert CONFIRM_NEEDS_NAME in {s.code for s in result.steps}


async def test_a_shared_profile_is_put_back(two: FakeFortiADC, versions: Versions) -> None:
    """U-5: what the agent calls when the setting read back is not the new certificate."""
    c, where = connector(), target(two, SCOPE)
    before = await c.read_binding(where, CERT_GROUP)
    obj = await c.upload(where, CERT_GROUP, cert_material(versions.material()))
    await c.bind(where, CERT_GROUP, obj)
    assert two.views[VDOM].profiles == {PROFILE: OWN}
    await c.rollback(where, CERT_GROUP, before)
    assert as_before(two)


async def test_more_servers_than_can_be_named(two: FakeFortiADC, versions: Versions) -> None:
    """U-7: the person could not see every server that would change."""
    view = two.views[VDOM]
    for number in range(USED_BY_MAX - 2):
        view.servers[f"vs-{number}"] = PROFILE

    async def offered() -> list[tuple[int, str | None]]:
        found = await connector().inventory(target(two, {}))
        options = [o for o in found.scopes[CERT_GROUP] if o.scope["group"] == OWN]
        return [(len(o.used_by), o.unsupported) for o in options]

    assert await offered() == [(USED_BY_MAX, None)] * 2
    view.servers["one-more"] = PROFILE
    assert await offered() == [(USED_BY_MAX, UNSUPPORTED_TOO_MANY)] * 2
    result = await agent().run(job(versions, two, scope=SCOPE))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_UNSUPPORTED), result
    [step] = [s for s in result.steps if s.step is Step.READ_BINDING]
    assert f"{USED_BY_MAX + 1} virtual servers" in (step.detail or "")
    assert writes(two) == []


async def test_a_member_that_cannot_be_taken_over(shared: FakeFortiADC) -> None:
    shared.views[GLOBAL].groups[SHARED].members["2"]["OCSP_stapling"] = "ocsp"
    with pytest.raises(ConnectorError) as exc:
        await connector().read_binding(target(shared, SCOPE), CERT_GROUP)
    assert exc.value.code == DEVICE_UNSUPPORTED
    assert "OCSP" in (exc.value.detail or "")
    found = await connector().inventory(target(shared, {}))
    offered = [o for o in found.scopes[CERT_GROUP] if o.scope["group"] == OWN]
    assert [o.unsupported for o in offered] == [UNSUPPORTED_OCSP] * 2


async def test_without_virtual_domains(adc: FakeFortiADC, versions: Versions) -> None:
    """Two virtual servers of one group, each with its own profile. The last one that leaves
    does so as well, although nobody shares the group any more."""
    adc.root.profiles["second-ssl"] = group_of(ROOT)
    adc.root.servers["second-vs"] = "second-ssl"
    scopes = [
        {"group": profile_group_name(profile), "member": 1, "vdom": ROOT}
        for profile in ("second-ssl", PROFILE)
    ]
    c = connector()
    for scope in scopes:
        obj = await c.upload(target(adc, scope), CERT_GROUP, cert_material(versions.material()))
        await c.bind(target(adc, scope), CERT_GROUP, obj)
        assert obj.object_name == object_name(cert_material(versions.material()))
    assert adc.root.profiles == {
        "second-ssl": profile_group_name("second-ssl"),
        PROFILE: profile_group_name(PROFILE),
    }
    assert adc.member() == member(FACTORY)
    assert len(adc.imported) == 1
