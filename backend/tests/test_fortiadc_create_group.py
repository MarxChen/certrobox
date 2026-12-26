"""FortiADC: creating the certificate group of a client SSL profile (M5 WP-4b S-6..S-10, WP-4c
T-1..T-5), and the certificate groups of ``global`` (V-2..V-4), against the in-process fake.

The four scenarios of ``.claude/rules/connectors.md`` run for the first push, which creates the
group; "unreachable before the push" does not depend on the scope and is in
``test_fortiadc_connector``.
"""

from dataclasses import replace

import pytest

from app.agent.protocol import Fault, Outcome
from app.connectors.base import (
    ADDRESSES_DETAIL,
    CLIENT_SNI_DETAIL,
    DEVICE_API_ERROR,
    DEVICE_INVALID_PARAMS,
    DEVICE_REJECTED,
    DEVICE_UNSUPPORTED,
    FACTORY_KEY_DETAIL,
    PUBLIC_KEY_DETAIL,
    REPLACED_DETAIL,
    SERVES_DETAIL,
    SERVES_LISTED,
    ConnectorError,
)
from app.connectors.devices import validate_scope
from app.connectors.fortiadc import (
    DEFINITION,
    GROUP_DETAIL,
    NAME_MAX,
    PROFILE_GROUP_SUFFIX,
    profile_group_name,
)
from tests import test_fortiadc_connector as base
from tests.agent_fixtures import Versions
from tests.fortiadc_fake import (
    BUILT_IN_GROUP,
    FACTORY,
    GLOBAL,
    GROUP,
    PROFILE,
    ROOT,
    VIRTUAL_SERVER,
    FakeFortiADC,
    Group,
    member,
    spki,
)
from tests.test_fortiadc_connector import (
    MEMBERS,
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

CREATED = profile_group_name(PROFILE)
SCOPE: dict[str, str | int] = {"group": CREATED, "member": 1, "vdom": ROOT}
PROFILES = "load_balance_client_ssl_profile"
GROUPS = "system_certificate_local_cert_group"
VDOM = "vd-a"


@pytest.fixture
def bare(adc: FakeFortiADC) -> FakeFortiADC:
    """The owner's client SSL profile uses the built-in group; no group of the owner's."""
    adc.root.profiles[PROFILE] = BUILT_IN_GROUP
    del adc.root.groups[GROUP]
    return adc


def as_before(adc: FakeFortiADC) -> bool:
    return adc.root.profiles == {PROFILE: BUILT_IN_GROUP} and adc.root.groups == {}


# --- the name -------------------------------------------------------------------------------------


def test_the_group_is_named_after_the_profile() -> None:
    assert f"crx-{PROFILE}_certgrp" == CREATED
    # Too long or with other characters: cut, with an identifier, so none is shared.
    long = "a-client-ssl-profile-with-a-long-name"
    names = [profile_group_name(p) for p in (long, long + "-2", "www site", "www.site")]
    assert len(set(names)) == 4
    for name in names:
        assert len(name) <= NAME_MAX
        assert name.endswith(PROFILE_GROUP_SUFFIX)
        assert validate_scope(DEFINITION, "cert_group", {"group": name, "member": 1})


# --- the push and its rollback --------------------------------------------------------------------


async def test_push_creates_the_group(bare: FakeFortiADC, versions: Versions) -> None:
    result = await agent().run(job(versions, bare, scope=SCOPE))
    assert result.outcome is Outcome.SUCCESS, result
    assert result.previous is not None
    assert result.previous.object_name == FACTORY
    assert result.previous.details == {
        GROUP_DETAIL: "",
        REPLACED_DETAIL: BUILT_IN_GROUP,
        SERVES_DETAIL: SERVES_LISTED,
    }
    assert result.uploaded is not None
    name = result.uploaded.object_name
    assert bare.root.groups[CREATED].members == {
        "1": member(str(name), result.uploaded.details[GROUP_DETAIL])
    }
    assert bare.root.profiles == {PROFILE: CREATED}
    # The profile, and so what the clients get, changes last; nothing built in is written.
    assert writes(bare)[-3:] == [("POST", GROUPS), ("POST", MEMBERS), ("PUT", PROFILES)]
    no_secrets(result)

    # From now on an ordinary member.
    now = await connector().read_binding(target(bare, SCOPE), "cert_group")
    assert now.object_name == name
    assert REPLACED_DETAIL not in now.details


async def test_remove_takes_the_created_group_off(bare: FakeFortiADC, versions: Versions) -> None:
    """WP-4c T-5: the profile uses the built-in group again; the group and the certificate go."""
    result = await agent().run(job(versions, bare, scope=SCOPE))
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    removal = remove_unused_job(
        bare, versions, [name], scope=SCOPE, before=result.previous, confirm=bare.confirm()
    )
    result = await agent().run_remove(removal)
    assert (result.outcome, result.code) == (Outcome.SUCCESS, None), result
    assert result.deleted == [name]
    assert as_before(bare)
    assert (bare.root.local, bare.root.ca_groups, bare.root.cas) == ({}, {}, {})


async def test_remove_keeps_a_group_with_other_members(
    bare: FakeFortiADC, versions: Versions
) -> None:
    """T-5: a member added by hand since (SNI) serves another name; nothing is changed."""
    result = await agent().run(job(versions, bare, scope=SCOPE))
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    bare.root.groups[CREATED].members["2"] = member(FACTORY)
    before = len(writes(bare))
    removal = remove_unused_job(bare, versions, [name], scope=SCOPE, before=result.previous)
    result = await agent().run_remove(removal)
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_REJECTED), result
    assert len(writes(bare)) == before
    assert bare.root.profiles == {PROFILE: CREATED}
    assert set(bare.root.groups[CREATED].members) == {"1", "2"}
    assert name in bare.root.local


async def test_a_target_saved_with_the_old_switch(bare: FakeFortiADC, versions: Versions) -> None:
    """T-3: a stored ``create_group`` of WP-4b changes nothing any more."""
    now = await connector().read_binding(
        replace(target(bare, SCOPE), params={"create_group": False}), "cert_group"
    )
    assert now.details[REPLACED_DETAIL] == BUILT_IN_GROUP


async def test_rollback_points_the_profile_back(bare: FakeFortiADC, versions: Versions) -> None:
    faults = [Fault.POSTCHECK_MISMATCH]
    result = await agent().run(job(versions, bare, scope=SCOPE, faults=faults))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert as_before(bare)

    # Without the rollback the created group stays in use: a person has to look.
    faults.append(Fault.SKIP_ROLLBACK)
    result = await agent().run(job(versions, bare, scope=SCOPE, faults=faults))
    assert result.outcome is Outcome.ROLLBACK_FAILED, result
    assert bare.root.profiles == {PROFILE: CREATED}


async def test_rollback_leaves_what_was_changed_since(
    bare: FakeFortiADC, versions: Versions
) -> None:
    c, t = connector(), target(bare, SCOPE)
    new = cert_material(versions.material())
    previous = await c.read_binding(t, "cert_group")
    await c.bind(t, "cert_group", await c.upload(t, "cert_group", new))
    # The profile was given another group by hand.
    bare.root.groups["mine"] = Group({"1": member(FACTORY)})
    bare.root.profiles[PROFILE] = "mine"
    await c.rollback(t, "cert_group", previous)
    assert bare.root.profiles == {PROFILE: "mine"}
    assert set(bare.root.groups) == {"mine"}
    # Another profile uses the created group too: neither it nor its member is deleted.
    bare.root.profiles[PROFILE] = BUILT_IN_GROUP
    await c.bind(t, "cert_group", await c.upload(t, "cert_group", new))
    bare.root.profiles["other"] = CREATED
    await c.rollback(t, "cert_group", previous)
    assert bare.root.profiles == {PROFILE: BUILT_IN_GROUP, "other": CREATED}
    assert set(bare.root.groups[CREATED].members) == {"1"}


@pytest.mark.parametrize("step", [("POST", GROUPS), ("POST", MEMBERS), ("PUT", PROFILES)])
async def test_a_failed_creation_leaves_nothing(
    bare: FakeFortiADC, versions: Versions, step: tuple[str, str]
) -> None:
    bare.refuse = {step: -37}
    result = await agent().run(job(versions, bare, scope=SCOPE))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_REJECTED), result
    assert as_before(bare)


async def test_the_profile_change_is_checked_on_the_device(
    bare: FakeFortiADC, versions: Versions
) -> None:
    c, t = connector(), target(bare, SCOPE)
    obj = await c.upload(t, "cert_group", cert_material(versions.material()))
    bare.bind_noop = True
    with pytest.raises(ConnectorError) as exc:
        await c.bind(t, "cert_group", obj)
    assert exc.value.code == DEVICE_API_ERROR
    assert as_before(bare)
    # The answer is lost, but the profile reads as changed.
    bare.bind_noop, bare.drop_on_bind = False, True
    await c.bind(t, "cert_group", obj)
    assert bare.root.profiles == {PROFILE: CREATED}


async def test_a_group_left_by_an_interrupted_push(bare: FakeFortiADC, versions: Versions) -> None:
    c, t = connector(), target(bare, SCOPE)
    obj = await c.upload(t, "cert_group", cert_material(versions.material()))
    empty: dict[str, dict[str, str]] = {}
    for held in (empty, {"1": member(obj.object_name)}):
        bare.root.groups[CREATED] = Group(held)
        assert (await c.read_binding(t, "cert_group")).object_name == FACTORY
        [option] = [o for o in (await c.inventory(t)).scopes["cert_group"] if o.scope == SCOPE]
        assert option.details[REPLACED_DETAIL] == BUILT_IN_GROUP
        await c.bind(t, "cert_group", obj)
        assert bare.root.groups[CREATED].members["1"]["local_cert"] == obj.object_name
        assert bare.root.profiles == {PROFILE: CREATED}
        bare.root.profiles[PROFILE] = BUILT_IN_GROUP
    # The same name with someone else's certificate in it: not ours, nothing is written.
    bare.root.groups[CREATED] = Group({"1": member(FACTORY)})
    bare.requests.clear()
    result = await agent().run(job(versions, bare, scope=SCOPE))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_REJECTED), result
    assert writes(bare) == []


# --- when nothing is created ----------------------------------------------------------------------


async def test_no_group_is_created_unless_asked_for(bare: FakeFortiADC, versions: Versions) -> None:
    """T-4, S-7: for any other scope, or for a built-in, unknown or already served profile."""
    other = {"group": "crx-other", "member": 1, "vdom": ROOT}
    result = await agent().run(job(versions, bare, scope=other))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert result.code == DEVICE_INVALID_PARAMS
    for scope in (
        {**SCOPE, "group": profile_group_name("LB_CLIENT_SSL_PROF_DEFAULT")},
        {**SCOPE, "group": profile_group_name("missing")},
        {**SCOPE, "member": 2},
    ):
        with pytest.raises(ConnectorError) as exc:
            await connector().read_binding(target(bare, scope), "cert_group")
        assert exc.value.code == DEVICE_INVALID_PARAMS, scope
    bare.root.groups["mine"] = Group({"1": member(FACTORY)})
    bare.root.profiles[PROFILE] = "mine"
    with pytest.raises(ConnectorError) as exc:
        await connector().read_binding(target(bare, SCOPE), "cert_group")
    assert exc.value.code == DEVICE_INVALID_PARAMS
    assert writes(bare) == []


async def test_inventory_offers_the_group_to_create(bare: FakeFortiADC) -> None:
    # A virtual server on a built-in profile: nothing can be created for it (S-7).
    bare.root.servers["vs-built-in"] = "LB_CLIENT_SSL_PROF_DEFAULT"
    # A profile no virtual server uses is not offered.
    bare.root.profiles["idle"] = BUILT_IN_GROUP
    found = await connector().inventory(target(bare, {}))
    [created, built_in] = found.scopes["cert_group"]
    assert created.scope == SCOPE
    assert created.used_by == (VIRTUAL_SERVER,)
    assert created.unsupported is None
    assert created.details == {
        "certificate": FACTORY,
        "default": "enable",
        "profile": PROFILE,
        REPLACED_DETAIL: BUILT_IN_GROUP,
        ADDRESSES_DETAIL: f"127.0.0.1:{bare.service_port}",
        CLIENT_SNI_DETAIL: "disable",
        PUBLIC_KEY_DETAIL: spki(bare.factory.leaf),
        FACTORY_KEY_DETAIL: "1",
    }
    assert built_in.unsupported == "built_in"
    assert set(built_in.used_by) == {VIRTUAL_SERVER, "vs-built-in"}
    assert writes(bare) == []


# --- virtual domains (V-2..V-4) -------------------------------------------------------------------


async def test_a_global_group_is_not_changed_from_a_vdom(adc: FakeFortiADC) -> None:
    """V-2, V-4: every VDOM sees a group of ``global``, but it is bound as ``global`` (WP-4i,
    ``test_fortiadc_vdom``); a profile that uses one gets no group of its own either (it may
    serve more names)."""
    adc.enable_vdoms(VDOM)
    adc.views[GLOBAL].groups["shared"] = Group({"1": member(FACTORY)})
    adc.views[VDOM].profiles[PROFILE] = "shared"
    for group, code in (("shared", DEVICE_UNSUPPORTED), (CREATED, DEVICE_INVALID_PARAMS)):
        scope = {"group": group, "member": 1, "vdom": VDOM}
        with pytest.raises(ConnectorError) as exc:
            await connector().read_binding(target(adc, scope), "cert_group")
        assert exc.value.code == code
    found = await connector().inventory(target(adc, {}))
    options = {(o.scope["vdom"], o.scope["group"]): o for o in found.scopes["cert_group"]}
    assert {vdom for vdom, group in options if group == "shared"} == {GLOBAL}
    assert options[(GLOBAL, "shared")].unsupported is None
    assert options[(GLOBAL, "shared")].used_by == (f"{VDOM}: {VIRTUAL_SERVER}",)
    assert options[(VDOM, BUILT_IN_GROUP)].unsupported == "built_in"
    assert (VDOM, CREATED) not in options
    assert writes(adc) == []


async def test_no_group_is_created_for_a_global_profile(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """WP-4g G-5: a VDOM cannot change a client SSL profile of ``global``."""
    adc.enable_vdoms(VDOM)
    adc.views[GLOBAL].profiles["shared-ssl"] = BUILT_IN_GROUP
    adc.views[VDOM].servers[VIRTUAL_SERVER] = "shared-ssl"
    created = profile_group_name("shared-ssl")
    scope = {"group": created, "member": 1, "vdom": VDOM}
    with pytest.raises(ConnectorError) as exc:
        await connector().read_binding(target(adc, scope), "cert_group")
    assert exc.value.code == DEVICE_UNSUPPORTED
    assert "client SSL profile belongs to every VDOM" in (exc.value.detail or "")
    result = await agent().run(job(versions, adc, scope=scope))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    found = await connector().inventory(target(adc, {}))
    assert created not in {o.scope["group"] for o in found.scopes["cert_group"]}
    assert writes(adc) == []


async def test_the_group_is_created_in_the_profiles_vdom(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """V-3; the same profile name in another VDOM is not touched, by the rollback neither."""
    adc.enable_vdoms(VDOM)
    adc.serve_vdom = VDOM
    adc.views[VDOM].profiles[PROFILE] = BUILT_IN_GROUP
    adc.root.profiles[PROFILE] = BUILT_IN_GROUP
    scope = {**SCOPE, "vdom": VDOM}
    faults = [Fault.POSTCHECK_MISMATCH]
    result = await agent().run(job(versions, adc, scope=scope, faults=faults))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert adc.views[VDOM].profiles[PROFILE] == BUILT_IN_GROUP
    assert CREATED not in adc.views[VDOM].groups
    result = await agent().run(job(versions, adc, scope=scope))
    assert result.outcome is Outcome.SUCCESS, result
    assert adc.views[VDOM].profiles[PROFILE] == CREATED
    assert adc.root.profiles[PROFILE] == BUILT_IN_GROUP
    assert CREATED not in adc.root.groups
    assert views_written(adc) == {VDOM}
