"""FortiADC with virtual domains (M5 WP-4g): one certificate in several VDOMs and on the GUI,
against the in-process fake, which follows write probes 4 and 5 (8.0.4, 2026-12-26).

Names are unique on the whole device, and the objects of ``global`` are seen by every VDOM.
"""

import re
from dataclasses import asdict, replace
from datetime import UTC, datetime

import pytest

from app.agent.protocol import Fault, Outcome, ScopeOptionRecord
from app.agent.runner import BINDING_VERIFIED
from app.connectors.base import (
    ADDRESSES_DETAIL,
    CLIENT_SNI_DETAIL,
    DEVICE_INVALID_PARAMS,
    DEVICE_REJECTED,
    DEVICE_UNSUPPORTED,
    FACTORY_KEY_DETAIL,
    SERVER_PROFILES_DETAIL,
    ConnectorError,
    DeviceBinding,
)
from app.connectors.fortiadc import (
    GROUP_DETAIL,
    VDOM_NAME_MAX,
    ca_names,
    content_ca_name,
    content_group_name,
    group_name,
    object_name,
    profile_group_name,
    vdom_object_name,
)
from tests import test_fortiadc_connector as base
from tests.agent_fixtures import Versions
from tests.fortiadc_fake import (
    BUILT_IN_GROUP,
    FACTORY,
    GLOBAL,
    MARKER,
    PROFILE,
    ROOT,
    VIRTUAL_SERVER,
    FakeFortiADC,
    Group,
    group_of,
    member,
)
from tests.test_fortiadc_connector import (
    agent,
    as_factory,
    cert_material,
    connector,
    job,
    pushed,
    remove_gui_job,
    remove_unused_job,
    target,
    views_asked,
    views_written,
    writes,
)

adc = base.adc
versions = base.versions

VDOM = "vd-a"
OTHER = "vd-b"


def scope_of(vdom: str) -> dict[str, str | int]:
    return {"group": group_of(vdom), "member": 1, "vdom": vdom}


async def push(adc: FakeFortiADC, versions: Versions, vdom: str) -> str:
    adc.serve_vdom = vdom
    return await pushed(adc, versions, scope_of(vdom))


def owned(adc: FakeFortiADC, vdom: str) -> tuple[set[str], set[str], set[str]]:
    """(certificates, intermediates, their groups) of a view, without the factory one."""
    view = adc.views[vdom]
    return set(view.local) - {FACTORY}, set(view.cas), set(view.ca_groups)


def chain_of(name: str, place: str) -> tuple[set[str], set[str], set[str]]:
    return {name}, set(ca_names(name, 1, place)), {group_name(name, place)}


NOTHING: tuple[set[str], set[str], set[str]] = (set(), set(), set())


# --- names ----------------------------------------------------------------------------------------


def test_the_name_with_the_vdom(versions: Versions) -> None:
    """WP-4s S-4, S-5, S-7."""
    material = replace(
        cert_material(versions.material()),
        short_name="www",
        not_after=datetime(2027, 3, 25, tzinfo=UTC),
    )
    assert vdom_object_name(material, "804-vd1") == "www_804-vd1_20270325"
    assert vdom_object_name(material, GLOBAL) == "g_www-20270325"
    # Longer than the handbook's 35 characters.
    test = replace(material, short_name="wp5-aia-crx-dev-test-6e1990")
    assert vdom_object_name(test, "804-vd1") == "wp5-aia-crx-dev-test-6e1990_804-vd1_20270325"
    # Longer than 63: only the certificate's name is cut, with an identifier, so none is shared.
    long = [
        replace(material, short_name="wp5-aia-crx-dev-test-" + "x" * 40 + end) for end in ("1", "2")
    ]
    places = ("804-vd1", "customer-with-a-long-name-aaaaa", "customer-with-a-long-name-aaaab")
    names = [vdom_object_name(m, vdom) for m in long for vdom in (*places, GLOBAL)]
    assert len(set(names)) == 8
    assert re.fullmatch(r"wp5-aia-crx-dev-test-x+-[0-9a-f]{4}_804-vd1_20270325", names[0])
    assert re.fullmatch(r"g_wp5-aia-crx-dev-test-x+-[0-9a-f]{4}-20270325", names[3])
    for name in names:
        assert len(name) <= VDOM_NAME_MAX


def test_the_groups_tell_their_place() -> None:
    """WP-4r: ``_<vdom>`` at the end in a VDOM, ``g_`` in front in ``global``; the certificate's
    own name, which tells its place too, does not repeat it."""
    # As a certificate is named now, before WP-4s, and cut for its VDOM then.
    for name, start in (
        ("www_804-vd1_20270304", "www"),
        ("www-804-vd1-20270304", "www"),
        ("wp4-crx-dev-804-vd1-8f3a-20270304", "wp4-crx-dev-8f3a"),
    ):
        assert group_name(name, "804-vd1") == f"{start}-20270304_804-vd1_chaincagrp"
        assert ca_names(name, 1, "804-vd1") == [f"{start}-20270304_804-vd1_chainca"]
    for name in ("g_www-20270304", "www-20270304"):
        assert group_name(name, GLOBAL) == "g_www-20270304_chaincagrp"
        assert ca_names(name, 2, GLOBAL) == ["g_www-20270304_chainca1", "g_www-20270304_chainca2"]
        # WP-4s S-6: a certificate in ``global``, its group in the VDOM.
        assert group_name(name, "804-vd1") == "www-20270304_804-vd1_chaincagrp"
    # Without virtual domains as before.
    assert group_name("www-20270304") == "www-20270304_chaincagrp"
    cases = [
        (f"wp4-crx-dev-test-{end}-20270304", place)
        for end in ("02dd56", "02dd57")
        for place in ("804-vd1", GLOBAL, "customer-with-a-long-name-aaaaa", "customer-wx")
    ]
    groups = [group_name(*case) for case in cases]
    assert len(set(groups)) == len(cases)
    assert groups[0] == "wp4-crx-dev-test-02dd56-20270304_804-vd1_chaincagrp"
    assert groups[1] == "g_wp4-crx-dev-test-02dd56-20270304_chaincagrp"
    # Too long: a two-digit year, then the short name is cut and gets an identifier.
    assert groups[2].endswith("-270304_customer-with-a-long-name-aaaaa_chaincagrp")
    intermediates = [ca_names(certificate, 12, place) for certificate, place in cases]
    assert len({ca for names in intermediates for ca in names}) == 12 * len(cases)
    for group, names in zip(groups, intermediates, strict=True):
        assert names[0] == group.removesuffix("grp") + "1"
        assert len(group) <= VDOM_NAME_MAX
        assert all(len(ca) <= VDOM_NAME_MAX for ca in names)


# --- one certificate in several places ------------------------------------------------------------


async def test_each_place_has_its_own_objects(
    adc: FakeFortiADC, versions: Versions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """G-2, O-8: ``root``, a VDOM and the GUI get the same certificate, each under its own name;
    taking it off one leaves the others as they were."""
    as_factory(monkeypatch, adc)
    adc.enable_vdoms(VDOM)
    material = cert_material(versions.material())
    first = await push(adc, versions, ROOT)
    second = await push(adc, versions, VDOM)
    assert (first, second) == tuple(vdom_object_name(material, v) for v in (ROOT, VDOM))
    adc.requests.clear()
    result = await agent().run(job(versions, adc, "management"))
    assert result.outcome is Outcome.SUCCESS, result
    third = adc.settings["https-server-cert"]
    assert third == vdom_object_name(material, GLOBAL)
    # Only the uploads name ``global``; the marker and the group are written without a VDOM.
    assert views_written(adc) == {GLOBAL, None}
    assert {q for m, _, q, _ in adc.requests if m == "GET" and f"vdom={GLOBAL}" in q} == set()

    names = {ROOT: first, VDOM: second, GLOBAL: third}
    assert {place: owned(adc, place) for place in names} == {
        place: chain_of(name, place) for place, name in names.items()
    }
    assert [i["vdom"] for i in adc.imported] == [ROOT, VDOM, GLOBAL]

    # The GUI's certificate goes: the other two stay.
    result = await agent().run_remove(remove_gui_job(adc, [versions.material().fingerprint]))
    assert (result.outcome, result.deleted) == (Outcome.SUCCESS, [third]), result
    assert owned(adc, GLOBAL) == NOTHING
    # Then the VDOM's.
    adc.member(VDOM).update(member(FACTORY))
    result = await agent().run_remove(
        remove_unused_job(adc, versions, [second], scope=scope_of(VDOM))
    )
    assert (result.outcome, result.deleted) == (Outcome.SUCCESS, [second]), result
    assert owned(adc, VDOM) == NOTHING
    assert owned(adc, ROOT) == chain_of(first, ROOT)
    assert adc.member(ROOT)["local_cert"] == first


async def test_a_vdom_does_not_use_the_global_certificate(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """G-2: it is seen from the VDOM, but the GUI's removal would take it away."""
    adc.enable_vdoms(VDOM)
    material = cert_material(versions.material())
    assert (await agent().run(job(versions, adc, "management"))).outcome is Outcome.SUCCESS
    assert adc.settings["https-server-cert"] == vdom_object_name(material, GLOBAL)
    name = await push(adc, versions, VDOM)
    assert name == vdom_object_name(material, VDOM)
    assert owned(adc, VDOM) == chain_of(name, VDOM)


async def test_a_second_push_uses_what_is_there(adc: FakeFortiADC, versions: Versions) -> None:
    """No second copy; nor of one from before WP-4p, whose name does not have the VDOM (O-8), or
    before WP-4s, whose name and whose intermediate's had other marks (S-8)."""
    adc.enable_vdoms(VDOM)
    name = await push(adc, versions, VDOM)
    adc.member(VDOM).update(member(FACTORY))
    assert await push(adc, versions, VDOM) == name
    assert owned(adc, VDOM) == chain_of(name, VDOM)
    assert len(adc.imported) == 1
    view = adc.views[VDOM]
    plain = object_name(cert_material(versions.material()))
    [ca], [group] = view.cas, view.ca_groups
    view.cas = {"older_vd-a_chainca": view.cas[ca]}
    view.ca_groups = {group: {"1": "older_vd-a_chainca"}}
    for older in (plain, f"{plain[:-9]}-{VDOM}{plain[-9:]}"):
        view.local = {older: view.local.popitem()[1]}
        adc.member(VDOM).update(member(FACTORY))
        assert await push(adc, versions, VDOM) == older
        assert adc.member(VDOM) == member(older, group)
        assert owned(adc, VDOM) == ({older}, {"older_vd-a_chainca"}, {group})
    assert len(adc.imported) == 1


async def test_cleanup_knows_the_names_of_before(adc: FakeFortiADC, versions: Versions) -> None:
    """S-8: a certificate, an intermediate and a group named before WP-4s are deleted. The names
    were taken from the code of then."""
    adc.enable_vdoms(VDOM)
    old = "shop-main-vd-a-20270304"
    group, ca = "shop-main-20270304_vd-a_chaincagrp", "shop-main-20270304_vd-a_chainca"
    long = "wp5-aia-crx-dev-t-vd-a-9f3a-20270304"
    long_ca = "wp5-aia-05ae-270304_vd-a_chainca"
    assert group_name(long, VDOM) == "wp5-aia-crx-dev-t-9f3a-20270304_vd-a_chaincagrp"
    view = adc.views[VDOM]
    adc.add_local(old, versions.old, versions.old_key, comments=MARKER, vdom=VDOM)
    adc.add_local(long, versions.new, versions.new_key, comments=MARKER, vdom=VDOM)
    view.cas = {ca: versions.pki.inter, long_ca: versions.pki.inter}
    view.ca_groups = {group: {"1": ca}, group_name(long, VDOM): {"1": long_ca}}
    deleted = await connector().cleanup(target(adc, scope_of(VDOM)), "cert_group", [])
    assert deleted == [old, long]
    assert owned(adc, VDOM) == NOTHING


@pytest.mark.parametrize("place", [GLOBAL, VDOM])
async def test_a_name_taken_elsewhere(adc: FakeFortiADC, versions: Versions, place: str) -> None:
    """Names are unique on the device. G-4: the certificate's own name taken in another VDOM is
    refused before anything is written; its chain is then named after its content."""
    adc.enable_vdoms(VDOM, OTHER)
    share_group(adc, OTHER)
    material = cert_material(versions.material())
    name = vdom_object_name(material, place)
    t = target(adc, SHARED_SCOPE if place == GLOBAL else scope_of(VDOM))
    adc.add_local(name, versions.old, versions.old_key, vdom=OTHER)
    adc.requests.clear()
    with pytest.raises(ConnectorError) as exc:
        await connector().upload(t, "cert_group", material)
    assert exc.value.code == DEVICE_REJECTED
    assert writes(adc) == []

    del adc.views[OTHER].local[name]
    adc.views[OTHER].cas[ca_names(name, 1, place)[0]] = versions.pki.root
    adc.views[OTHER].ca_groups[group_name(name, place)] = {}
    obj = await connector().upload(t, "cert_group", material)
    inter = versions.pki.inter
    group = content_group_name([inter], place)
    assert (obj.object_name, obj.details) == (name, {GROUP_DETAIL: group})
    assert adc.views[place].ca_groups == {group: {"1": content_ca_name(inter, place)}}


async def test_replaced_chains_in_two_vdoms(adc: FakeFortiADC, versions: Versions) -> None:
    """The names after the chain's content do not collide either."""
    adc.enable_vdoms(VDOM)
    material = cert_material(versions.material())
    names = {vdom: vdom_object_name(material, vdom) for vdom in (ROOT, VDOM)}
    for vdom, name in names.items():
        obj = await connector().upload(target(adc, scope_of(vdom)), "cert_group", material)
        assert obj.object_name == name
        # As if the certificate had been pushed with another intermediate then.
        adc.views[vdom].cas[ca_names(name, 1, vdom)[0]] = versions.pki.root
    groups = set()
    for vdom, name in names.items():
        obj = await connector().upload(target(adc, scope_of(vdom)), "cert_group", material)
        assert obj.object_name == name
        groups.add(obj.details[GROUP_DETAIL])
        assert obj.details[GROUP_DETAIL].endswith(f"_{vdom}_chaincagrp")
    assert len(groups) == 2
    assert groups.isdisjoint({group_name(n, v) for v, n in names.items()})
    # They are recognised as ours again.
    for vdom, name in names.items():
        assert await connector().cleanup(target(adc, scope_of(vdom)), "cert_group", []) == [name]
        assert groups.isdisjoint(adc.views[vdom].ca_groups)


# --- a certificate group every VDOM shares (WP-4i) ------------------------------------------------

SHARED = "shared-group"
SHARED_SCOPE: dict[str, str | int] = {"group": SHARED, "member": 1, "vdom": GLOBAL}


def share_group(adc: FakeFortiADC, *vdoms: str) -> None:
    """The virtual servers of these VDOMs use one group created in ``global``."""
    adc.views[GLOBAL].groups[SHARED] = Group({"1": member(FACTORY)})
    for vdom in vdoms:
        adc.views[vdom].profiles[PROFILE] = SHARED


async def test_a_global_group_changes_every_vdom_at_once(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """J-2, J-5: one import for all of them; pushed, then taken off. WP-4u: the device's setting
    decides, not the SSL Check."""
    adc.enable_vdoms(VDOM, OTHER)
    share_group(adc, ROOT, VDOM)
    entry = adc.member(GLOBAL, SHARED)
    faults = [Fault.POSTCHECK_MISMATCH]
    result = await agent().run(job(versions, adc, scope=SHARED_SCOPE, faults=faults))
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert result.uploaded is not None
    assert entry["local_cert"] == result.uploaded.object_name

    entry.update(member(FACTORY))
    removed = await agent().run_remove(
        remove_unused_job(adc, versions, [str(result.uploaded.object_name)], scope=SHARED_SCOPE)
    )
    assert removed.outcome is Outcome.SUCCESS, removed
    adc.requests.clear()
    adc.imported.clear()
    name = await pushed(adc, versions, SHARED_SCOPE)
    assert name == vdom_object_name(cert_material(versions.material()), GLOBAL)
    assert (entry["local_cert"], entry["intermediate_cag"]) == (name, group_name(name, GLOBAL))
    assert owned(adc, GLOBAL) == chain_of(name, GLOBAL)
    # Whichever VDOM's virtual server is asked.
    for vdom in (ROOT, VDOM):
        adc.serve_vdom = vdom
        assert adc.serving(None).fingerprint == versions.material().fingerprint
    # The VDOMs are only read, and the one with its own group stays as it was.
    assert views_written(adc) == {None, GLOBAL}
    assert [owned(adc, v) for v in (ROOT, VDOM, OTHER)] == [NOTHING] * 3
    assert adc.member(OTHER) == member(FACTORY)

    entry.update(member(FACTORY))
    result = await agent().run_remove(remove_unused_job(adc, versions, [name], scope=SHARED_SCOPE))
    assert (result.outcome, result.deleted) == (Outcome.SUCCESS, [name]), result
    assert owned(adc, GLOBAL) == NOTHING


async def test_a_global_group_is_listed_once(adc: FakeFortiADC, versions: Versions) -> None:
    """J-1, J-3, J-4: with the virtual servers of every VDOM, and where they listen."""
    adc.enable_vdoms(VDOM, OTHER)
    share_group(adc, ROOT, VDOM)
    adc.add_local("www-20260301", versions.old, versions.old_key, MARKER, vdom=GLOBAL)
    adc.member(GLOBAL, SHARED)["local_cert"] = "www-20260301"
    adc.root.listens[VIRTUAL_SERVER] = {"address": "172.16.0.63", "port": "443"}
    adc.views[VDOM].listens[VIRTUAL_SERVER] = {"address": "172.16.0.64", "port": "8443"}
    found = await connector().inventory(target(adc, {}))
    [option] = [o for o in found.scopes["cert_group"] if o.scope["group"] == SHARED]
    assert (option.scope, option.unsupported) == (SHARED_SCOPE, None)
    assert option.used_by == (f"{ROOT}: {VIRTUAL_SERVER}", f"{VDOM}: {VIRTUAL_SERVER}")
    assert option.details["profile"] == f"{ROOT}: {PROFILE}, {VDOM}: {PROFILE}"
    assert option.details[ADDRESSES_DETAIL] == "172.16.0.63:443;172.16.0.64:8443"
    # WP-4j: which of the profiles each virtual server uses.
    adc.views[VDOM].profiles["second-ssl"] = SHARED
    adc.views[VDOM].servers[VIRTUAL_SERVER] = "second-ssl"
    again = await connector().inventory(target(adc, {}))
    [option] = [o for o in again.scopes["cert_group"] if o.scope["group"] == SHARED]
    assert option.details[SERVER_PROFILES_DETAIL] == f"{PROFILE};second-ssl"
    # WP-4l: and whether that profile requires clients to send SNI.
    assert option.details[CLIENT_SNI_DETAIL] == "disable;disable"
    adc.views[VDOM].client_sni["second-ssl"] = "enable"
    # A place with every detail still fits the work protocol.
    adc.member(GLOBAL, SHARED).update(member(FACTORY))
    again = await connector().inventory(target(adc, {}))
    [option] = [o for o in again.scopes["cert_group"] if o.scope["group"] == SHARED]
    record = ScopeOptionRecord.model_validate(asdict(option))
    assert record.details[CLIENT_SNI_DETAIL] == "disable;enable"
    assert {ADDRESSES_DETAIL, SERVER_PROFILES_DETAIL, FACTORY_KEY_DETAIL} < record.details.keys()
    # Anything but the two values is not told.
    for view in (ROOT, VDOM):
        adc.views[view].client_sni = {PROFILE: "", "second-ssl": "other"}
    again = await connector().inventory(target(adc, {}))
    [option] = [o for o in again.scopes["cert_group"] if o.scope["group"] == SHARED]
    assert CLIENT_SNI_DETAIL not in option.details
    # The other VDOM's own group is listed there, as before.
    assert scope_of(OTHER) in [o.scope for o in found.scopes["cert_group"]]
    [obj] = [o for o in found.objects if o.name == "www-20260301"]
    assert obj.used_by == (f"{GLOBAL}: {SHARED} #1",)
    assert writes(adc) == []


async def test_a_global_group_and_the_gui_share_one_certificate(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """Both are in ``global``: neither cleanup takes what the other uses."""
    adc.enable_vdoms(VDOM)
    share_group(adc, VDOM)
    adc.serve_vdom = VDOM
    name = await pushed(adc, versions, SHARED_SCOPE)
    result = await agent().run(job(versions, adc, "management"))
    assert result.outcome is Outcome.SUCCESS, result
    assert adc.settings["https-server-cert"] == name
    assert len(adc.imported) == 1
    for service, scope in (("management", {}), ("cert_group", SHARED_SCOPE)):
        assert await connector().cleanup(target(adc, scope), service, []) == []
    adc.member(GLOBAL, SHARED).update(member(FACTORY))
    assert await connector().cleanup(target(adc, SHARED_SCOPE), "cert_group", []) == []
    assert owned(adc, GLOBAL) == chain_of(name, GLOBAL)


async def test_global_only_names_a_global_group(adc: FakeFortiADC, versions: Versions) -> None:
    async def refused(scope: dict[str, str | int]) -> str:
        with pytest.raises(ConnectorError) as exc:
            await connector().read_binding(target(adc, scope), "cert_group")
        return exc.value.code

    # Virtual domains are off.
    assert await refused(SHARED_SCOPE) == DEVICE_INVALID_PARAMS
    adc.enable_vdoms(VDOM)
    share_group(adc, VDOM)
    # A VDOM's own group; a global one asked for in a VDOM; the built-in one.
    assert await refused({**scope_of(VDOM), "vdom": GLOBAL}) == DEVICE_INVALID_PARAMS
    assert await refused({**SHARED_SCOPE, "vdom": VDOM}) == DEVICE_UNSUPPORTED
    assert await refused({**SHARED_SCOPE, "group": BUILT_IN_GROUP}) == DEVICE_UNSUPPORTED
    # V-3: no group is created in ``global``, also for a client SSL profile there.
    adc.views[GLOBAL].profiles["shared-ssl"] = BUILT_IN_GROUP
    created = {"group": profile_group_name("shared-ssl"), "member": 1, "vdom": GLOBAL}
    assert await refused(created) == DEVICE_INVALID_PARAMS
    assert writes(adc) == []


async def test_a_vdom_the_unit_does_not_have(adc: FakeFortiADC, versions: Versions) -> None:
    """The device lists the global objects for it, so the group would look like a global one."""
    adc.enable_vdoms(VDOM)
    share_group(adc, VDOM)
    typo = VDOM[1:]
    for scope in ({**SHARED_SCOPE, "vdom": typo}, {**scope_of(VDOM), "vdom": typo}):
        with pytest.raises(ConnectorError) as exc:
            await connector().read_binding(target(adc, scope), "cert_group")
        assert exc.value.code == DEVICE_INVALID_PARAMS
        assert f"VDOM {typo!r} not found" in str(exc.value.detail)
    assert writes(adc) == []


# --- the GUI's certificate with virtual domains ---------------------------------------------------


async def test_management_with_vdoms(adc: FakeFortiADC, versions: Versions) -> None:
    """G-1: rolled back, then pushed; only the view without a VDOM is used."""
    adc.enable_vdoms(VDOM)
    faults = [Fault.POSTCHECK_MISMATCH]
    result = await agent().run(job(versions, adc, "management", faults=faults))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert adc.gui is adc.factory
    result = await agent().run(job(versions, adc, "management"))
    assert result.outcome is Outcome.SUCCESS, result
    name = adc.settings["https-server-cert"]
    assert owned(adc, GLOBAL) == chain_of(name, GLOBAL)
    assert (owned(adc, ROOT), owned(adc, VDOM)) == (NOTHING, NOTHING)
    # The VDOMs are only read, for the names they use.
    assert views_asked(adc) == {None, GLOBAL, ROOT, VDOM}
    assert views_written(adc) == {None, GLOBAL}


async def test_global_cleanup_keeps_what_a_vdom_uses(adc: FakeFortiADC, versions: Versions) -> None:
    """G-6: not left to the device's refusal."""
    adc.enable_vdoms(VDOM)
    for name in ("www-20260301", "www-20260401"):
        adc.add_local(name, versions.old, versions.old_key, MARKER, vdom=GLOBAL)
    adc.member(VDOM)["local_cert"] = "www-20260301"
    deleted = await connector().cleanup(target(adc, {}), "management", [])
    assert deleted == ["www-20260401"]
    assert [q for m, _, q, _ in adc.requests if m == "DELETE"] == ["mkey=www-20260401"]


@pytest.mark.parametrize("place", [VDOM, GLOBAL])
async def test_cleanup_knows_the_names_before_wp4r(
    adc: FakeFortiADC, versions: Versions, place: str
) -> None:
    """The chain of a deleted certificate goes too when its group does not tell the place."""
    adc.enable_vdoms(VDOM)
    share_group(adc, VDOM)
    view = adc.views[place]
    adc.add_local("www-20260301", versions.old, versions.old_key, MARKER, vdom=place)
    view.cas["www-20260301_chainca"] = versions.pki.inter
    view.ca_groups["www-20260301_chaincagrp"] = {"1": "www-20260301_chainca"}
    scope = SHARED_SCOPE if place == GLOBAL else scope_of(VDOM)
    assert await connector().cleanup(target(adc, scope), "cert_group", []) == ["www-20260301"]
    assert owned(adc, place) == NOTHING


async def test_a_vdoms_cleanup_leaves_the_global_objects(
    adc: FakeFortiADC, versions: Versions
) -> None:
    adc.enable_vdoms(VDOM)
    adc.add_local("www-20260301", versions.old, versions.old_key, MARKER, vdom=GLOBAL)
    adc.add_local("www-vd-a-20260301", versions.old, versions.old_key, MARKER, vdom=VDOM)
    adc.views[GLOBAL].ca_groups["crx-0123456789abcdef_chaincagrp"] = {}
    keep = [DeviceBinding(service="cert_group", object_name=FACTORY, details={GROUP_DETAIL: ""})]
    deleted = await connector().cleanup(target(adc, scope_of(VDOM)), "cert_group", keep)
    assert deleted == ["www-vd-a-20260301"]
    assert len(writes(adc)) == 1
