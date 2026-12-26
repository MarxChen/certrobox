"""FortiADC with virtual domains (M5 WP-4g): one certificate in several VDOMs and on the GUI,
against the in-process fake, which follows write probes 4 and 5 (8.0.4, 2026-12-26).

Names are unique on the whole device, and the objects of ``global`` are seen by every VDOM.
"""

from dataclasses import replace
from datetime import UTC, datetime

import pytest

from app.agent.protocol import Fault, Outcome
from app.connectors.base import DEVICE_REJECTED, ConnectorError, DeviceBinding
from app.connectors.fortiadc import (
    GROUP_DETAIL,
    NAME_MAX,
    ca_names,
    group_name,
    object_name,
    vdom_object_name,
)
from tests import test_fortiadc_connector as base
from tests.agent_fixtures import Versions
from tests.fortiadc_fake import (
    FACTORY,
    GLOBAL,
    MARKER,
    ROOT,
    FakeFortiADC,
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


def chain_of(name: str) -> tuple[set[str], set[str], set[str]]:
    return {name}, set(ca_names(name, 1)), {group_name(name)}


NOTHING: tuple[set[str], set[str], set[str]] = (set(), set(), set())


# --- names ----------------------------------------------------------------------------------------


def test_the_name_with_the_vdom(versions: Versions) -> None:
    material = replace(
        cert_material(versions.material()),
        short_name="www",
        not_after=datetime(2027, 3, 25, tzinfo=UTC),
    )
    assert vdom_object_name(material, "804-vd1") == "www-804-vd1-20270325"
    assert vdom_object_name(material, GLOBAL) == "www-global-20270325"
    # Too long: both names are cut, with an identifier, so none is shared.
    long = [
        replace(material, short_name=short)
        for short in ("wp5-aia-crx-dev-test-6e1990", "wp5-aia-crx-dev-test-6e1991")
    ]
    places = ("804-vd1", "customer-with-a-long-name-aaaaa", "customer-with-a-long-name-aaaab")
    names = [vdom_object_name(m, vdom) for m in long for vdom in places]
    assert len(set(names)) == 6
    assert names[0].startswith("wp5-aia-crx-d-804-vd1-")
    for name in names:
        assert len(name) <= NAME_MAX
        assert name.endswith("-20270325")
        assert all(len(n) <= NAME_MAX for n in (group_name(name), *ca_names(name, 12)))
    assert len({group_name(name) for name in names}) == 6


# --- one certificate in several places ------------------------------------------------------------


async def test_each_place_has_its_own_objects(
    adc: FakeFortiADC, versions: Versions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """G-2, G-3: ``root``, a VDOM and the GUI get the same certificate; taking it off one leaves
    the others as they were."""
    as_factory(monkeypatch, adc)
    adc.enable_vdoms(VDOM)
    material = cert_material(versions.material())
    first = await push(adc, versions, ROOT)
    second = await push(adc, versions, VDOM)
    assert (first, second) == (object_name(material), vdom_object_name(material, VDOM))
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
        place: chain_of(name) for place, name in names.items()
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
    assert owned(adc, ROOT) == chain_of(first)
    assert adc.member(ROOT)["local_cert"] == first


async def test_a_vdom_does_not_use_the_global_certificate(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """G-2: it is seen from the VDOM, but the GUI's removal would take it away."""
    adc.enable_vdoms(VDOM)
    material = cert_material(versions.material())
    assert (await agent().run(job(versions, adc, "management"))).outcome is Outcome.SUCCESS
    assert adc.settings["https-server-cert"] == object_name(material)
    name = await push(adc, versions, VDOM)
    assert name == vdom_object_name(material, VDOM)
    assert owned(adc, VDOM) == chain_of(name)


async def test_a_second_push_uses_what_is_there(adc: FakeFortiADC, versions: Versions) -> None:
    """Also after the plain name became free: no second copy."""
    adc.enable_vdoms(VDOM)
    first = await push(adc, versions, ROOT)
    second = await push(adc, versions, VDOM)
    adc.member(ROOT).update(member(FACTORY))
    adc.root.ca_groups.clear()
    adc.root.cas.clear()
    del adc.root.local[first]
    adc.member(VDOM).update(member(FACTORY))
    assert await push(adc, versions, VDOM) == second
    assert owned(adc, VDOM) == chain_of(second)
    assert len(adc.imported) == 2


@pytest.mark.parametrize("kind", ["local", "cas", "ca_groups"])
async def test_a_name_taken_elsewhere(adc: FakeFortiADC, versions: Versions, kind: str) -> None:
    """The certificate's own name, or one its chain would get."""
    adc.enable_vdoms(VDOM, OTHER)
    material = cert_material(versions.material())

    def take(vdom: str, name: str) -> None:
        if kind == "local":
            adc.add_local(name, versions.old, versions.old_key, vdom=vdom)
        elif kind == "cas":
            adc.views[vdom].cas[ca_names(name, 1)[0]] = versions.pki.root
        else:
            adc.views[vdom].ca_groups[group_name(name)] = {}

    take(OTHER, object_name(material))
    t = target(adc, scope_of(VDOM))
    obj = await connector().upload(t, "cert_group", material)
    name = vdom_object_name(material, VDOM)
    assert (obj.object_name, obj.details) == (name, {GROUP_DETAIL: group_name(name)})

    # G-4: the name with the VDOM is taken too: refused before anything is written.
    adc.views[VDOM].local.clear()
    adc.views[VDOM].cas.clear()
    adc.views[VDOM].ca_groups.clear()
    take(ROOT, name)
    adc.requests.clear()
    with pytest.raises(ConnectorError) as exc:
        await connector().upload(t, "cert_group", material)
    assert exc.value.code == DEVICE_REJECTED
    assert writes(adc) == []


async def test_replaced_chains_in_two_vdoms(adc: FakeFortiADC, versions: Versions) -> None:
    """The names after the chain's content do not collide either."""
    adc.enable_vdoms(VDOM)
    material = cert_material(versions.material())
    names = {ROOT: object_name(material), VDOM: vdom_object_name(material, VDOM)}
    for vdom, name in names.items():
        obj = await connector().upload(target(adc, scope_of(vdom)), "cert_group", material)
        assert obj.object_name == name
        # As if the certificate had been pushed with another intermediate then.
        adc.views[vdom].cas[ca_names(name, 1)[0]] = versions.pki.root
    groups = set()
    for vdom, name in names.items():
        obj = await connector().upload(target(adc, scope_of(vdom)), "cert_group", material)
        assert obj.object_name == name
        groups.add(obj.details[GROUP_DETAIL])
    assert len(groups) == 2
    assert groups.isdisjoint({group_name(n) for n in names.values()})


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
    assert owned(adc, GLOBAL) == chain_of(name)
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
