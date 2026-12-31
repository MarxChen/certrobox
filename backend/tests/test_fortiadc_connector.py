"""FortiADC Connector (M5 WP-4) against the in-process fake (``tests.fortiadc_fake``).

The four scenarios of ``.claude/rules/connectors.md`` (success, rolled back, rollback failed,
unreachable before the push) run through the real agent for both services (``cert_group``,
``management``); so do the pins (the token is sent only to a pinned certificate), the scopes,
the removals and the inventory. The token and the one-time key password never show up in
results, errors or details.
"""

import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest

from app.agent.confirm import CheckTools
from app.agent.policy import AgentPolicy
from app.agent.protocol import (
    BindingRecord,
    DiscoverJobMessage,
    DiscoverPayload,
    Fault,
    JobMessage,
    Material,
    Outcome,
    PostcheckPlan,
    PushPayload,
    RemoveJobMessage,
    RemovePayload,
    ResultMessage,
    ScopeOptionRecord,
    Step,
    TargetSpec,
)
from app.agent.runner import (
    BINDING_VERIFIED,
    CONFIRM_NOT_COMPARED,
    CONFIRM_OTHER_ADDRESS,
    CONFIRM_WRONG_ADDRESS,
    REMOVE_KEPT_FOR_OTHERS,
    REMOVE_NOT_OURS,
    REMOVE_PREVIOUS_GONE,
    REMOVE_SCOPE_GONE,
    REMOVE_STILL_BOUND,
    REMOVE_STILL_USED,
    Agent,
    AgentDeps,
)
from app.agent.secrets import Secret
from app.connectors import fortiadc
from app.connectors.base import (
    ADDRESSES_CUT,
    ADDRESSES_DETAIL,
    CLIENT_SNI_DETAIL,
    DEFAULT_FINGERPRINT_DETAIL,
    DEVICE_API_ERROR,
    DEVICE_AUTH_FAILED,
    DEVICE_INVALID_PARAMS,
    DEVICE_REJECTED,
    DEVICE_TIMEOUT,
    DEVICE_TRUST_FAILED,
    DEVICE_UNREACHABLE,
    DEVICE_UNSUPPORTED,
    FACTORY_KEY_DETAIL,
    PUBLIC_KEY_DETAIL,
    SEGMENTS_MAX,
    SERVES_DETAIL,
    SERVES_LISTED,
    USED_BY_MAX,
    CertMaterial,
    ConnectorError,
    ConnectorRegistry,
    DeviceBinding,
    TargetInfo,
)
from app.connectors.devices import (
    DefinitionError,
    credential_bytes,
    credential_public,
    default_connectors,
    default_devices,
    validate_params,
    validate_scope,
)
from app.connectors.fortiadc import (
    DEFINITION,
    FACTORY_CERT,
    GROUP_DETAIL,
    GUI_SETTING,
    MARKER,
    NAME_MAX,
    FortiADCConnector,
    ca_names,
    content_ca_name,
    content_group_name,
    group_name,
    object_name,
)
from tests.agent_fixtures import Versions, allow_all, identity, no_sleep, resolve_local
from tests.fortiadc_fake import (
    BUILT_IN_GROUP,
    FACTORY,
    GLOBAL,
    GROUP,
    HOST,
    PROFILE,
    ROOT,
    SERVICE_HOST,
    TOKEN,
    VIRTUAL_SERVER,
    FakeFortiADC,
    Group,
    credential_json,
    group_of,
    member,
    spki,
)

Scope = Mapping[str, str | int]
SCOPE: dict[str, str | int] = {"group": GROUP, "member": 1, "vdom": ROOT}
MEMBERS = "system_certificate_local_cert_group_child_group_member"


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def adc(tmp_path: Path) -> AsyncIterator[FakeFortiADC]:
    fake = FakeFortiADC(tmp_path)
    async with fake.serve():
        yield fake


def connector(gui_wait: float = 5.0) -> FortiADCConnector:
    return FortiADCConnector(
        connect_timeout=2.0, timeout=5.0, gui_settle=0, gui_poll=0.01, gui_wait=gui_wait
    )


def target(
    adc: FakeFortiADC,
    scope: Scope | None = None,
    *,
    pins: Sequence[str] | None = None,
    credential: str | None = None,
    port: int | None = None,
) -> TargetInfo:
    return TargetInfo(
        kind="fortiadc",
        host=HOST,
        port=port or adc.port,
        address="127.0.0.1",
        params={},
        credential=Secret(credential or credential_json()),
        tls_pins=tuple(pins if pins is not None else (adc.management.fingerprint,)),
        scope=dict(SCOPE if scope is None else scope),
    )


def cert_material(m: Material) -> CertMaterial:
    return CertMaterial(
        leaf_pem=m.leaf_pem,
        chain_pem=tuple(m.chain_pem),
        key=m.key,
        fingerprint=m.fingerprint,
        short_name=m.short_name,
        not_after=m.not_after,
    )


def agent() -> Agent:
    policy = AgentPolicy(blocked=allow_all, fault_injection=True)
    return Agent(
        AgentDeps(
            connectors=ConnectorRegistry([connector()]),
            policy=policy,
            resolver=resolve_local,
            connect_timeout=2.0,
            check_tools=CheckTools(policy, resolve_local, 2.0, sleep=no_sleep),
        )
    )


def spec(
    adc: FakeFortiADC,
    scope: Scope,
    *,
    port: int | None = None,
    pins: Sequence[str] | None = None,
) -> TargetSpec:
    return TargetSpec(
        kind="fortiadc",
        host=HOST,
        port=port or adc.port,
        ip="127.0.0.1",
        params={},
        credential=Secret(credential_json()),
        tls_pins=list(pins if pins is not None else [adc.management.fingerprint]),
        scope=dict(scope),
    )


def job(
    versions: Versions,
    adc: FakeFortiADC,
    service: str = "cert_group",
    *,
    faults: Sequence[Fault] = (),
    port: int | None = None,
    scope: Scope | None = None,
) -> JobMessage:
    now = datetime.now(UTC)
    material = versions.material()
    management = service == "management"
    # As the worker does for the management service: the pins plus the new fingerprint.
    pins = [adc.management.fingerprint] + ([material.fingerprint] if management else [])
    return JobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-fortiadc",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        push=PushPayload(
            target=spec(
                adc,
                {} if management else SCOPE if scope is None else scope,
                port=port,
                pins=pins,
            ),
            service=service,
            confirm=f"{HOST}@127.0.0.1:{port or adc.port}" if management else adc.confirm(),
            material=material,
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
            faults=list(faults),
        ),
    )


def remove_gui_job(adc: FakeFortiADC, fingerprints: Sequence[str]) -> RemoveJobMessage:
    now = datetime.now(UTC)
    return RemoveJobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-fortiadc-remove",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=spec(adc, {}),
            service="management",
            confirm=f"{HOST}@127.0.0.1:{adc.port}",
            fingerprints=list(fingerprints),
            default=BindingRecord(service="management", object_name=FACTORY_CERT),
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
        ),
    )


def remove_unused_job(
    adc: FakeFortiADC,
    versions: Versions,
    objects: Sequence[str],
    *,
    scope: Scope = SCOPE,
    also_keep: Sequence[str] = (),
    before: BindingRecord | None = None,
    confirm: str | None = None,
) -> RemoveJobMessage:
    now = datetime.now(UTC)
    return RemoveJobMessage(
        job_id=uuid.uuid4(),
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=spec(adc, scope),
            service="cert_group",
            confirm=confirm,
            fingerprints=[versions.material().fingerprint],
            default=before,
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
            objects=list(objects),
            also_keep=[BindingRecord(service="cert_group", object_name=n) for n in also_keep],
        ),
    )


def no_secrets(result: ResultMessage) -> None:
    assert TOKEN not in result.model_dump_json()


def install_old(adc: FakeFortiADC, versions: Versions, *, vdom: str = ROOT) -> str:
    """The member already uses a certificate imported by hand, with its CA group."""
    view = adc.views[vdom]
    adc.add_local("www-old", versions.old, versions.old_key, vdom=vdom)
    view.cas["by-hand"] = versions.pki.inter
    view.ca_groups["old-group"] = {"1": "by-hand"}
    adc.member(vdom).update({"local_cert": "www-old", "intermediate_cag": "old-group"})
    return "www-old"


def writes(adc: FakeFortiADC) -> list[tuple[str, str]]:
    return [(m, p.removeprefix("/api/")) for m, p, _, _ in adc.requests if m != "GET"]


def views_asked(adc: FakeFortiADC) -> set[str | None]:
    """The ``vdom=`` of every request that names a certificate or a group."""
    return {
        query.split("vdom=")[1].split("&")[0] if "vdom=" in query else None
        for _, path, query, _ in adc.requests
        if "certificate" in path
    }


def views_written(adc: FakeFortiADC) -> set[str | None]:
    """The ``vdom=`` of every request that changes something but the GUI's setting."""
    return {
        query.split("vdom=")[1].split("&")[0] if "vdom=" in query else None
        for method, path, query, _ in adc.requests
        if method != "GET" and not path.endswith("system_global")
    }


# --- registration and formats ---------------------------------------------------------------


def test_registered_with_its_definition() -> None:
    assert default_devices().get("fortiadc") is DEFINITION
    assert default_connectors().get("fortiadc") is not None
    assert DEFINITION.default_port == 443
    assert DEFINITION.services == ("management", "cert_group", "server_ssl", "dns_tls")
    assert DEFINITION.management_service == "management"
    # F-7: the GUI certificate is taken off by binding the factory one again; a member's
    # certificate is deleted only when nothing uses it.
    assert DEFINITION.factory_objects == {"management": FACTORY_CERT}
    assert DEFINITION.remove_when_unused == ("cert_group", "server_ssl", "dns_tls")
    assert DEFINITION.inventory
    assert not DEFINITION.rollback_by_reupload
    assert set(DEFINITION.scopes) == {"cert_group", "server_ssl", "dns_tls"}


def test_params_credential_and_scope() -> None:
    assert validate_params(DEFINITION, {}) == {}
    plain = credential_bytes(DEFINITION, {"api_token": TOKEN})
    assert bytes(plain) == credential_json().replace(" ", "").encode()
    # Nothing of the credential is public.
    assert credential_public(DEFINITION, {"api_token": TOKEN}) == {}
    for bad in (
        {},
        {"api_token": ""},
        {"api_token": f"{TOKEN}\r\nInjected: 1"},
        {"api_token": "has a space"},
        {"api_token": TOKEN, "username": "x"},
    ):
        with pytest.raises(DefinitionError) as exc:
            credential_bytes(DEFINITION, bad)
        assert TOKEN not in str(exc.value.fields)

    assert validate_scope(DEFINITION, "cert_group", SCOPE) == SCOPE
    # F-5: no VDOM is ``root``, so one place never has two bindings.
    for vdom in ({}, {"vdom": ""}, {"vdom": " root "}):
        assert validate_scope(DEFINITION, "cert_group", {"group": GROUP, "member": 1, **vdom}) == (
            SCOPE
        )
    # WP-4i: a group every VDOM shares.
    shared = {**SCOPE, "vdom": GLOBAL}
    assert validate_scope(DEFINITION, "cert_group", shared) == shared
    for bad_scope in (
        {},
        {"group": GROUP},
        {"group": 'a"b', "member": 1},
        {"group": GROUP, "member": 0},
        {"group": GROUP, "member": 1, "vdom": "a b"},
        {"group": GROUP, "member": 1, "profile": "x"},
    ):
        with pytest.raises(DefinitionError):
            validate_scope(DEFINITION, "cert_group", bad_scope)


def test_names_fit_the_device(versions: Versions) -> None:
    m = cert_material(versions.material())
    assert object_name(m) == m.object_name()
    long = CertMaterial(
        leaf_pem=m.leaf_pem,
        chain_pem=m.chain_pem,
        key=m.key,
        fingerprint=m.fingerprint,
        short_name="star.very-long-department-name.example.com.tw",
        not_after=m.not_after,
    )
    assert len(object_name(long)) <= NAME_MAX
    assert object_name(long).endswith(f"-{m.not_after:%Y%m%d}")
    # The content's names, used when the certificate's are taken.
    inter, root = versions.pki.inter, versions.pki.root
    assert len(content_ca_name(inter)) == NAME_MAX
    groups = {content_group_name(c) for c in ([inter], [root], [inter, root])}
    assert len(groups) == 3
    assert all(len(g) <= NAME_MAX and g.endswith("_chaincagrp") for g in groups)


def test_the_chain_is_named_after_the_certificate() -> None:
    """WP-4d N-1, N-2: as it is, with a two-digit year, or cut with an identifier."""
    for name, group, cas in (
        ("www-20270110", "www-20270110_chaincagrp", ["www-20270110_chainca"]),
        (
            "crx-renewal-certs-20270110",
            "crx-renewal-certs-270110_chaincagrp",
            ["crx-renewal-certs-270110_chainca1", "crx-renewal-certs-270110_chainca2"],
        ),
    ):
        assert group_name(name) == group
        assert ca_names(name, len(cas)) == cas
    # Alike up to where they are cut, and expiring on the same day.
    long = ["wp5-aia-crx-dev-test-6e199-20270203", "wp5-aia-crx-dev-test-e9dda-20270203"]
    assert len({group_name(n) for n in long}) == 2
    for name in long:
        assert group_name(name).startswith("wp5-aia-crx")
        assert group_name(name).endswith("-270203_chaincagrp")
        assert len(group_name(name)) <= NAME_MAX
        assert all(len(ca) <= NAME_MAX for ca in ca_names(name, 12))


# --- read_binding ---------------------------------------------------------------------------


async def test_read_binding(adc: FakeFortiADC, versions: Versions) -> None:
    c = connector()
    install_old(adc, versions)
    # The device reports no SHA-256, but values that identify the certificate (M5 WP-4t, T-14).
    assert await c.read_binding(target(adc), "cert_group") == DeviceBinding(
        service="cert_group",
        object_name="www-old",
        fingerprint=None,
        details={
            GROUP_DETAIL: "old-group",
            SERVES_DETAIL: SERVES_LISTED,
            **identity(versions.old),
        },
    )
    assert await c.services(target(adc)) == list(DEFINITION.services)
    assert all(authorized for _, _, _, authorized in adc.requests)
    # Without virtual domains no request names one, as probed in the lab.
    assert views_asked(adc) == {None}


async def test_scope_must_exist(adc: FakeFortiADC) -> None:
    c = connector()
    for scope in (
        {**SCOPE, "group": "missing"},
        {**SCOPE, "member": 2},
        # Virtual domains are off: only ``root`` exists.
        {**SCOPE, "vdom": "vd-a"},
        {},
    ):
        with pytest.raises(ConnectorError) as exc:
            await c.read_binding(target(adc, scope), "cert_group")
        assert exc.value.code == DEVICE_INVALID_PARAMS, scope
    with pytest.raises(ConnectorError) as exc:
        await c.read_binding(target(adc), "server_policy")
    assert exc.value.code == DEVICE_UNSUPPORTED


async def test_unsupported_members_are_left_alone(adc: FakeFortiADC, versions: Versions) -> None:
    """F-3, F-4: built-in groups, a second certificate and OCSP stapling."""
    c = connector()
    new = cert_material(versions.material())
    with pytest.raises(ConnectorError) as exc:
        await c.upload(target(adc, {**SCOPE, "group": BUILT_IN_GROUP}), "cert_group", new)
    assert exc.value.code == DEVICE_UNSUPPORTED
    assert "built in" in (exc.value.detail or "")
    for field, reason in (
        ("extra_local_cert", "second certificate"),
        ("OCSP_stapling", "OCSP"),
        ("extra_OCSP_stapling", "OCSP"),
    ):
        adc.member()[field] = "something"
        for call in (
            c.read_binding(target(adc), "cert_group"),
            c.upload(target(adc), "cert_group", new),
        ):
            with pytest.raises(ConnectorError) as exc:
                await call
            assert exc.value.code == DEVICE_UNSUPPORTED, field
            assert reason in (exc.value.detail or "")
        adc.member()[field] = ""
    assert writes(adc) == []


# --- upload, bind, rollback -------------------------------------------------------------------


async def test_upload_imports_marks_groups_and_binds(adc: FakeFortiADC, versions: Versions) -> None:
    c = connector()
    install_old(adc, versions)
    new = cert_material(versions.material())
    t = target(adc)
    obj = await c.upload(t, "cert_group", new)
    name = new.object_name()
    inter = versions.pki.inter
    group = group_name(name)
    [ca] = ca_names(name, 1)
    assert (obj.object_name, obj.details) == (name, {GROUP_DETAIL: group})
    assert adc.root.local[name].fingerprint == new.fingerprint
    # F-9: the marker says it is ours.
    assert adc.root.local[name].comments == MARKER
    # The key travels encrypted with a one-time password; the upload names the VDOM.
    assert adc.imported == [{"name": name, "vdom": ROOT, "encrypted": True}]
    # F-10: the intermediate (not the self-signed root) in the certificate's group.
    assert adc.root.cas == {"by-hand": inter, ca: inter}
    assert adc.root.ca_groups[group] == {"1": ca}
    # Nothing is bound yet.
    assert adc.member()["local_cert"] == "www-old"

    adc.requests.clear()
    await c.bind(t, "cert_group", obj)
    assert adc.member() == {**member(name, group)}
    # Both in one request (F-10): clients never see the new certificate with the old chain.
    assert writes(adc) == [("PUT", MEMBERS)]

    await c.rollback(
        t,
        "cert_group",
        DeviceBinding("cert_group", "www-old", None, {GROUP_DETAIL: "old-group"}),
    )
    assert adc.member() == member("www-old", "old-group")
    with pytest.raises(ConnectorError) as exc:
        await c.rollback(t, "cert_group", DeviceBinding("cert_group", None, None, {}))
    assert exc.value.code == DEVICE_UNSUPPORTED


async def test_a_certificate_without_a_chain_gets_no_group(
    adc: FakeFortiADC, versions: Versions
) -> None:
    c = connector()
    material = versions.material().model_copy(update={"chain_pem": []})
    obj = await c.upload(target(adc), "cert_group", cert_material(material))
    assert obj.details == {GROUP_DETAIL: ""}
    assert (adc.root.cas, adc.root.ca_groups) == ({}, {})
    await c.bind(target(adc), "cert_group", obj)
    assert adc.member() == member(obj.object_name)


async def test_each_certificate_has_its_own_chain(adc: FakeFortiADC, versions: Versions) -> None:
    """WP-4d N-3: the same intermediate twice, each named after its certificate."""
    c = connector()
    new = cert_material(versions.material())
    # Created by an upload that was cut off: the group is empty.
    adc.root.ca_groups[group_name(new.object_name())] = {}
    first = await c.upload(target(adc), "cert_group", new)
    # Again: nothing is added.
    assert await c.upload(target(adc), "cert_group", new) == first
    second = await c.upload(
        target(adc), "cert_group", cert_material(versions.material(cert=versions.old))
    )
    names = [str(o.object_name) for o in (first, second)]
    assert [o.details[GROUP_DETAIL] for o in (first, second)] == [group_name(n) for n in names]
    cas = [ca_names(n, 1)[0] for n in names]
    assert adc.root.ca_groups == {
        group_name(n): {"1": ca} for n, ca in zip(names, cas, strict=True)
    }
    assert adc.root.cas == dict.fromkeys(cas, versions.pki.inter)


async def test_taken_chain_names_are_left_alone(adc: FakeFortiADC, versions: Versions) -> None:
    """WP-4d N-4: the chain was replaced since, or someone made an object of that name."""
    c, inter, root = connector(), versions.pki.inter, versions.pki.root
    new = cert_material(versions.material())
    name = new.object_name()
    [ca] = ca_names(name, 1)
    group = group_name(name)
    fallback = {content_group_name([inter]): {"1": content_ca_name(inter)}}
    # The intermediate's name stands for another certificate.
    adc.root.cas[ca] = root
    adc.root.ca_groups[group] = {"1": ca}
    obj = await c.upload(target(adc), "cert_group", new)
    assert obj.details == {GROUP_DETAIL: content_group_name([inter])}
    assert adc.root.cas == {ca: root, content_ca_name(inter): inter}
    assert adc.root.ca_groups == {group: {"1": ca}, **fallback}
    # The group holds something else.
    adc.root.cas = {"by-hand": root}
    adc.root.ca_groups = {group: {"1": "by-hand"}}
    obj = await c.upload(target(adc), "cert_group", new)
    assert obj.details == {GROUP_DETAIL: content_group_name([inter])}
    assert adc.root.ca_groups[group] == {"1": "by-hand"}
    # Cleaning up the certificate leaves that group alone too.
    assert await c.cleanup(target(adc), "cert_group", []) == [name]
    assert adc.root.ca_groups == {group: {"1": "by-hand"}}
    assert "by-hand" in adc.root.cas


async def test_same_name_is_reused_only_when_ours_and_identical(
    adc: FakeFortiADC, versions: Versions
) -> None:
    c = connector()
    new = cert_material(versions.material())
    name = new.object_name()
    first = await c.upload(target(adc), "cert_group", new)
    assert await c.upload(target(adc), "cert_group", new) == first
    assert len(adc.imported) == 1
    for leaf, key, comments in (
        # The same certificate imported by hand, then another one marked as ours.
        (versions.new, versions.new_key, ""),
        (versions.other, versions.other_key, MARKER),
    ):
        adc.add_local(name, leaf, key, comments)
        with pytest.raises(ConnectorError) as exc:
            await c.upload(target(adc), "cert_group", new)
        assert exc.value.code == DEVICE_REJECTED
        assert adc.root.local[name].leaf == leaf
    # Both names of the intermediate standing for another certificate are refused too.
    del adc.root.local[name]
    adc.root.cas[ca_names(name, 1)[0]] = versions.pki.root
    adc.root.cas[content_ca_name(versions.pki.inter)] = versions.pki.root
    with pytest.raises(ConnectorError) as exc:
        await c.upload(target(adc), "cert_group", new)
    assert exc.value.code == DEVICE_REJECTED


async def test_a_certificate_without_its_marker_is_not_left_behind(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """An unmarked object would block every later push of this certificate."""
    c = connector()
    new = cert_material(versions.material())
    adc.refuse[("PUT", "system_certificate_local")] = -37
    with pytest.raises(ConnectorError) as exc:
        await c.upload(target(adc), "cert_group", new)
    assert exc.value.code == DEVICE_REJECTED
    assert exc.value.detail == "permission denied: PUT system_certificate_local"
    assert new.object_name() not in adc.root.local
    adc.refuse.clear()
    await c.upload(target(adc), "cert_group", new)


async def test_bind_answers_are_checked_on_the_device(
    adc: FakeFortiADC, versions: Versions
) -> None:
    c = connector()
    obj = await c.upload(target(adc), "cert_group", cert_material(versions.material()))
    adc.bind_noop = True
    with pytest.raises(ConnectorError) as exc:
        await c.bind(target(adc), "cert_group", obj)
    assert exc.value.code == DEVICE_API_ERROR
    # The answer is lost, but the member reads as changed.
    adc.bind_noop, adc.drop_on_bind = False, True
    await c.bind(target(adc), "cert_group", obj)
    assert adc.member()["local_cert"] == obj.object_name


async def test_cleanup_deletes_only_its_own_unused_objects(
    adc: FakeFortiADC, versions: Versions
) -> None:
    c = connector()
    install_old(adc, versions)
    adc.add_local("manual", versions.other, versions.other_key)
    adc.add_local("www-a-20260101", versions.old, versions.old_key, MARKER)
    adc.add_local("www-used-20260301", versions.old, versions.old_key, MARKER)
    adc.root.groups["other"] = Group({"1": member("www-used-20260301")})
    # The deleted certificate's own chain, and the one of a certificate that stays.
    adc.root.cas.update({"www-a-20260101_chainca": versions.pki.inter})
    adc.root.ca_groups["www-a-20260101_chaincagrp"] = {"1": "www-a-20260101_chainca"}
    adc.root.ca_groups["www-used-20260301_chaincagrp"] = {"1": "by-hand"}
    # An earlier chain of ours (before WP-4d), and one more a group made by hand still holds.
    old_chain = content_group_name([versions.pki.root])
    adc.root.cas.update({"crx-ca-gone": versions.pki.root, "crx-ca-shared": versions.pki.root})
    adc.root.ca_groups[old_chain] = {"1": "crx-ca-gone", "2": "crx-ca-shared"}
    adc.root.ca_groups["by-hand"] = {"1": "crx-ca-shared"}
    t = target(adc)
    obj = await c.upload(t, "cert_group", cert_material(versions.material()))
    await c.bind(t, "cert_group", obj)
    keep = [DeviceBinding("cert_group", obj.object_name, None, obj.details)]
    assert await c.cleanup(t, "cert_group", keep) == ["www-a-20260101"]
    assert set(adc.root.local) == {"www-old", "manual", "www-used-20260301", obj.object_name}
    chain = obj.details[GROUP_DETAIL]
    kept = {"old-group", "by-hand", "www-used-20260301_chaincagrp", chain}
    assert set(adc.root.ca_groups) == kept
    [ca] = ca_names(str(obj.object_name), 1)
    assert set(adc.root.cas) == {"by-hand", "crx-ca-shared", ca}


async def test_cleanup_keeps_the_group_a_rollback_needs(
    adc: FakeFortiADC, versions: Versions
) -> None:
    c = connector()
    t = target(adc)
    previous = await c.upload(t, "cert_group", cert_material(versions.material()))
    adc.add_local("www-a-20260101", versions.old, versions.old_key, MARKER)
    chain = previous.details[GROUP_DETAIL]
    # Kept but not bound: with its group recorded, and without (an older record).
    for details in ({GROUP_DETAIL: chain}, {}):
        keep = [DeviceBinding("cert_group", previous.object_name, None, details)]
        assert await c.cleanup(t, "cert_group", keep) == ["www-a-20260101"]
        assert previous.object_name in adc.root.local
        assert chain in adc.root.ca_groups
        adc.add_local("www-a-20260101", versions.old, versions.old_key, MARKER)


# --- pins and errors ----------------------------------------------------------------------------


async def test_pins_are_checked_before_the_token_is_sent(adc: FakeFortiADC) -> None:
    c = connector()
    for pins in (("ab" * 32,), ()):
        with pytest.raises(ConnectorError) as exc:
            await c.read_binding(target(adc, pins=pins), "cert_group")
        assert exc.value.code == DEVICE_TRUST_FAILED
    assert adc.requests == []


async def test_errors(adc: FakeFortiADC) -> None:
    c = connector()
    wrong = "wrong" * 4
    for t, code in (
        (target(adc, credential=credential_json(wrong)), DEVICE_AUTH_FAILED),
        (target(adc, credential="not json"), DEVICE_AUTH_FAILED),
        (target(adc, credential="{}"), DEVICE_AUTH_FAILED),
        (target(adc, port=1), DEVICE_UNREACHABLE),
    ):
        with pytest.raises(ConnectorError) as exc:
            await c.read_binding(t, "cert_group")
        assert exc.value.code == code
        for text in (str(exc.value), exc.value.detail or ""):
            assert TOKEN not in text
            assert wrong not in text


async def test_http_200_with_a_negative_payload_is_an_error(
    adc: FakeFortiADC, versions: Versions
) -> None:
    c = connector()
    new = cert_material(versions.material())
    for path, code, detail in (
        ("upload/certificate_intmed_ca", -4450, "error -4450"),
        ("upload/certificate_local", -15, "an object with this name already exists"),
    ):
        adc.refuse = {("POST", path): code}
        with pytest.raises(ConnectorError) as exc:
            await c.upload(target(adc), "cert_group", new)
        assert (exc.value.code, exc.value.detail) == (DEVICE_REJECTED, f"{detail}: POST {path}")
    adc.refuse = {("GET", "system_certificate_local_cert_group"): -37}
    with pytest.raises(ConnectorError) as exc:
        await c.read_binding(target(adc), "cert_group")
    assert exc.value.code == DEVICE_REJECTED


# --- through the agent: the four scenarios --------------------------------------------------------


async def test_success(adc: FakeFortiADC, versions: Versions) -> None:
    install_old(adc, versions)
    result = await agent().run(job(versions, adc))
    assert result.outcome is Outcome.SUCCESS, result
    assert adc.serving(SERVICE_HOST).fingerprint == versions.material().fingerprint
    assert result.previous is not None
    assert result.previous.object_name == "www-old"
    assert result.previous.details == {
        GROUP_DETAIL: "old-group",
        SERVES_DETAIL: SERVES_LISTED,
        **identity(versions.old),
    }
    assert result.current is not None
    assert result.current.details.items() >= identity(versions.new).items()
    no_secrets(result)


async def test_rolled_back(adc: FakeFortiADC, versions: Versions) -> None:
    install_old(adc, versions)
    result = await agent().run(job(versions, adc, faults=[Fault.POSTCHECK_MISMATCH]))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert adc.member() == member("www-old", "old-group")
    no_secrets(result)


async def test_rollback_failed(adc: FakeFortiADC, versions: Versions) -> None:
    install_old(adc, versions)
    result = await agent().run(
        job(versions, adc, faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK])
    )
    assert result.outcome is Outcome.ROLLBACK_FAILED, result
    no_secrets(result)


@pytest.mark.parametrize("service", ["cert_group", "management"])
async def test_unreachable_before_the_push(
    adc: FakeFortiADC, versions: Versions, service: str
) -> None:
    result = await agent().run(job(versions, adc, service, port=1))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert adc.requests == []


async def test_only_the_named_member_changes(adc: FakeFortiADC, versions: Versions) -> None:
    """A group with several certificates (SNI): the push changes one member."""
    install_old(adc, versions)
    adc.add_local("other", versions.other, versions.other_key)
    adc.root.groups[GROUP].members["2"] = member("other", default=False)
    result = await agent().run(job(versions, adc))
    assert result.outcome is Outcome.SUCCESS, result
    assert adc.member(number="2") == member("other", default=False)


# --- HA: only a standalone unit or the primary takes changes (F-8) --------------------------------


@pytest.mark.parametrize("state", ["Standalone", "Primary", "Master"])
async def test_standalone_or_ha_primary_is_written(
    adc: FakeFortiADC, versions: Versions, state: str
) -> None:
    adc.ha_state = state
    result = await agent().run(job(versions, adc))
    assert result.outcome is Outcome.SUCCESS, result


@pytest.mark.parametrize("state", ["Secondary", "Backup", "Slave", ""])
@pytest.mark.parametrize("service", ["cert_group", "management"])
async def test_ha_secondary_is_refused_before_any_change(
    adc: FakeFortiADC, versions: Versions, service: str, state: str
) -> None:
    adc.ha_state = state
    result = await agent().run(job(versions, adc, service))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_REJECTED), result
    assert writes(adc) == []
    with pytest.raises(ConnectorError) as exc:
        await connector().inventory(target(adc))
    assert "HA primary" in (exc.value.detail or "")


# --- the administrative GUI certificate -----------------------------------------------------------


def as_factory(monkeypatch: pytest.MonkeyPatch, adc: FakeFortiADC) -> None:
    """The fake's own ``Factory`` stands for the one every FortiADC has."""
    monkeypatch.setattr(fortiadc, "FACTORY_SPKI", spki(adc.factory.leaf))
    monkeypatch.setattr(fortiadc, "FACTORY_SHA256", adc.factory.fingerprint)


def install_old_gui(adc: FakeFortiADC, versions: Versions) -> str:
    """The GUI already uses a certificate imported by hand."""
    adc.add_local("gui-old", versions.old, versions.old_key)
    adc.bind_gui("gui-old")
    return "gui-old"


async def test_management_read_binding(
    adc: FakeFortiADC, versions: Versions, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = connector()
    # The API presents the GUI certificate: its fingerprint comes from the pinned connection.
    factory = adc.factory.fingerprint
    assert await c.read_binding(target(adc, {}), "management") == DeviceBinding(
        service="management",
        object_name=FACTORY_CERT,
        fingerprint=factory,
        details={DEFAULT_FINGERPRINT_DETAIL: factory, GROUP_DETAIL: ""},
    )
    install_old_gui(adc, versions)
    # Another factory certificate than the known one: nothing to trust after a removal.
    binding = await c.read_binding(target(adc, {}), "management")
    assert (binding.object_name, binding.fingerprint) == ("gui-old", adc.gui.fingerprint)
    assert binding.details == {GROUP_DETAIL: ""}
    # R-d: the known one is recognised by the public key the device reports.
    as_factory(monkeypatch, adc)
    binding = await c.read_binding(target(adc, {}), "management")
    assert binding.details == {DEFAULT_FINGERPRINT_DETAIL: factory, GROUP_DETAIL: ""}


async def test_management_success(adc: FakeFortiADC, versions: Versions) -> None:
    result = await agent().run(job(versions, adc, "management"))
    assert result.outcome is Outcome.SUCCESS, result
    assert adc.gui.fingerprint == versions.material().fingerprint
    group = group_name(cert_material(versions.material()).object_name())
    assert adc.settings["default-intermediate-ca-group"] == group
    # Only these two settings are sent.
    assert adc.settings["https-port"] == "443"
    assert result.previous is not None
    assert result.previous.object_name == FACTORY_CERT
    no_secrets(result)


async def test_management_rolled_back(adc: FakeFortiADC, versions: Versions) -> None:
    result = await agent().run(job(versions, adc, "management", faults=[Fault.POSTCHECK_MISMATCH]))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert adc.gui is adc.factory
    assert adc.settings["default-intermediate-ca-group"] == ""
    no_secrets(result)


async def test_management_rollback_failed(adc: FakeFortiADC, versions: Versions) -> None:
    result = await agent().run(
        job(versions, adc, "management", faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK])
    )
    assert result.outcome is Outcome.ROLLBACK_FAILED, result
    no_secrets(result)


@pytest.mark.parametrize("faults", [[], [Fault.POSTCHECK_MISMATCH]])
async def test_management_waits_for_the_gui_to_restart(
    adc: FakeFortiADC, versions: Versions, faults: list[Fault]
) -> None:
    """Not seen on a FortiADC yet; FortiWeb's HTTPS service restarts (lab 2026-12-19)."""
    adc.restart_on_bind = 4
    result = await agent().run(job(versions, adc, "management", faults=faults))
    expected = Outcome.ROLLED_BACK if faults else Outcome.SUCCESS
    assert result.outcome is expected, result


async def test_management_change_with_a_lost_answer(adc: FakeFortiADC, versions: Versions) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(adc, {}, pins=(adc.factory.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    adc.drop_on_bind = True
    await c.bind(t, "management", obj)
    assert adc.settings["https-server-cert"] == obj.object_name
    # Back to a certificate this job does not pin: the setting changed, the agent's TLS check
    # tells the rest.
    await c.rollback(
        target(adc, {}, pins=(new.fingerprint,)),
        "management",
        DeviceBinding("management", FACTORY_CERT, None, {}),
    )
    assert adc.gui is adc.factory


async def test_management_change_is_sent_again_while_the_gui_refuses_connections(
    adc: FakeFortiADC, versions: Versions, monkeypatch: pytest.MonkeyPatch
) -> None:
    c = connector()
    install_old_gui(adc, versions)
    t = target(adc, {}, pins=(adc.gui.fingerprint, adc.factory.fingerprint))
    real = c._call
    refused = 2

    async def call(target: TargetInfo, method: str, path: str, **kwargs: Any) -> Any:
        nonlocal refused
        if method == "PUT" and refused:
            refused -= 1
            raise ConnectorError(DEVICE_UNREACHABLE)
        return await real(target, method, path, **kwargs)

    monkeypatch.setattr(c, "_call", call)
    await c.rollback(t, "management", DeviceBinding("management", FACTORY_CERT, None, {}))
    assert refused == 0
    assert adc.gui is adc.factory


async def test_management_gives_up_when_the_gui_does_not_come_back(
    adc: FakeFortiADC, versions: Versions
) -> None:
    c = connector(gui_wait=0.2)
    new = cert_material(versions.material())
    t = target(adc, {}, pins=(adc.factory.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    adc.restart_on_bind = 10_000
    with pytest.raises(ConnectorError) as exc:
        await c.bind(t, "management", obj)
    assert exc.value.code == DEVICE_TIMEOUT


async def test_management_cleanup_keeps_what_the_members_use(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """One store serves both services: the device refuses to delete a member's certificate, and
    a member's cleanup keeps the GUI's."""
    c = connector()
    adc.add_local("www-used-20260301", versions.old, versions.old_key, MARKER)
    adc.member()["local_cert"] = "www-used-20260301"
    adc.add_local("gui-20260301", versions.old, versions.old_key, MARKER)
    adc.bind_gui("gui-20260301")
    t = target(adc, {})
    assert await c.cleanup(t, "management", []) == []
    assert await c.cleanup(target(adc), "cert_group", []) == []
    adc.member()["local_cert"] = FACTORY
    assert await c.cleanup(t, "management", []) == ["www-used-20260301"]


async def test_remove_binds_the_factory_certificate(
    adc: FakeFortiADC, versions: Versions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F-7: back to ``Factory``; the cleanup after it trusts the factory certificate the device
    reported over the pinned connection (R-d)."""
    as_factory(monkeypatch, adc)
    assert (await agent().run(job(versions, adc, "management"))).outcome is Outcome.SUCCESS
    name = adc.settings["https-server-cert"]
    result = await agent().run_remove(remove_gui_job(adc, [versions.material().fingerprint]))
    assert (result.outcome, result.warnings) == (Outcome.SUCCESS, []), result
    assert adc.gui is adc.factory
    assert result.deleted == [name]
    assert (adc.root.local, adc.root.ca_groups, adc.root.cas) == ({}, {}, {})
    no_secrets(result)


async def test_remove_with_another_factory_certificate_leaves_the_object(
    adc: FakeFortiADC, versions: Versions
) -> None:
    assert (await agent().run(job(versions, adc, "management"))).outcome is Outcome.SUCCESS
    result = await agent().run_remove(remove_gui_job(adc, [versions.material().fingerprint]))
    assert (result.outcome, result.warnings) == (Outcome.SUCCESS, ["cleanup_failed"]), result
    assert adc.gui is adc.factory


async def test_remove_refuses_someone_elses_certificate(
    adc: FakeFortiADC, versions: Versions
) -> None:
    install_old_gui(adc, versions)
    result = await agent().run_remove(remove_gui_job(adc, [versions.material().fingerprint]))
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_NOT_OURS)
    assert adc.settings["https-server-cert"] == "gui-old"


# --- inventory and removal when unused (F-6, F-7) ---------------------------------------------


async def pushed(adc: FakeFortiADC, versions: Versions, scope: Scope = SCOPE) -> str:
    result = await agent().run(job(versions, adc, scope=scope))
    assert result.outcome is Outcome.SUCCESS, result
    assert result.uploaded is not None
    return str(result.uploaded.object_name)


async def test_inventory_lists_members_and_certificates(
    adc: FakeFortiADC, versions: Versions
) -> None:
    name = await pushed(adc, versions)
    adc.root.groups[GROUP].members["2"] = {
        **member(FACTORY, default=False),
        "extra_local_cert": name,
    }
    adc.root.groups["spare"] = Group({"1": {**member(name), "OCSP_stapling": "ocsp"}})
    adc.requests.clear()
    found = await connector().inventory(target(adc, {}))
    assert writes(adc) == []
    options = {(o.scope["group"], o.scope["member"]): o for o in found.scopes["cert_group"]}
    assert all(o.scope["vdom"] == ROOT for o in options.values())
    # The profile that leads there from the virtual server, and the default member (WP-4b).
    # Where its virtual server listens and the certificate's public key (WP-4e), and whether it
    # requires SNI (WP-4l).
    served = {
        "profile": PROFILE,
        ADDRESSES_DETAIL: f"127.0.0.1:{adc.service_port}",
        CLIENT_SNI_DETAIL: "disable",
    }
    assert options[(GROUP, 1)].details == {
        "certificate": name,
        "default": "enable",
        PUBLIC_KEY_DETAIL: spki(versions.new),
        **served,
    }
    assert options[(GROUP, 2)].details == {
        "certificate": FACTORY,
        PUBLIC_KEY_DETAIL: spki(adc.factory.leaf),
        FACTORY_KEY_DETAIL: "1",
        **served,
    }
    assert ADDRESSES_DETAIL not in options[("spare", 1)].details
    assert "profile" not in options[("spare", 1)].details
    assert options[(GROUP, 1)].unsupported is None
    # Which virtual servers use the group (through their client SSL profile).
    assert options[(GROUP, 1)].used_by == (VIRTUAL_SERVER,)
    assert options[(GROUP, 2)].unsupported == "multiple_certificates"
    assert options[("spare", 1)].unsupported == "ocsp_stapling"
    assert options[("spare", 1)].used_by == ()
    assert options[(BUILT_IN_GROUP, 1)].unsupported == "built_in"

    objects = {o.name: o for o in found.objects}
    assert objects[name].managed
    # The device has no reference count: what uses it comes from the members.
    assert objects[name].references is None
    assert objects[name].used_by == (f"{GROUP} #1", f"{GROUP} #2", "spare #1")
    assert not objects[FACTORY].managed
    assert GUI_SETTING in objects[FACTORY].used_by
    assert not found.truncated


async def test_discover_job_reads_through_the_agent(adc: FakeFortiADC) -> None:
    now = datetime.now(UTC)
    result = await agent().run_discover(
        DiscoverJobMessage(
            job_id=uuid.uuid4(),
            issued_at=now,
            deadline=now + timedelta(minutes=1),
            discover=DiscoverPayload(target=spec(adc, {})),
        )
    )
    assert result.outcome is Outcome.SUCCESS, result
    assert result.inventory is not None
    assert SCOPE in [o.scope for o in result.inventory.scopes["cert_group"]]
    no_secrets(result)
    assert writes(adc) == []


async def test_remove_unused_refused_while_something_uses_it(
    adc: FakeFortiADC, versions: Versions
) -> None:
    name = await pushed(adc, versions)
    result = await agent().run_remove(remove_unused_job(adc, versions, [name]))
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_STILL_BOUND)
    # Switched back by hand, but another group still uses it, or the GUI.
    adc.member().update(member(FACTORY))
    adc.root.groups["other"] = Group({"1": member(name)})
    result = await agent().run_remove(remove_unused_job(adc, versions, [name]))
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_STILL_USED)
    del adc.root.groups["other"]
    adc.bind_gui(name)
    result = await agent().run_remove(remove_unused_job(adc, versions, [name]))
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_STILL_USED)
    assert name in adc.root.local


async def test_remove_unused_deletes_the_certificate_and_its_chain(
    adc: FakeFortiADC, versions: Versions
) -> None:
    name = await pushed(adc, versions)
    adc.member().update(member(FACTORY))
    result = await agent().run_remove(
        remove_unused_job(adc, versions, [name], also_keep=["another-20270101"])
    )
    assert (result.outcome, result.code) == (Outcome.SUCCESS, None), result
    assert result.deleted == [name]
    assert (adc.root.local, adc.root.ca_groups, adc.root.cas) == ({}, {}, {})
    # Nothing was bound: the member keeps what it uses.
    assert adc.member() == member(FACTORY)
    no_secrets(result)


async def test_remove_unused_leaves_what_another_binding_keeps(
    adc: FakeFortiADC, versions: Versions
) -> None:
    name = await pushed(adc, versions)
    adc.member().update(member(FACTORY))
    result = await agent().run_remove(remove_unused_job(adc, versions, [name], also_keep=[name]))
    assert (result.outcome, result.code) == (Outcome.SUCCESS, REMOVE_KEPT_FOR_OTHERS), result
    assert name in adc.root.local


async def test_remove_puts_the_previous_certificate_back(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """WP-4c T-5, T-8: the member gets the certificate and the CA group it had, then the new
    ones are deleted; without an SSL Check address the setting is read back."""
    for confirm in (adc.confirm(), None):
        install_old(adc, versions)
        other = {"2": member(FACTORY, default=False)}
        adc.root.groups[GROUP].members.update(other)
        old = dict(adc.member())
        pushed_result = await agent().run(job(versions, adc))
        assert pushed_result.outcome is Outcome.SUCCESS, pushed_result
        assert pushed_result.uploaded is not None
        name = str(pushed_result.uploaded.object_name)
        removal = remove_unused_job(
            adc, versions, [name], before=pushed_result.previous, confirm=confirm
        )
        result = await agent().run_remove(removal)
        if confirm is None:
            assert result.outcome is Outcome.WRITTEN_UNCONFIRMED, result
            assert result.code == BINDING_VERIFIED
        else:
            assert (result.outcome, result.code) == (Outcome.SUCCESS, None), result
        assert result.deleted == [name]
        assert adc.member() == old
        assert adc.root.groups[GROUP].members["2"] == other["2"]
        assert set(adc.root.local) == {"www-old"}
        assert set(adc.root.ca_groups) == {"old-group"}
        # The read before the change is out of date after it.
        assert result.inventory is None
        no_secrets(result)


async def test_remove_does_not_undo_what_was_changed_since(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """T-6: the member was given another certificate by hand: it stays, only ours is deleted."""
    install_old(adc, versions)
    result = await agent().run(job(versions, adc))
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    adc.member().update(member(FACTORY))
    removal = remove_unused_job(adc, versions, [name], before=result.previous)
    result = await agent().run_remove(removal)
    assert (result.outcome, result.code) == (Outcome.SUCCESS, None), result
    assert adc.member() == member(FACTORY)
    assert set(adc.root.local) == {"www-old"}


async def test_remove_refused_when_the_previous_certificate_is_gone(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """T-7: nothing is written."""
    install_old(adc, versions)
    result = await agent().run(job(versions, adc))
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    del adc.root.local["www-old"]
    adc.requests.clear()
    removal = remove_unused_job(adc, versions, [name], before=result.previous)
    result = await agent().run_remove(removal)
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_PREVIOUS_GONE), result
    assert result.inventory is not None
    assert writes(adc) == []
    assert adc.member()["local_cert"] == name


async def test_remove_that_the_device_refuses_changes_nothing(
    adc: FakeFortiADC, versions: Versions
) -> None:
    install_old(adc, versions)
    result = await agent().run(job(versions, adc))
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    adc.refuse = {("PUT", MEMBERS): -37}
    removal = remove_unused_job(adc, versions, [name], before=result.previous)
    result = await agent().run_remove(removal)
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_REJECTED), result
    assert adc.member()["local_cert"] == name
    assert name in adc.root.local


async def test_remove_keeps_what_another_binding_uses(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """The member goes back, but the certificate stays: another binding's member uses it."""
    install_old(adc, versions)
    result = await agent().run(job(versions, adc))
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    adc.root.groups["other"] = Group({"1": member(name)})
    removal = remove_unused_job(adc, versions, [name], before=result.previous, also_keep=[name])
    result = await agent().run_remove(removal)
    assert result.outcome is Outcome.WRITTEN_UNCONFIRMED, result
    assert adc.member()["local_cert"] == "www-old"
    assert name in adc.root.local


async def test_remove_unused_when_the_group_is_gone(adc: FakeFortiADC, versions: Versions) -> None:
    name = await pushed(adc, versions)
    del adc.root.groups[GROUP]
    result = await agent().run_remove(remove_unused_job(adc, versions, [name]))
    assert result.outcome is Outcome.SUCCESS, result
    assert REMOVE_SCOPE_GONE in [s.code for s in result.steps]
    assert name not in adc.root.local


# --- virtual domains (F-5); one certificate in several of them: ``test_fortiadc_vdom`` -----------

VDOM = "vd-a"
VDOM_GROUP = group_of(VDOM)
VDOM_SCOPE: dict[str, str | int] = {"group": VDOM_GROUP, "member": 1, "vdom": VDOM}


async def test_a_member_in_a_vdom(adc: FakeFortiADC, versions: Versions) -> None:
    adc.enable_vdoms(VDOM)
    adc.serve_vdom = VDOM
    install_old(adc, versions, vdom=VDOM)
    name = await pushed(adc, versions, VDOM_SCOPE)
    # Everything in that VDOM, nothing in the others.
    assert adc.member(VDOM)["local_cert"] == name
    assert name in adc.views[VDOM].local
    assert (adc.root.local, adc.root.cas, adc.root.ca_groups) == ({}, {}, {})
    assert adc.member(ROOT) == member(FACTORY)
    assert adc.imported[0]["vdom"] == VDOM
    # The other places are only read: what is global (V-2), and which names are taken (WP-4g).
    assert views_asked(adc) == {VDOM, None, ROOT}
    assert views_written(adc) == {VDOM}

    # The inventory reads every VDOM; names in ``used_by`` say which.
    found = await connector().inventory(target(adc, {}))
    [option] = [o for o in found.scopes["cert_group"] if o.scope == VDOM_SCOPE]
    assert option.used_by == (f"{VDOM}: {VIRTUAL_SERVER}",)
    [obj] = [o for o in found.objects if o.name == name]
    assert obj.used_by == (f"{VDOM}: {VDOM_GROUP} #1",)

    adc.member(VDOM).update(member(FACTORY))
    result = await agent().run_remove(remove_unused_job(adc, versions, [name], scope=VDOM_SCOPE))
    assert (result.outcome, result.deleted) == (Outcome.SUCCESS, [name]), result
    assert set(adc.views[VDOM].local) == {"www-old"}


async def test_a_vdom_the_device_does_not_have(adc: FakeFortiADC, versions: Versions) -> None:
    adc.enable_vdoms(VDOM)
    result = await agent().run(job(versions, adc, scope={**SCOPE, "vdom": "missing"}))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert writes(adc) == []


# --- the SSL Check address before the push (M5 WP-4e) ---------------------------------------------


def listening(adc: FakeFortiADC, **fields: str) -> None:
    """The virtual server's own address, instead of the simulated service's."""
    adc.root.listens[VIRTUAL_SERVER] = {"address": "172.16.0.63", "port": "443 ", **fields}


async def test_the_address_of_another_virtual_server_stops_the_push(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """K-12: the case of 2026-12-26 14:16, which was pushed and then rolled back."""
    install_old(adc, versions)
    # The group is served by ``other-vs`` at 172.16.0.63; the address given is that of the
    # first virtual server, which serves another group.
    adc.root.groups["other"] = Group({"1": member(FACTORY)})
    adc.root.profiles.update({PROFILE: "other", "other-ssl": GROUP})
    adc.root.servers["other-vs"] = "other-ssl"
    adc.root.listens["other-vs"] = {"address": "172.16.0.63", "port": "443 "}
    before = dict(adc.member(ROOT))
    result = await agent().run(job(versions, adc))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, CONFIRM_WRONG_ADDRESS)
    last = result.steps[-1]
    said = f"{adc.confirm()} ≠ 172.16.0.63:443"
    assert (last.step, last.ok, last.detail) == (Step.PRECHECK, False, said)
    assert writes(adc) == []
    assert adc.member(ROOT) == before
    no_secrets(result)


async def test_an_address_behind_nat_is_pushed_with_a_warning(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """K-11."""
    install_old(adc, versions)
    listening(adc)
    result = await agent().run(job(versions, adc))
    assert result.outcome is Outcome.SUCCESS, result
    assert CONFIRM_OTHER_ADDRESS in result.warnings


async def test_another_address_with_the_factory_certificate_stops_the_push(
    adc: FakeFortiADC, versions: Versions
) -> None:
    """WP-4h: the case of 2026-12-26 16:41. The group still uses ``Factory``, and so does what
    the wrong address leads to: that proves nothing, and the push was rolled back."""
    listening(adc)
    assert adc.member()["local_cert"] == FACTORY
    result = await agent().run(job(versions, adc))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, CONFIRM_WRONG_ADDRESS)
    assert result.steps[-1].detail == f"{adc.confirm()} ≠ 172.16.0.63:443"
    assert writes(adc) == []


async def test_a_device_that_cannot_be_listed_is_pushed_as_before(
    adc: FakeFortiADC, versions: Versions
) -> None:
    adc.refuse = {("GET", "load_balance_virtual_server"): -37}
    result = await agent().run(job(versions, adc))
    assert result.outcome is Outcome.SUCCESS, result
    assert CONFIRM_NOT_COMPARED in result.warnings


async def test_the_addresses_a_virtual_server_reports(adc: FakeFortiADC) -> None:
    async def listed() -> str | None:
        found = await connector().inventory(target(adc, {}))
        [option] = [o for o in found.scopes["cert_group"] if o.scope == SCOPE]
        return option.details.get(ADDRESSES_DETAIL)

    for fields, expected in (
        ({}, "172.16.0.63:443"),
        ({"port": "80-90  100 "}, "172.16.0.63:80-90 100"),
        ({"addr-type": "ipv6", "address6": "2001:db8::1/64"}, "[2001:db8::1]:443"),
        ({"address": "0.0.0.0"}, None),  # noqa: S104
        ({"address": ""}, None),
        ({"port": "any"}, None),
    ):
        listening(adc, **fields)
        assert await listed() == expected, fields
    # Several servers: in the order of ``used_by``, one without an address keeps its place.
    listening(adc)
    for number in range(2):
        adc.root.servers[f"vs-{number}"] = PROFILE
        adc.root.listens[f"vs-{number}"] = {"address": "" if number == 0 else "172.16.0.64"}
    assert await listed() == f"172.16.0.63:443;;172.16.0.64:{adc.service_port}"
    # As many as ``used_by`` can name are told whole (WP-4u).
    for number in range(2, USED_BY_MAX - 1):
        adc.root.servers[f"vs-{number}"] = PROFILE
        adc.root.listens[f"vs-{number}"] = {"address": f"172.16.0.{100 + number}"}
    found = await connector().inventory(target(adc, {}))
    [option] = [o for o in found.scopes["cert_group"] if o.scope == SCOPE]
    record = ScopeOptionRecord.model_validate(asdict(option))
    assert len(record.used_by) == USED_BY_MAX
    segments = record.details[ADDRESSES_DETAIL].split(";")
    listens = dict(zip(record.used_by, segments, strict=True))
    assert listens["vs-50"] == f"172.16.0.150:{adc.service_port}"
    # Too long to report: cut at a whole entry, and marked.
    text = fortiadc._segments(["x" * 99] * 90)
    assert len(text) <= SEGMENTS_MAX
    assert text.endswith(f"x;{ADDRESSES_CUT}")
