"""FortiWeb Connector (M5 WP-2) against the in-process fake (``tests.fortiweb_fake``).

The four scenarios of ``.claude/rules/connectors.md`` (success, rolled back, rollback failed,
unreachable before the push) run through the real agent for both services (``server_policy``,
``sni``); so do the pins (the login is sent only to a pinned certificate) and the scopes. The
password and the one-time key password never show up in results, errors or details.
"""

import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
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
    TargetSpec,
)
from app.agent.runner import (
    BINDING_VERIFIED,
    REMOVE_KEPT_FOR_OTHERS,
    REMOVE_NOT_OURS,
    REMOVE_NOTHING_LEFT,
    REMOVE_SCOPE_GONE,
    REMOVE_STILL_BOUND,
    REMOVE_STILL_USED,
    Agent,
    AgentDeps,
)
from app.agent.secrets import REVEAL, Secret
from app.connectors.base import (
    DEFAULT_FINGERPRINT_DETAIL,
    DEVICE_AUTH_FAILED,
    DEVICE_INVALID_PARAMS,
    DEVICE_REJECTED,
    DEVICE_TIMEOUT,
    DEVICE_TRUST_FAILED,
    DEVICE_UNREACHABLE,
    DEVICE_UNSUPPORTED,
    SERIAL_DETAIL,
    SERVES_DETAIL,
    SERVES_ELSEWHERE,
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
from app.connectors.fortiweb import (
    CA_PREFIX,
    DEFINITION,
    FACTORY_CERT,
    GROUP_DETAIL,
    MARKER,
    FortiWebConnector,
    group_name,
    object_name,
    target_adoms,
)
from tests.agent_fixtures import Versions, allow_all, no_sleep, resolve_local
from tests.fortiweb_fake import (
    FACTORY,
    HOST,
    PASSWORD,
    POLICY,
    SERVICE_HOST,
    SNI_NAME,
    FakeFortiWeb,
    credential_json,
    default_policy,
)

POLICY_SCOPE = {"policy": POLICY}
SNI_SCOPE = {"sni": SNI_NAME, "domain": SERVICE_HOST}


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def fw(tmp_path: Path) -> AsyncIterator[FakeFortiWeb]:
    fake = FakeFortiWeb(tmp_path)
    async with fake.serve():
        yield fake


@pytest.fixture
async def fw76(tmp_path: Path) -> AsyncIterator[FakeFortiWeb]:
    """FortiWeb 7.6.11: no PEM in ``system/certificate.local``."""
    fake = FakeFortiWeb(tmp_path, return_pem=False)
    async with fake.serve():
        yield fake


def connector(gui_wait: float = 5.0) -> FortiWebConnector:
    return FortiWebConnector(
        connect_timeout=2.0, timeout=5.0, gui_settle=0, gui_poll=0.01, gui_wait=gui_wait
    )


def target(
    fw: FakeFortiWeb,
    scope: Mapping[str, str] | None = None,
    *,
    pins: Sequence[str] | None = None,
    credential: str | None = None,
    port: int | None = None,
    params: Mapping[str, str] | None = None,
) -> TargetInfo:
    return TargetInfo(
        kind="fortiweb",
        host=HOST,
        port=port or fw.port,
        address="127.0.0.1",
        params=dict(params or {}),
        credential=Secret(credential or credential_json()),
        tls_pins=tuple(pins if pins is not None else (fw.management.fingerprint,)),
        scope=dict(POLICY_SCOPE if scope is None else scope),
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


def job(
    versions: Versions,
    fw: FakeFortiWeb,
    service: str = "server_policy",
    *,
    faults: Sequence[Fault] = (),
    port: int | None = None,
    scope: Mapping[str, str] | None = None,
) -> JobMessage:
    now = datetime.now(UTC)
    material = versions.material()
    management = service == "management"
    scopes: dict[str, Mapping[str, str]] = {
        "management": {},
        "server_policy": POLICY_SCOPE,
        "sni": SNI_SCOPE,
    }
    return JobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-fortiweb",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        push=PushPayload(
            target=TargetSpec(
                kind="fortiweb",
                host=HOST,
                port=port or fw.port,
                ip="127.0.0.1",
                params={},
                credential=Secret(credential_json()),
                # As the worker does for the management service: the pins plus the new
                # fingerprint. Other services keep the management API's own.
                tls_pins=[fw.management.fingerprint]
                + ([material.fingerprint] if management else []),
                scope=dict(scopes[service] if scope is None else scope),
            ),
            service=service,
            confirm=f"{HOST}@127.0.0.1:{port or fw.port}" if management else fw.confirm(),
            material=material,
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
            faults=list(faults),
        ),
    )


def remove_job(fw: FakeFortiWeb, fingerprints: Sequence[str]) -> RemoveJobMessage:
    now = datetime.now(UTC)
    return RemoveJobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-fortiweb-remove",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=TargetSpec(
                kind="fortiweb",
                host=HOST,
                port=fw.port,
                ip="127.0.0.1",
                params={},
                credential=Secret(credential_json()),
                tls_pins=[fw.management.fingerprint],
            ),
            service="management",
            confirm=f"{HOST}@127.0.0.1:{fw.port}",
            fingerprints=list(fingerprints),
            default=BindingRecord(service="management", object_name=FACTORY_CERT),
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
        ),
    )


def secrets_absent(text: str) -> None:
    assert PASSWORD not in text


def no_secrets(result: ResultMessage) -> None:
    secrets_absent(result.model_dump_json())


def install_old(fw: FakeFortiWeb, versions: Versions, *, sni: bool = False) -> str:
    """The policy (and SNI entry) already use a certificate imported by hand, with its
    intermediate group."""
    fw.add_local("www-old", versions.old, versions.old_key)
    inter = fw.add_intermediate(versions.pki.inter)
    fw.groups["old-group"] = [inter]
    fw.policy.update({"certificate": "www-old", "intermediate-certificate-group": "old-group"})
    if sni:
        fw.add_sni(SERVICE_HOST, "www-old", "old-group")
    return "www-old"


# --- registration and formats ---------------------------------------------------------------


def test_registered_with_its_definition() -> None:
    assert default_devices().get("fortiweb") is DEFINITION
    assert default_connectors().get("fortiweb") is not None
    assert DEFINITION.default_port == 443
    assert DEFINITION.services == ("management", "server_policy", "sni")
    assert DEFINITION.management_service == "management"
    # W2-f: the GUI certificate is taken off by binding the factory one again.
    assert DEFINITION.factory_objects == {"management": FACTORY_CERT}
    # M5 WP-2b: policies and SNI entries are read from the device; their certificate is
    # removed only when nothing uses it (W2b-a, W2b-b).
    assert DEFINITION.inventory
    assert DEFINITION.remove_when_unused == ("server_policy", "sni")
    assert not DEFINITION.rollback_by_reupload
    # The management service has no scope; the others need one.
    assert set(DEFINITION.scopes) == {"server_policy", "sni"}


def test_params_credential_and_scopes() -> None:
    assert validate_params(DEFINITION, {}) == {"adoms": "root"}
    plain = credential_bytes(DEFINITION, {"username": "crx", "password": PASSWORD})
    assert bytes(plain) == credential_json().replace(" ", "").encode()
    # The user name is public (shown and prefilled); the password never.
    assert credential_public(DEFINITION, {"username": "crx", "password": PASSWORD}) == {
        "username": "crx"
    }
    for bad in (
        {"username": "crx"},
        {"username": "bad user", "password": PASSWORD},
        {"username": "crx", "password": ""},
        {"username": "crx", "password": "x\r\nInjected: 1"},
        {"username": "crx", "password": PASSWORD, "vdom": "root"},
    ):
        with pytest.raises(DefinitionError) as exc:
            credential_bytes(DEFINITION, bad)
        assert PASSWORD not in str(exc.value.fields)

    assert validate_scope(DEFINITION, "server_policy", POLICY_SCOPE) == POLICY_SCOPE
    # Domains are kept as configured: a regular expression is matched exactly, too.
    assert validate_scope(DEFINITION, "sni", {"sni": SNI_NAME, "domain": ".*"})["domain"] == ".*"
    for service, bad in (
        ("server_policy", {}),
        ("server_policy", {"policy": 'a"b'}),
        ("server_policy", {"policy": POLICY, "vdom": "root"}),
        ("sni", {"sni": SNI_NAME}),
        ("sni", {"sni": SNI_NAME, "domain": "has space"}),
        ("sni", {"sni": SNI_NAME, "domain": "x" * 65}),
    ):
        with pytest.raises(DefinitionError):
            validate_scope(DEFINITION, service, bad)


def test_object_names_are_short(versions: Versions) -> None:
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
    assert len(object_name(long)) <= 35
    assert object_name(long).endswith(f"-{m.not_after:%Y%m%d}")


# --- read_binding ---------------------------------------------------------------------------


async def test_read_binding_policy_and_sni(fw: FakeFortiWeb, versions: Versions) -> None:
    c = connector()
    install_old(fw, versions, sni=True)
    old_fp = fw.local["www-old"].fingerprint
    # WP-4e: a domain of an SNI entry may be served with another certificate before the push.
    sni_only = {SERVES_DETAIL: SERVES_ELSEWHERE}
    for scope, service, more in (
        (POLICY_SCOPE, "server_policy", {}),
        (SNI_SCOPE, "sni", sni_only),
    ):
        binding = await c.read_binding(target(fw, scope), service)
        assert binding == DeviceBinding(
            service=service,
            object_name="www-old",
            fingerprint=old_fp,
            details={GROUP_DETAIL: "old-group", **more},
        )
    assert await c.services(target(fw)) == ["management", "server_policy", "sni"]
    assert all(authorized for _, _, _, authorized in fw.requests)


async def test_read_binding_without_pem(fw76: FakeFortiWeb, versions: Versions) -> None:
    install_old(fw76, versions)
    binding = await connector().read_binding(target(fw76), "server_policy")
    # 7.6.11 reports no PEM: the agent's TLS check tells which certificate is served.
    assert (binding.object_name, binding.fingerprint) == ("www-old", None)
    # M5 WP-4t: the serial number is what identifies it in the records and in a forced push.
    leaf = fw76.local["www-old"].leaf
    assert binding.details[SERIAL_DETAIL] == f"{leaf.serial_number:x}"


async def test_forced_push_without_pem(fw76: FakeFortiWeb, versions: Versions) -> None:
    """M5 WP-4t (T-15): the serial number read back decides, not the SSL Check."""
    install_old(fw76, versions)
    message = job(versions, fw76, faults=(Fault.POSTCHECK_MISMATCH,))
    forced = message.push.model_copy(update={"force": True})
    result = await agent().run(message.model_copy(update={"push": forced}))
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert result.current is not None
    assert result.current.details[SERIAL_DETAIL] == f"{versions.new.serial_number:x}"


async def test_scope_must_exist_and_be_supported(fw: FakeFortiWeb, versions: Versions) -> None:
    c = connector()
    install_old(fw, versions, sni=True)
    for scope, service in (
        ({"policy": "missing"}, "server_policy"),
        ({"sni": "missing", "domain": SERVICE_HOST}, "sni"),
        ({"sni": SNI_NAME, "domain": "other.example"}, "sni"),
        ({}, "server_policy"),
    ):
        with pytest.raises(ConnectorError) as exc:
            await c.read_binding(target(fw, scope), service)
        assert exc.value.code == DEVICE_INVALID_PARAMS, scope
    with pytest.raises(ConnectorError) as exc:
        await c.read_binding(target(fw), "sslvpn")
    assert exc.value.code == DEVICE_UNSUPPORTED
    # W2-b: Let's Encrypt and multiple certificates are left alone, before any write.
    for field, value in (
        ("certificate-type", "enable"),
        ("multi-certificate", "enable"),
        ("ssl", "disable"),
    ):
        fw.policy[field] = value
        with pytest.raises(ConnectorError) as exc:
            await c.upload(target(fw), "server_policy", cert_material(versions.material()))
        assert exc.value.code == DEVICE_UNSUPPORTED, field
        fw.policy[field] = "enable" if field == "ssl" else "disable"
    fw.member()["multi-local-cert"] = "enable"
    with pytest.raises(ConnectorError) as exc:
        await c.read_binding(target(fw, SNI_SCOPE), "sni")
    assert exc.value.code == DEVICE_UNSUPPORTED
    assert not any(method != "GET" for method, _, _, _ in fw.requests)


# --- upload, bind, rollback -------------------------------------------------------------------


async def test_upload_imports_marks_groups_and_binds(fw: FakeFortiWeb, versions: Versions) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(fw)
    obj = await c.upload(t, "server_policy", new)
    name = new.object_name()
    assert obj.object_name == name
    # The group is told apart from the certificate by a suffix (M5 WP-2d, F-1).
    group = f"{name}_chaincagrp"
    assert group_name(name) == group
    assert obj.details == {GROUP_DETAIL: group}
    stored = fw.local[name]
    assert stored.fingerprint == new.fingerprint
    assert stored.comment == MARKER
    # The key travels encrypted with a one-time password, which is not kept anywhere.
    (imported,) = fw.imported
    assert imported["encrypted"] is True
    # The intermediate goes to the store (not the self-signed root), into the object's group
    # (W2-c).
    [ca_name] = fw.intermediates
    assert ca_name.startswith(CA_PREFIX)
    assert fw.intermediates[ca_name] == versions.pki.inter
    assert fw.groups == {group: [ca_name]}
    # Both through the JSON upload calls the lab devices accept (write probe 2026-12-18): the
    # cmdb creates are refused there, and the fake refuses them too.
    posts = [path for method, path, _, _ in fw.requests if method == "POST"]
    assert "/api/v2.0/system/certificate.json_inter_ca" in posts
    assert "/api/v2.0/system/certificate.local.json_cert" in posts
    assert "/api/v2.0/cmdb/system/certificate.local" not in posts
    assert "/api/v2.0/cmdb/system/certificate.intermediate-certificate" not in posts
    assert set(imported) == {"name", "certificate", "encrypted"}
    # Not bound yet.
    assert fw.policy["certificate"] == FACTORY
    await c.bind(t, "server_policy", obj)
    assert fw.policy["certificate"] == name
    assert fw.policy["intermediate-certificate-group"] == group
    assert fw.serving(SERVICE_HOST).fingerprint == new.fingerprint
    await c.commit(t)


async def test_sni_entry_is_bound(fw: FakeFortiWeb, versions: Versions) -> None:
    c = connector()
    install_old(fw, versions, sni=True)
    new = cert_material(versions.material())
    t = target(fw, SNI_SCOPE)
    obj = await c.upload(t, "sni", new)
    await c.bind(t, "sni", obj)
    assert (fw.member()["local-cert"], fw.member()["inter-group"]) == (
        obj.object_name,
        group_name(obj.object_name),
    )
    # The policy's own certificate is untouched.
    assert fw.policy["certificate"] == "www-old"
    assert fw.serving(SERVICE_HOST).fingerprint == new.fingerprint
    assert fw.serving("other.example").fingerprint == fw.local["www-old"].fingerprint
    assert any(q.endswith("&sub_mkey=1") for m, _, q, _ in fw.requests if m == "PUT")


async def test_known_intermediate_is_not_imported_again(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    c = connector()
    install_old(fw, versions)
    obj = await c.upload(target(fw), "server_policy", cert_material(versions.material()))
    # Already in the store (imported by hand as Inter_Cert_1): reused, not uploaded.
    assert list(fw.intermediates) == ["Inter_Cert_1"]
    assert not any(
        method == "POST" and path.endswith("certificate.intermediate-certificate")
        for method, path, _, _ in fw.requests
    )
    assert fw.groups[group_name(obj.object_name)] == ["Inter_Cert_1"]


async def test_own_intermediate_is_found_by_name(fw: FakeFortiWeb, versions: Versions) -> None:
    c = connector()
    first = await c.upload(target(fw), "server_policy", cert_material(versions.material()))
    second = await c.upload(
        target(fw), "server_policy", cert_material(versions.material(cert=versions.old))
    )
    assert len(fw.intermediates) == 1
    assert fw.groups[group_name(first.object_name)] == fw.groups[group_name(second.object_name)]


async def test_works_without_pem(fw76: FakeFortiWeb, versions: Versions) -> None:
    """FortiWeb 7.6.11: certificates are told apart by serial number, issuer and subject."""
    c = connector()
    install_old(fw76, versions)
    new = cert_material(versions.material())
    obj = await c.upload(target(fw76), "server_policy", new)
    await c.bind(target(fw76), "server_policy", obj)
    assert len(fw76.intermediates) == 1
    assert fw76.serving(SERVICE_HOST).fingerprint == new.fingerprint


async def test_same_name_is_reused_only_when_ours_and_identical(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    """W2-e: a second binding (another policy or SNI entry) pushing the same version reuses
    the object; an object of that name made by someone else, or holding another certificate,
    is refused and never overwritten."""
    c = connector()
    new = cert_material(versions.material())
    first = await c.upload(target(fw), "server_policy", new)
    again = await c.upload(target(fw), "server_policy", new)
    assert again == first
    assert len(fw.imported) == 1

    fw.local[first.object_name].comment = "by hand"
    with pytest.raises(ConnectorError) as exc:
        await c.upload(target(fw), "server_policy", new)
    assert exc.value.code == DEVICE_REJECTED
    fw.local[first.object_name] = fw._local(versions.other, versions.other_key, MARKER)
    with pytest.raises(ConnectorError) as exc:
        await c.upload(target(fw), "server_policy", new)
    assert exc.value.code == DEVICE_REJECTED
    assert len(fw.imported) == 1


async def test_rollback_binds_the_previous_certificate_and_group(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    c = connector()
    install_old(fw, versions)
    t = target(fw)
    previous = await c.read_binding(t, "server_policy")
    await c.bind(
        t, "server_policy", await c.upload(t, "server_policy", cert_material(versions.material()))
    )
    await c.rollback(t, "server_policy", previous)
    assert fw.policy["certificate"] == "www-old"
    assert fw.policy["intermediate-certificate-group"] == "old-group"
    with pytest.raises(ConnectorError) as exc:
        await c.rollback(t, "server_policy", DeviceBinding(service="server_policy"))
    assert exc.value.code == DEVICE_UNSUPPORTED
    with pytest.raises(ConnectorError) as exc:
        await c.rollback(
            t, "server_policy", DeviceBinding(service="server_policy", object_name="missing")
        )
    assert exc.value.code == DEVICE_REJECTED


async def test_bind_without_effect_is_an_error(fw: FakeFortiWeb, versions: Versions) -> None:
    c = connector()
    obj = await c.upload(target(fw), "server_policy", cert_material(versions.material()))
    fw.bind_noop = True
    with pytest.raises(ConnectorError) as exc:
        await c.bind(target(fw), "server_policy", obj)
    assert exc.value.code == "device_api_error"


async def test_cleanup_deletes_only_its_own_unreferenced_objects(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    c = connector()
    install_old(fw, versions)
    # By hand: unmarked, must stay.
    fw.add_local("manual", versions.other, versions.other_key)
    # Imported by CertRoboX earlier: marked; one still used by another policy. One group named
    # before WP-2d (the object's name), one after (F-1): both go with their certificate.
    fw.add_local("www-a-20260101", versions.old, versions.old_key, MARKER)
    fw.groups["www-a-20260101"] = ["Inter_Cert_1"]
    fw.add_local("www-b-20260201", versions.old, versions.old_key, MARKER)
    fw.groups["www-b-20260201_chaincagrp"] = ["Inter_Cert_1"]
    fw.add_local("www-used-20260301", versions.old, versions.old_key, MARKER)
    fw.policies["other"] = {**fw.policy, "name": "other", "certificate": "www-used-20260301"}
    t = target(fw)
    obj = await c.upload(t, "server_policy", cert_material(versions.material()))
    await c.bind(t, "server_policy", obj)
    keep = [DeviceBinding(service="server_policy", object_name=obj.object_name)]
    assert sorted(await c.cleanup(t, "server_policy", keep)) == [
        "www-a-20260101",
        "www-b-20260201",
    ]
    assert set(fw.local) == {FACTORY, "www-old", "manual", "www-used-20260301", obj.object_name}
    # Their groups went with them; the bound one stays.
    assert set(fw.groups) == {"old-group", group_name(obj.object_name)}


# --- pins and errors ----------------------------------------------------------------------------


async def test_pins_are_checked_before_the_login_is_sent(fw: FakeFortiWeb) -> None:
    c = connector()
    for pins in (("ab" * 32,), ()):
        with pytest.raises(ConnectorError) as exc:
            await c.read_binding(target(fw, pins=pins), "server_policy")
        assert exc.value.code == DEVICE_TRUST_FAILED
    assert fw.requests == []


async def test_errors(fw: FakeFortiWeb, versions: Versions) -> None:
    c = connector()
    cases = [
        (target(fw, credential=credential_json(password="wrong" * 3)), DEVICE_AUTH_FAILED),
        (target(fw, credential="not json"), DEVICE_AUTH_FAILED),
        (target(fw, credential='{"username": "crx"}'), DEVICE_AUTH_FAILED),
        (target(fw, port=1), DEVICE_UNREACHABLE),
    ]
    for t, code in cases:
        with pytest.raises(ConnectorError) as exc:
            await c.read_binding(t, "server_policy")
        assert exc.value.code == code, t
        for text in (str(exc.value), exc.value.detail or ""):
            secrets_absent(text)
            assert "wrong" not in text
    # A profile without the permission: FortiWeb answers 421.
    fw.forbidden.add("cmdb/system/certificate.intermediate-certificate")
    with pytest.raises(ConnectorError) as exc:
        await c.upload(target(fw), "server_policy", cert_material(versions.material()))
    assert exc.value.code == DEVICE_REJECTED
    assert exc.value.detail == (
        "permission denied or source not a trusted host:"
        " GET cmdb/system/certificate.intermediate-certificate"
    )


# --- through the agent: the four scenarios, both services ---------------------------------------


@pytest.mark.parametrize("service", ["server_policy", "sni"])
async def test_success(fw: FakeFortiWeb, versions: Versions, service: str) -> None:
    # With an SNI entry for the checked name, the entry's certificate is what clients get:
    # the policy's own one is checked without SNI configured.
    install_old(fw, versions, sni=service == "sni")
    result = await agent().run(job(versions, fw, service))
    assert result.outcome is Outcome.SUCCESS, result
    assert fw.serving(SERVICE_HOST).fingerprint == versions.material().fingerprint
    assert result.previous is not None
    assert result.previous.object_name == "www-old"
    no_secrets(result)


@pytest.mark.parametrize("service", ["server_policy", "sni"])
async def test_rolled_back(fw: FakeFortiWeb, versions: Versions, service: str) -> None:
    install_old(fw, versions, sni=service == "sni")
    result = await agent().run(job(versions, fw, service, faults=[Fault.POSTCHECK_MISMATCH]))
    assert result.outcome is Outcome.ROLLED_BACK, result
    bound = fw.policy if service == "server_policy" else fw.member()
    cert_key, group_key = (
        ("certificate", "intermediate-certificate-group")
        if service == "server_policy"
        else ("local-cert", "inter-group")
    )
    assert (bound[cert_key], bound[group_key]) == ("www-old", "old-group")
    assert fw.serving(SERVICE_HOST).fingerprint == fw.local["www-old"].fingerprint
    no_secrets(result)


@pytest.mark.parametrize("service", ["server_policy", "sni"])
async def test_rollback_failed(fw: FakeFortiWeb, versions: Versions, service: str) -> None:
    install_old(fw, versions, sni=service == "sni")
    result = await agent().run(
        job(versions, fw, service, faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK])
    )
    assert result.outcome is Outcome.ROLLBACK_FAILED, result
    no_secrets(result)


async def test_unreachable_before_the_push(fw: FakeFortiWeb, versions: Versions) -> None:
    result = await agent().run(job(versions, fw, port=1))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert fw.requests == []


async def test_bind_without_effect_is_rolled_back_or_failed(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    install_old(fw, versions)
    fw.bind_noop = True
    result = await agent().run(job(versions, fw))
    assert result.outcome is not Outcome.SUCCESS, result
    assert fw.policy["certificate"] == "www-old"


# --- HA guard: only the primary takes changes (2026-12-17) ----------------------------------------


@pytest.mark.parametrize("state", [None, "In sync"])
async def test_standalone_or_ha_primary_is_written(
    fw: FakeFortiWeb, versions: Versions, state: str | None
) -> None:
    fw.ha_state = state
    install_old(fw, versions)
    result = await agent().run(job(versions, fw))
    assert result.outcome is Outcome.SUCCESS, result
    assert any(p.endswith("/system/status.hastatus") for m, p, _, _ in fw.requests if m == "GET")


@pytest.mark.parametrize("service", ["server_policy", "sni", "management"])
async def test_ha_secondary_is_refused_before_any_change(
    fw: FakeFortiWeb, versions: Versions, service: str
) -> None:
    fw.ha_state = "Secondary"
    install_old(fw, versions, sni=service == "sni")
    result = await agent().run(job(versions, fw, service))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert result.code == DEVICE_REJECTED
    assert not any(method != "GET" for method, _, _, _ in fw.requests)
    # Push, remove and cleanup jobs all read the binding first.
    with pytest.raises(ConnectorError) as exc:
        await connector().read_binding(target(fw), "server_policy")
    assert exc.value.code == DEVICE_REJECTED
    assert "HA secondary" in (exc.value.detail or "")


# --- the administrative GUI certificate (W2-j) ----------------------------------------------------


def install_old_gui(fw: FakeFortiWeb, versions: Versions) -> str:
    """The GUI already uses a certificate imported by hand."""
    fw.add_admin("gui-old", versions.old, versions.old_key)
    fw.bind_gui("gui-old")
    return "gui-old"


async def test_management_read_binding(fw: FakeFortiWeb, versions: Versions) -> None:
    c = connector()
    binding = await c.read_binding(target(fw, {}), "management")
    # The API presents the GUI certificate: its fingerprint comes from the pinned connection.
    # R-d: while it is the factory one, it is reported for the cleanup after a removal.
    assert binding == DeviceBinding(
        service="management",
        object_name=FACTORY_CERT,
        fingerprint=fw.factory.fingerprint,
        details={DEFAULT_FINGERPRINT_DETAIL: fw.factory.fingerprint, GROUP_DETAIL: ""},
    )
    install_old_gui(fw, versions)
    binding = await c.read_binding(target(fw, {}), "management")
    assert (binding.object_name, binding.fingerprint) == ("gui-old", fw.gui.fingerprint)
    assert binding.details == {GROUP_DETAIL: ""}


async def test_management_upload_and_bind(fw: FakeFortiWeb, versions: Versions) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(fw, {}, pins=(fw.factory.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    name = new.object_name()
    group = group_name(name)
    assert obj.details == {GROUP_DETAIL: group}
    # The GUI store, not the policy store.
    assert name in fw.admin_local
    assert name not in fw.local
    assert fw.admin_local[name].comment == MARKER
    # The GUI's own uploads (lab write probe v3, 2026-12-18): a PFX with a one-time password,
    # named after its file, and the intermediate, named by FortiWeb, into the group.
    assert fw.imported == [{"name": name, "type": "PKCS12Certificate", "encrypted": True}]
    assert fw.admin_cas == {"Inter_Cert_1": versions.pki.inter}
    assert fw.admin_groups == {group: ["Inter_Cert_1"]}
    assert fw.intermediates == {}
    writes = [(m, p) for m, p, _, _ in fw.requests if m == "POST"]
    assert ("POST", "/api/v2.0/system/admin.certlocal") in writes
    assert ("POST", "/api/v2.0/system/admin.inter_cert") in writes
    assert not any(p.startswith("/api/v2.0/cmdb/system/admin-certificate.local") for _, p in writes)
    # The store tells nothing about an intermediate's content: another version uploads its
    # chain again, into its own group.
    other = cert_material(versions.material(cert=versions.old))
    await c.upload(t, "management", other)
    assert set(fw.admin_cas) == {"Inter_Cert_1", "Inter_Cert_2"}
    assert fw.admin_groups[group_name(other.object_name())] == ["Inter_Cert_2"]

    await c.bind(t, "management", obj)
    assert (fw.https_certificate, fw.https_intermediate) == (name, group)
    assert fw.gui.fingerprint == new.fingerprint


async def test_management_bind_when_the_connection_drops(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(fw, {}, pins=(fw.factory.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    fw.drop_on_bind = True
    # The answer is lost; the setting is read again and names the new object.
    await c.bind(t, "management", obj)
    assert fw.https_certificate == obj.object_name
    # Rolled back to the factory certificate, which this job does not pin: reading again fails
    # the pins, which means the setting changed (the agent's TLS check tells the rest).
    await c.rollback(
        target(fw, {}, pins=(new.fingerprint,)),
        "management",
        DeviceBinding(service="management", object_name=FACTORY_CERT),
    )
    assert fw.https_certificate == FACTORY_CERT


async def test_management_cleanup(fw: FakeFortiWeb, versions: Versions) -> None:
    c = connector()
    fw.add_admin("manual", versions.other, versions.other_key)
    fw.add_admin("gui-a-20260101", versions.old, versions.old_key, MARKER)
    # Uploaded with the old version, and one that a group set up by hand also holds.
    fw.admin_cas.update({"Inter_Cert_7": versions.pki.inter, "Inter_Cert_8": versions.pki.inter})
    fw.admin_groups["gui-a-20260101"] = ["Inter_Cert_7", "Inter_Cert_8"]
    fw.admin_groups["by-hand"] = ["Inter_Cert_8"]
    new = cert_material(versions.material())
    t = target(fw, {}, pins=(fw.factory.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    await c.bind(t, "management", obj)
    keep = [DeviceBinding(service="management", object_name=obj.object_name)]
    assert await c.cleanup(t, "management", keep) == ["gui-a-20260101"]
    assert set(fw.admin_local) == {FACTORY_CERT, "manual", obj.object_name}
    group = group_name(obj.object_name)
    assert set(fw.admin_groups) == {group, "by-hand"}
    # The old group's intermediates went with it, except the one still in use.
    assert set(fw.admin_cas) == {"Inter_Cert_8", *fw.admin_groups[group]}


async def test_management_reuse_keeps_its_group(fw: FakeFortiWeb, versions: Versions) -> None:
    """Our object of that name is reused with the intermediates its group already holds."""
    c = connector()
    new = cert_material(versions.material())
    t = target(fw, {}, pins=(fw.factory.fingerprint, new.fingerprint))
    first = await c.upload(t, "management", new)
    again = await c.upload(t, "management", new)
    assert again == first
    assert len(fw.imported) == 1
    assert fw.admin_cas == {"Inter_Cert_1": versions.pki.inter}
    # Without the group (deleted by hand), the chain is uploaded again.
    group = group_name(first.object_name)
    del fw.admin_groups[group]
    await c.upload(t, "management", new)
    assert fw.admin_groups == {group: ["Inter_Cert_2"]}


async def test_reuse_keeps_a_group_named_before_wp2d(fw: FakeFortiWeb, versions: Versions) -> None:
    """An object pushed before M5 WP-2d has a group of its own name: reused as it is, with no
    second group under the new name (F-1)."""
    c = connector()
    new = cert_material(versions.material())
    t = target(fw, {}, pins=(fw.factory.fingerprint, new.fingerprint))
    first = await c.upload(t, "management", new)
    name = first.object_name
    fw.admin_groups[name] = fw.admin_groups.pop(group_name(name))
    again = await c.upload(t, "management", new)
    assert again.details == {GROUP_DETAIL: name}
    assert set(fw.admin_groups) == {name}
    assert fw.admin_cas == {"Inter_Cert_1": versions.pki.inter}
    # The policy store too.
    policy = await c.upload(target(fw), "server_policy", new)
    fw.groups[name] = fw.groups.pop(group_name(name))
    assert (await c.upload(target(fw), "server_policy", new)).details == {GROUP_DETAIL: name}
    assert policy.object_name == name
    assert set(fw.groups) == {name}


async def test_management_failed_import_drops_its_intermediates(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(fw, {}, pins=(fw.factory.fingerprint, new.fingerprint))
    fw.forbidden.add("system/admin.certlocal")
    with pytest.raises(ConnectorError) as exc:
        await c.upload(t, "management", new)
    assert exc.value.code == DEVICE_REJECTED
    assert fw.admin_cas == {}
    assert fw.admin_groups == {}
    assert ("DELETE", "/api/v2.0/cmdb/system/admin-certificate.intermediate-ca") in {
        (m, p) for m, p, _, _ in fw.requests
    }


async def test_management_success(fw: FakeFortiWeb, versions: Versions) -> None:
    result = await agent().run(job(versions, fw, "management"))
    assert result.outcome is Outcome.SUCCESS, result
    assert fw.gui.fingerprint == versions.material().fingerprint
    assert result.previous is not None
    assert result.previous.object_name == FACTORY_CERT
    no_secrets(result)


async def test_management_waits_for_the_gui_to_restart(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    """The HTTPS service restarts after the GUI certificate changes (lab 2026-12-19, 8.0.8):
    the push and its rollback wait for it instead of failing on the dropped connections."""
    fw.restart_on_bind = 4
    result = await agent().run(job(versions, fw, "management"))
    assert result.outcome is Outcome.SUCCESS, result
    assert fw.gui.fingerprint == versions.material().fingerprint
    no_secrets(result)


async def test_management_rollback_waits_for_the_gui_to_restart(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    fw.restart_on_bind = 4
    result = await agent().run(job(versions, fw, "management", faults=[Fault.POSTCHECK_MISMATCH]))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert fw.https_certificate == FACTORY_CERT
    assert fw.gui is fw.factory
    no_secrets(result)


async def test_management_change_is_sent_again_while_the_gui_refuses_connections(
    fw: FakeFortiWeb, versions: Versions, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A rollback right after a failed bind: the HTTPS service still refuses connections, so
    nothing was sent; the change goes out once it accepts them again."""
    c = connector()
    install_old_gui(fw, versions)
    t = target(fw, {}, pins=(fw.gui.fingerprint, fw.factory.fingerprint))
    real = c._call
    refused = 2

    async def call(target: TargetInfo, method: str, path: str, **kwargs: Any) -> Any:
        nonlocal refused
        if method == "PUT" and refused:
            refused -= 1
            raise ConnectorError(DEVICE_UNREACHABLE)
        return await real(target, method, path, **kwargs)

    monkeypatch.setattr(c, "_call", call)
    await c.rollback(t, "management", DeviceBinding(service="management", object_name=FACTORY_CERT))
    assert refused == 0
    assert fw.https_certificate == FACTORY_CERT


async def test_management_gives_up_when_the_gui_does_not_come_back(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    c = connector(gui_wait=0.2)
    new = cert_material(versions.material())
    t = target(fw, {}, pins=(fw.factory.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    fw.restart_on_bind = 10_000
    with pytest.raises(ConnectorError) as exc:
        await c.bind(t, "management", obj)
    assert exc.value.code == DEVICE_TIMEOUT
    assert fw.https_certificate == obj.object_name


async def test_management_rolled_back(fw: FakeFortiWeb, versions: Versions) -> None:
    result = await agent().run(job(versions, fw, "management", faults=[Fault.POSTCHECK_MISMATCH]))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert fw.https_certificate == FACTORY_CERT
    assert fw.gui is fw.factory
    no_secrets(result)


async def test_management_rollback_failed(fw: FakeFortiWeb, versions: Versions) -> None:
    result = await agent().run(
        job(versions, fw, "management", faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK])
    )
    assert result.outcome is Outcome.ROLLBACK_FAILED, result
    no_secrets(result)


async def test_management_unreachable_before_the_push(fw: FakeFortiWeb, versions: Versions) -> None:
    result = await agent().run(job(versions, fw, "management", port=1))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert fw.requests == []


async def test_remove_binds_the_factory_certificate(fw: FakeFortiWeb, versions: Versions) -> None:
    """WP-7 / W2-f: back to ``defaulthttpscert``. The factory fingerprint was reported while
    it was bound (before the first push), but a removal reads the binding afresh: the cleanup
    cannot connect to the factory certificate it does not trust, so the object stays (a
    warning only), as for a FortiGate whose factory certificate cannot be read."""
    assert (await agent().run(job(versions, fw, "management"))).outcome is Outcome.SUCCESS
    pushed = versions.material().fingerprint
    result = await agent().run_remove(remove_job(fw, [pushed]))
    assert result.outcome is Outcome.SUCCESS, result
    assert fw.https_certificate == FACTORY_CERT
    assert fw.gui is fw.factory
    assert result.warnings == ["cleanup_failed"]
    no_secrets(result)


async def test_remove_refuses_someone_elses_certificate(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    install_old_gui(fw, versions)
    result = await agent().run_remove(remove_job(fw, [versions.material().fingerprint]))
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_NOT_OURS)
    assert fw.https_certificate == "gui-old"


# --- inventory and removal when unused (M5 WP-2b) -------------------------------------------


def discover_job(fw: FakeFortiWeb, *, pins: Sequence[str] | None = None) -> DiscoverJobMessage:
    now = datetime.now(UTC)
    return DiscoverJobMessage(
        job_id=uuid.uuid4(),
        issued_at=now,
        deadline=now + timedelta(minutes=1),
        discover=DiscoverPayload(
            target=TargetSpec(
                kind="fortiweb",
                host=HOST,
                port=fw.port,
                ip="127.0.0.1",
                params={},
                credential=Secret(credential_json()),
                tls_pins=list(pins if pins is not None else [fw.management.fingerprint]),
            )
        ),
    )


def remove_unused_job(
    fw: FakeFortiWeb,
    service: str,
    fingerprints: Sequence[str],
    objects: Sequence[str],
    scope: Mapping[str, str] | None = None,
) -> RemoveJobMessage:
    now = datetime.now(UTC)
    return RemoveJobMessage(
        job_id=uuid.uuid4(),
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=TargetSpec(
                kind="fortiweb",
                host=HOST,
                port=fw.port,
                ip="127.0.0.1",
                params={},
                credential=Secret(credential_json()),
                tls_pins=[fw.management.fingerprint],
                scope=dict(
                    scope
                    if scope is not None
                    else POLICY_SCOPE
                    if service == "server_policy"
                    else SNI_SCOPE
                ),
            ),
            service=service,
            fingerprints=list(fingerprints),
            objects=list(objects),
        ),
    )


async def pushed_to_policy(fw: FakeFortiWeb, versions: Versions) -> str:
    result = await agent().run(job(versions, fw))
    assert result.outcome is Outcome.SUCCESS, result
    return str(fw.policy["certificate"])


async def test_inventory_lists_policies_snis_and_certificates(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    name = await pushed_to_policy(fw, versions)
    fw.add_sni(SERVICE_HOST, name)
    fw.policies["plain-http"] = {"name": "plain-http", "ssl": "disable", "certificate": ""}
    found = await connector().inventory(target(fw))

    policies = {o.scope["policy"]: o for o in found.scopes["server_policy"]}
    assert policies[POLICY].details == {"certificate": name, "sni": SNI_NAME}
    assert policies[POLICY].unsupported is None
    assert policies["plain-http"].unsupported == "no_https"
    [entry] = found.scopes["sni"]
    assert entry.scope == SNI_SCOPE
    assert entry.details == {"certificate": name}
    # N3: which server policies use the SNI configuration.
    assert entry.used_by == (POLICY,)

    objects = {o.name: o for o in found.objects}
    assert objects[name].managed
    assert objects[name].references == 2
    assert objects[name].used_by == (POLICY, f"{SNI_NAME} / {SERVICE_HOST}")
    # The device does not list its hidden default certificate.
    assert FACTORY not in objects
    assert not found.truncated


async def test_inventory_refused_on_an_ha_secondary(fw: FakeFortiWeb) -> None:
    fw.ha_state = "Secondary"
    with pytest.raises(ConnectorError) as raised:
        await connector().inventory(target(fw))
    assert raised.value.code == DEVICE_REJECTED


async def test_discover_job_reads_through_the_agent(fw: FakeFortiWeb, versions: Versions) -> None:
    name = await pushed_to_policy(fw, versions)
    raw = await agent().handle(discover_job(fw).model_dump_json(context={REVEAL: True}))
    result = ResultMessage.model_validate_json(raw)
    # The test agent's policy allows push jobs only.
    assert (result.outcome, result.code) == (Outcome.REJECTED, "job_type_not_allowed")

    before = len(fw.requests)
    result = await agent().run_discover(discover_job(fw))
    assert result.outcome is Outcome.SUCCESS, result
    assert result.inventory is not None
    assert [o.scope for o in result.inventory.scopes["server_policy"]] == [POLICY_SCOPE]
    assert name in {o.name for o in result.inventory.objects}
    assert [s.step.value for s in result.steps] == ["policy", "inventory"]
    no_secrets(result)
    # Read-only.
    assert {method for method, *_ in fw.requests[before:]} == {"GET"}


async def test_discover_job_needs_the_pin(fw: FakeFortiWeb) -> None:
    result = await agent().run_discover(discover_job(fw, pins=["0" * 64]))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_TRUST_FAILED)
    assert result.inventory is None
    assert fw.requests == []


async def test_remove_unused_refused_while_the_policy_uses_it(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    name = await pushed_to_policy(fw, versions)
    fingerprint = versions.material().fingerprint
    result = await agent().run_remove(remove_unused_job(fw, "server_policy", [fingerprint], [name]))
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_STILL_BOUND)
    assert name in fw.local
    assert fw.policy["certificate"] == name


async def test_remove_unused_refused_while_an_sni_entry_uses_it(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    name = await pushed_to_policy(fw, versions)
    fw.add_sni(SERVICE_HOST, name)
    # Someone switched the policy back by hand; the SNI entry still uses the certificate.
    fw.policy["certificate"] = FACTORY
    result = await agent().run_remove(
        remove_unused_job(fw, "server_policy", [versions.material().fingerprint], [name])
    )
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_STILL_USED)
    assert name in fw.local
    # The read is reported, to show who uses it.
    assert result.inventory is not None
    [obj] = [o for o in result.inventory.objects if o.name == name]
    assert obj.used_by == [f"{SNI_NAME} / {SERVICE_HOST}"]


async def test_remove_unused_deletes_the_certificate_and_its_group(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    name = await pushed_to_policy(fw, versions)
    assert group_name(name) in fw.groups
    fw.policy.update({"certificate": FACTORY, "intermediate-certificate-group": ""})
    result = await agent().run_remove(
        remove_unused_job(fw, "server_policy", [versions.material().fingerprint], [name])
    )
    assert (result.outcome, result.code) == (Outcome.SUCCESS, None), result
    assert name in result.deleted
    assert name not in fw.local
    assert group_name(name) not in fw.groups
    # Nothing was bound: the policy keeps what it uses.
    assert fw.policy["certificate"] == FACTORY
    assert [s.step.value for s in result.steps] == [
        "policy",
        "read_binding",
        "inventory",
        "cleanup",
    ]
    no_secrets(result)


async def test_remove_unused_when_the_policy_is_gone(fw: FakeFortiWeb, versions: Versions) -> None:
    name = await pushed_to_policy(fw, versions)
    del fw.policies[POLICY]
    result = await agent().run_remove(
        remove_unused_job(fw, "server_policy", [versions.material().fingerprint], [name])
    )
    assert result.outcome is Outcome.SUCCESS, result
    assert REMOVE_SCOPE_GONE in [s.code for s in result.steps]
    assert name not in fw.local


def keeping(job: RemoveJobMessage, *names: str) -> RemoveJobMessage:
    """``job`` with the objects another binding of the target keeps (M5 WP-3c, C-1)."""
    also = [BindingRecord(service="sni", object_name=name) for name in names]
    return job.model_copy(update={"remove": job.remove.model_copy(update={"also_keep": also})})


async def test_remove_unused_leaves_what_another_binding_keeps(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    """The SNI binding pushed the same certificate (same object): it is not the policy
    binding's to delete, even though the SNI entry uses it."""
    name = await pushed_to_policy(fw, versions)
    fw.add_sni(SERVICE_HOST, name)
    fw.policy.update({"certificate": FACTORY, "intermediate-certificate-group": ""})
    job = remove_unused_job(fw, "server_policy", [versions.material().fingerprint], [name])
    result = await agent().run_remove(keeping(job, name))
    assert (result.outcome, result.code) == (Outcome.SUCCESS, REMOVE_KEPT_FOR_OTHERS), result
    assert name in fw.local
    assert result.deleted == []
    assert "cleanup" not in [s.step.value for s in result.steps]


async def test_remove_unused_when_the_policy_is_gone_keeps_the_others(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    """With objects to keep, a policy that is gone still uses nothing (the Connector no longer
    takes a non-empty ``keep`` for "not a removal")."""
    name = await pushed_to_policy(fw, versions)
    fw.add_local("sni-previous", versions.old, versions.old_key, MARKER)
    del fw.policies[POLICY]
    job = remove_unused_job(fw, "server_policy", [versions.material().fingerprint], [name])
    result = await agent().run_remove(keeping(job, "sni-previous"))
    assert (result.outcome, result.code) == (Outcome.SUCCESS, None), result
    assert name not in fw.local
    assert "sni-previous" in fw.local
    assert result.deleted == [name]


async def test_remove_unused_with_nothing_left_on_the_device(fw: FakeFortiWeb) -> None:
    fw.add_sni(SERVICE_HOST, FACTORY)
    result = await agent().run_remove(
        remove_unused_job(fw, "sni", ["a" * 64], ["already-gone-20270101"])
    )
    assert (result.outcome, result.code) == (Outcome.SUCCESS, REMOVE_NOTHING_LEFT)
    assert result.deleted == []


# --- ADOMs (M5 WP-2i): from the documentation, not verified on a device --------------------------

ADOM = "adom-a"
ADOM_POLICY = {"policy": POLICY, "adom": ADOM}


def logins_by_path(fw: FakeFortiWeb) -> set[tuple[str, str]]:
    """(``hastatus`` or ``other``, the login's ``vdom``) of every request so far."""
    return {
        ("hastatus" if path.endswith("/system/status.hastatus") else "other", vdom)
        for (_, path, _, _), vdom in zip(fw.requests, fw.logins, strict=True)
    }


def install_old_in_adom(fw: FakeFortiWeb, versions: Versions) -> str:
    """The ADOM's policy uses a certificate imported by hand; the HTTPS service presents it."""
    fw.add_adom(ADOM)
    fw.add_local("www-old", versions.old, versions.old_key)
    fw.adoms[ADOM].policies[POLICY]["certificate"] = "www-old"
    fw.serve_adom = ADOM
    return "www-old"


def test_adom_scope_and_target_list() -> None:
    # A-1: empty and root are the same place as a binding made before ADOMs.
    for scope in ({"policy": POLICY, "adom": ""}, {"policy": POLICY, "adom": "root"}):
        assert validate_scope(DEFINITION, "server_policy", scope) == POLICY_SCOPE
    assert validate_scope(DEFINITION, "server_policy", {"policy": POLICY, "adom": f" {ADOM} "}) == (
        ADOM_POLICY
    )
    assert validate_scope(DEFINITION, "sni", {**SNI_SCOPE, "adom": ADOM}) == {
        **SNI_SCOPE,
        "adom": ADOM,
    }
    for bad in ("has space", "-lead", "x" * 32, 'a"b', "a/b"):
        with pytest.raises(DefinitionError):
            validate_scope(DEFINITION, "server_policy", {"policy": POLICY, "adom": bad})

    # A-4 (b): the target's ADOM list, kept as typed without repeats and spaces (WP-2j: root
    # too, so the owner sees what was set); empty is stored as root (WP-2k), which is also the
    # default the target form starts with.
    for empty in ({}, {"adoms": ""}, {"adoms": " , "}):
        assert validate_params(DEFINITION, empty) == {"adoms": "root"}
    assert DEFINITION.params.model_json_schema()["properties"]["adoms"]["default"] == "root"
    assert validate_params(DEFINITION, {"adoms": f" {ADOM}, root,b2,{ADOM}"}) == {
        "adoms": f"{ADOM},root,b2"
    }
    assert validate_params(DEFINITION, {"adoms": "root, root"}) == {"adoms": "root"}
    # At most 16 besides root.
    sixteen = ",".join(f"a{i}" for i in range(16))
    assert validate_params(DEFINITION, {"adoms": f"root,{sixteen}"})["adoms"].startswith("root,")
    for bad_list in ("bad name", ",".join(f"a{i}" for i in range(17))):
        with pytest.raises(DefinitionError):
            validate_params(DEFINITION, {"adoms": bad_list})
    assert target_adoms({}) == ["root"]
    assert target_adoms({"adoms": "root"}) == ["root"]
    # root is read first, once, wherever it is listed.
    assert target_adoms({"adoms": f"{ADOM},root,b2"}) == ["root", ADOM, "b2"]
    with pytest.raises(ConnectorError) as exc:
        target_adoms({"adoms": "bad name"})
    assert exc.value.code == DEVICE_INVALID_PARAMS


async def test_bindings_without_an_adom_log_in_to_root(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    install_old(fw, versions)
    result = await agent().run(job(versions, fw))
    assert result.outcome is Outcome.SUCCESS, result
    assert set(fw.logins) == {"root"}


async def test_every_request_of_an_adom_binding_logs_in_to_it(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    """A-2 / A-3: reads, the upload, the bind and the HA check; only the HA check is root."""
    install_old_in_adom(fw, versions)
    c = connector()
    t = target(fw, ADOM_POLICY)
    previous = await c.read_binding(t, "server_policy")
    assert previous.object_name == "www-old"
    obj = await c.upload(t, "server_policy", cert_material(versions.material()))
    await c.bind(t, "server_policy", obj)
    assert fw.adoms[ADOM].policies[POLICY]["certificate"] == obj.object_name
    # root's policy of the same name is another policy.
    assert fw.policy["certificate"] == FACTORY
    assert logins_by_path(fw) == {("hastatus", "root"), ("other", ADOM)}


@pytest.mark.parametrize(
    ("faults", "outcome"),
    [
        ((), Outcome.SUCCESS),
        ((Fault.POSTCHECK_MISMATCH,), Outcome.ROLLED_BACK),
        ((Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK), Outcome.ROLLBACK_FAILED),
    ],
)
async def test_adom_scenarios(
    fw: FakeFortiWeb, versions: Versions, faults: tuple[Fault, ...], outcome: Outcome
) -> None:
    old = install_old_in_adom(fw, versions)
    result = await agent().run(job(versions, fw, faults=faults, scope=ADOM_POLICY))
    assert result.outcome is outcome, result
    bound = fw.adoms[ADOM].policies[POLICY]["certificate"]
    if outcome is Outcome.SUCCESS:
        assert fw.serving(SERVICE_HOST).fingerprint == versions.material().fingerprint
        assert result.previous is not None
        assert result.previous.object_name == old
    elif outcome is Outcome.ROLLED_BACK:
        assert bound == old
    else:
        assert bound != old
    assert fw.policy["certificate"] == FACTORY
    assert logins_by_path(fw) <= {("hastatus", "root"), ("other", ADOM)}
    no_secrets(result)


async def test_adom_unreachable_before_the_push(fw: FakeFortiWeb, versions: Versions) -> None:
    install_old_in_adom(fw, versions)
    result = await agent().run(job(versions, fw, port=1, scope=ADOM_POLICY))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert fw.requests == []


async def test_an_adom_the_device_does_not_have_is_refused(fw: FakeFortiWeb) -> None:
    with pytest.raises(ConnectorError) as exc:
        await connector().read_binding(
            target(fw, {"policy": POLICY, "adom": "missing"}), "server_policy"
        )
    assert exc.value.code == DEVICE_AUTH_FAILED
    secrets_absent(str(exc.value))


async def test_adom_cleanup_keeps_what_other_policies_use(
    fw: FakeFortiWeb, versions: Versions
) -> None:
    """A-5: the same rules inside the ADOM; a certificate root's policy uses stays."""
    install_old_in_adom(fw, versions)
    fw.add_local("www-a-20260101", versions.old, versions.old_key, MARKER)
    fw.add_local("www-used-20260301", versions.old, versions.old_key, MARKER)
    fw.policy["certificate"] = "www-used-20260301"
    c = connector()
    t = target(fw, ADOM_POLICY)
    obj = await c.upload(t, "server_policy", cert_material(versions.material()))
    await c.bind(t, "server_policy", obj)
    keep = [DeviceBinding(service="server_policy", object_name=obj.object_name)]
    assert await c.cleanup(t, "server_policy", keep) == ["www-a-20260101"]
    assert {"www-used-20260301", "www-old", obj.object_name} <= set(fw.local)
    assert set(fw.logins) == {ADOM}


async def test_adom_remove_when_unused(fw: FakeFortiWeb, versions: Versions) -> None:
    """A-5: the usage check also reads the binding's own ADOM, listed on the target or not."""
    install_old_in_adom(fw, versions)
    result = await agent().run(job(versions, fw, scope=ADOM_POLICY))
    assert result.outcome is Outcome.SUCCESS, result
    name = str(fw.adoms[ADOM].policies[POLICY]["certificate"])
    fingerprint = versions.material().fingerprint

    def removal() -> RemoveJobMessage:
        # A job's credential is wiped once used: one job per run.
        return remove_unused_job(fw, "server_policy", [fingerprint], [name], ADOM_POLICY)

    result = await agent().run_remove(removal())
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_STILL_BOUND)
    assert name in fw.local

    policies = fw.adoms[ADOM].policies
    policies[POLICY].update({"certificate": FACTORY, "intermediate-certificate-group": ""})
    # Another policy of the ADOM still uses it.
    policies["other"] = {**default_policy("other"), "certificate": name}
    result = await agent().run_remove(removal())
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_STILL_USED)
    assert result.inventory is not None
    [obj] = [o for o in result.inventory.objects if o.name == name]
    assert obj.used_by == [f"{ADOM}: other"]

    del policies["other"]
    result = await agent().run_remove(removal())
    assert (result.outcome, result.code) == (Outcome.SUCCESS, None), result
    assert name in result.deleted
    assert name not in fw.local
    assert group_name(name) not in fw.groups


async def test_inventory_reads_every_listed_adom(fw: FakeFortiWeb, versions: Versions) -> None:
    """A-4 (b): root, then each listed ADOM with its own login; options carry the ADOM."""
    name = await pushed_to_policy(fw, versions)
    fw.add_adom(ADOM)
    fw.adoms[ADOM].policies[POLICY]["certificate"] = name
    fw.adoms[ADOM].policies["only-here"] = default_policy("only-here")
    before = len(fw.requests)
    found = await connector().inventory(target(fw, params={"adoms": ADOM}))

    assert [o.scope for o in found.scopes["server_policy"]] == [
        POLICY_SCOPE,
        ADOM_POLICY,
        {"policy": "only-here", "adom": ADOM},
    ]
    # Each option is a scope a binding can take as it is.
    for option in found.scopes["server_policy"]:
        assert validate_scope(DEFINITION, "server_policy", option.scope) == option.scope
    objects = {o.name: o for o in found.objects}
    assert objects[name].used_by == (POLICY, f"{ADOM}: {POLICY}")
    assert objects[name].references == 2
    assert len(found.objects) == len(objects)
    assert set(fw.logins[before:]) == {"root", ADOM}
    assert {method for method, *_ in fw.requests[before:]} == {"GET"}

    # Without the list: root only, as before WP-2i.
    before = len(fw.requests)
    found = await connector().inventory(target(fw))
    assert [o.scope for o in found.scopes["server_policy"]] == [POLICY_SCOPE]
    assert set(fw.logins[before:]) == {"root"}


async def test_inventory_with_an_adom_the_device_does_not_have(fw: FakeFortiWeb) -> None:
    with pytest.raises(ConnectorError) as exc:
        await connector().inventory(target(fw, params={"adoms": "missing"}))
    assert exc.value.code == DEVICE_AUTH_FAILED
