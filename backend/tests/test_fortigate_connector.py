"""FortiGate management Connector (M4 WP-6) against the in-process fake (``tests.fortigate_fake``).

The four scenarios of ``.claude/rules/connectors.md`` (success, rolled back, rollback failed,
unreachable before the push) run through the real agent; so do the removal of WP-7 (back to
the factory certificate, W6-f) and the pins (M4-Q16). The token and the PKCS#12 password never
show up in results, errors or details.
"""

import uuid
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.agent.confirm import CheckTools
from app.agent.policy import AgentPolicy
from app.agent.protocol import (
    BindingRecord,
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
from app.agent.runner import CLEANUP_FAILED, REMOVE_NOT_OURS, Agent, AgentDeps
from app.agent.secrets import Secret
from app.connectors.base import (
    DEFAULT_FINGERPRINT_DETAIL,
    DEVICE_API_ERROR,
    DEVICE_AUTH_FAILED,
    DEVICE_REJECTED,
    DEVICE_TRUST_FAILED,
    DEVICE_UNREACHABLE,
    DEVICE_UNSUPPORTED,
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
)
from app.connectors.fortigate import (
    DEFINITION,
    FACTORY_CERT,
    MARKER,
    FortiGateConnector,
    object_name,
)
from tests.agent_fixtures import Versions, allow_all, no_sleep, resolve_local
from tests.fortigate_fake import HOST, TOKEN, FakeFortiGate, credential_json


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def fg(tmp_path: Path) -> AsyncIterator[FakeFortiGate]:
    fake = FakeFortiGate(tmp_path)
    async with fake.serve():
        yield fake


def connector() -> FortiGateConnector:
    return FortiGateConnector(connect_timeout=2.0, timeout=5.0)


def target(
    fg: FakeFortiGate,
    *,
    pins: Sequence[str] | None = None,
    credential: str | None = None,
    port: int | None = None,
) -> TargetInfo:
    return TargetInfo(
        kind="fortigate",
        host=HOST,
        port=port or fg.port,
        address="127.0.0.1",
        params={},
        credential=Secret(credential or credential_json()),
        tls_pins=tuple(pins if pins is not None else (fg.serving.fingerprint,)),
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


def spec(fg: FakeFortiGate, pins: Sequence[str], port: int | None = None) -> TargetSpec:
    return TargetSpec(
        kind="fortigate",
        host=HOST,
        port=port or fg.port,
        ip="127.0.0.1",
        params={},
        credential=Secret(credential_json()),
        tls_pins=list(pins),
    )


def job(
    versions: Versions,
    fg: FakeFortiGate,
    *,
    faults: Sequence[Fault] = (),
    port: int | None = None,
) -> JobMessage:
    material = versions.material()
    now = datetime.now(UTC)
    return JobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-fortigate",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        push=PushPayload(
            # As the worker does for the management service: the pins plus the new fingerprint.
            target=spec(fg, [fg.serving.fingerprint, material.fingerprint], port),
            service="management",
            confirm=f"{HOST}@127.0.0.1:{port or fg.port}",
            material=material,
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
            faults=list(faults),
        ),
    )


def remove_job(fg: FakeFortiGate, fingerprints: Sequence[str]) -> RemoveJobMessage:
    now = datetime.now(UTC)
    return RemoveJobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-fortigate-remove",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=spec(fg, [fg.serving.fingerprint]),
            service="management",
            confirm=fg.confirm(),
            fingerprints=list(fingerprints),
            default=BindingRecord(service="management", object_name=FACTORY_CERT),
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
        ),
    )


def secrets_absent(text: str) -> None:
    assert TOKEN not in text


def no_secrets(result: ResultMessage) -> None:
    secrets_absent(result.model_dump_json())


def install_old(fg: FakeFortiGate, versions: Versions) -> str:
    """The admin interface already uses a certificate imported earlier (by hand)."""
    fg.add_local("www-old", versions.old, versions.old_key)
    fg.bind("www-old")
    return "www-old"


# --- registration ---------------------------------------------------------------------------


def test_registered_with_its_definition() -> None:
    assert default_devices().get("fortigate") is DEFINITION
    assert default_connectors().get("fortigate") is not None
    assert DEFINITION.default_port == 443
    # M5 WP-3 (W3-a, W3-e, W3-g): SSL VPN and authentication, per VDOM.
    assert DEFINITION.services == ("management", "sslvpn", "auth")
    assert DEFINITION.management_service == "management"
    assert not DEFINITION.rollback_by_reupload
    assert DEFINITION.factory_objects == {
        "management": FACTORY_CERT,
        "sslvpn": "Fortinet_Factory",
        "auth": "Fortinet_Factory",
    }
    assert set(DEFINITION.scopes) == {"sslvpn", "auth"}
    assert DEFINITION.inventory


def test_params_and_credential_format() -> None:
    assert validate_params(DEFINITION, {}) == {}
    with pytest.raises(DefinitionError):
        validate_params(DEFINITION, {"vdom": "root"})
    plain = credential_bytes(DEFINITION, {"api_token": TOKEN})
    assert bytes(plain) == credential_json().replace(" ", "").encode()
    # Nothing of the credential is public.
    assert credential_public(DEFINITION, {"api_token": TOKEN}) == {}
    for bad in (
        {"api_token": "short"},
        {"api_token": "x" * 20 + "\r\nInjected: 1"},
        {"api_token": TOKEN, "user": "admin"},
        {},
    ):
        with pytest.raises(DefinitionError) as exc:
            credential_bytes(DEFINITION, bad)
        assert TOKEN not in str(exc.value.fields)


def test_object_names_fit_fortios(versions: Versions) -> None:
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
    name = object_name(long)
    assert len(name) <= 35
    assert name.endswith(f"-{m.not_after:%Y%m%d}")


# --- the methods ------------------------------------------------------------------------------


async def test_read_binding(fg: FakeFortiGate, versions: Versions) -> None:
    c = connector()
    binding = await c.read_binding(target(fg), "management")
    assert (binding.object_name, binding.fingerprint) == (FACTORY_CERT, fg.factory.fingerprint)
    # R-d: the factory certificate's fingerprint, read over the pinned connection.
    assert binding.details == {DEFAULT_FINGERPRINT_DETAIL: fg.factory.fingerprint}
    install_old(fg, versions)
    binding = await c.read_binding(target(fg), "management")
    assert binding.object_name == "www-old"
    assert binding.details == {DEFAULT_FINGERPRINT_DETAIL: fg.factory.fingerprint}
    # The built-in self-sign cannot be downloaded: the fingerprint stays unknown.
    fg.no_download.update({"www-old", FACTORY_CERT})
    binding = await c.read_binding(target(fg), "management")
    assert (binding.object_name, binding.fingerprint) == ("www-old", None)
    assert binding.details == {}
    with pytest.raises(ConnectorError) as exc:
        await c.read_binding(target(fg), "captive")
    assert exc.value.code == DEVICE_UNSUPPORTED
    # Bearer token in the header only, never in the query string.
    assert all(r[3] and "access_token" not in r[2] for r in fg.requests)


async def test_upload_imports_marks_and_bind_switches(
    fg: FakeFortiGate, versions: Versions
) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(fg, pins=(fg.factory.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    assert obj.object_name == new.object_name()
    stored = fg.local[obj.object_name]
    assert stored.fingerprint == new.fingerprint
    assert stored.comments == MARKER
    # The intermediate goes to the CA store; the self-signed root does not.
    assert len(fg.cas) == 1
    (imported,) = fg.imported
    assert (imported["type"], imported["scope"]) == ("pkcs12", "global")
    # Not bound yet.
    assert fg.admin_cert == FACTORY_CERT
    await c.bind(t, "management", obj)
    assert fg.admin_cert == obj.object_name
    assert fg.serving.fingerprint == new.fingerprint
    await c.commit(t)


async def test_existing_ca_is_not_imported_again_and_names_are_not_overwritten(
    fg: FakeFortiGate, versions: Versions
) -> None:
    c = connector()
    new = cert_material(versions.material())
    fg.cas.append(versions.pki.inter)
    t = target(fg, pins=(fg.factory.fingerprint, new.fingerprint))
    await c.upload(t, "management", new)
    assert len(fg.cas) == 1
    assert not any(r[1].endswith("/ca/import") for r in fg.requests)
    # The list leaves ``ca`` empty: user CAs are downloaded, bundle roots are not.
    downloads = [r[2] for r in fg.requests if r[1].endswith("/certificate/download")]
    assert "mkey=CA_Cert_1&type=ca" in downloads
    assert not any("ACCVRAIZ1" in q for q in downloads)
    # W3-c: our own object with this very certificate is used again, not imported twice.
    again = await c.upload(t, "management", cert_material(versions.material()))
    assert again.object_name == new.object_name()
    assert len(fg.imported) == 1
    # Someone else's object of that name is never overwritten.
    fg.local[new.object_name()].comments = ""
    with pytest.raises(ConnectorError) as exc:
        await c.upload(t, "management", cert_material(versions.material()))
    assert exc.value.code == DEVICE_REJECTED
    assert len(fg.imported) == 1


async def test_second_push_with_the_same_intermediate(
    fg: FakeFortiGate, versions: Versions
) -> None:
    """Lab run 2026-12-10: the second push of the same CA failed with HTTP 500."""
    c = connector()
    first = cert_material(versions.material())
    t = target(fg, pins=(fg.factory.fingerprint, first.fingerprint))
    await c.upload(t, "management", first)
    # Another certificate from the same intermediate (another expiry date, so another name).
    second = cert_material(versions.material(cert=versions.old))
    obj = await c.upload(t, "management", second)
    assert len(fg.cas) == 1
    assert sum(r[1].endswith("/ca/import") for r in fg.requests) == 1
    assert fg.local[obj.object_name].fingerprint == second.fingerprint


async def test_bind_when_the_connection_drops(fg: FakeFortiGate, versions: Versions) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(fg, pins=(fg.factory.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    fg.drop_on_bind = True
    # W6-e: the answer is lost; the setting is read again and names the new object.
    await c.bind(t, "management", obj)
    assert fg.admin_cert == obj.object_name

    # Rolled back to an object whose certificate the job does not pin (the factory one when
    # it was not pinned): reading again fails the pins, which means the setting changed.
    await c.rollback(
        target(fg, pins=(new.fingerprint,)),
        "management",
        DeviceBinding(service="management", object_name=FACTORY_CERT),
    )
    assert fg.admin_cert == FACTORY_CERT


async def test_bind_dropped_and_unchanged_is_an_error(
    fg: FakeFortiGate, versions: Versions
) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(fg, pins=(fg.factory.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    fg.drop_on_bind = True
    fg.forbidden.add("cmdb/system/global")
    with pytest.raises(ConnectorError) as exc:
        await c.bind(t, "management", obj)
    assert exc.value.code in (DEVICE_REJECTED, DEVICE_API_ERROR)


async def test_rollback_binds_the_previous_object(fg: FakeFortiGate, versions: Versions) -> None:
    c = connector()
    install_old(fg, versions)
    previous = await c.read_binding(target(fg), "management")
    new = cert_material(versions.material())
    t = target(fg, pins=(fg.serving.fingerprint, new.fingerprint))
    await c.bind(t, "management", await c.upload(t, "management", new))
    await c.rollback(t, "management", previous)
    assert fg.admin_cert == "www-old"
    assert fg.serving.fingerprint == previous.fingerprint
    with pytest.raises(ConnectorError) as exc:
        await c.rollback(t, "management", DeviceBinding(service="management"))
    assert exc.value.code == DEVICE_UNSUPPORTED
    with pytest.raises(ConnectorError) as exc:
        await c.rollback(
            t, "management", DeviceBinding(service="management", object_name="missing")
        )
    assert exc.value.code == DEVICE_REJECTED


async def test_cleanup_deletes_only_its_own_unused_objects(
    fg: FakeFortiGate, versions: Versions
) -> None:
    c = connector()
    # By hand: unmarked, must stay.
    fg.add_local("manual", versions.other, versions.other_key)
    # Imported by CertRoboX earlier: marked.
    fg.add_local("www-a-20260101", versions.old, versions.old_key, MARKER)
    fg.add_local("www-b-20260201", versions.old, versions.old_key, MARKER)
    fg.add_local("www-used-20260301", versions.old, versions.old_key, MARKER)
    fg.in_use.add("www-used-20260301")
    new = cert_material(versions.material())
    t = target(fg, pins=(fg.factory.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    await c.bind(t, "management", obj)
    keep = [
        DeviceBinding(service="management", object_name=obj.object_name),
        DeviceBinding(service="management", object_name="www-b-20260201"),
    ]
    deleted = await c.cleanup(t, "management", keep)
    assert deleted == ["www-a-20260101"]
    assert set(fg.local) == {
        FACTORY_CERT,
        "Fortinet_Factory",
        "manual",
        "www-b-20260201",
        "www-used-20260301",
        obj.object_name,
    }


# --- pins (M4-Q16) ------------------------------------------------------------------------------


async def test_pins_are_checked_before_the_token_is_sent(fg: FakeFortiGate) -> None:
    c = connector()
    for pins in (("ab" * 32,), ()):
        with pytest.raises(ConnectorError) as exc:
            await c.read_binding(target(fg, pins=pins), "management")
        assert exc.value.code == DEVICE_TRUST_FAILED
    assert fg.requests == []


# --- errors -------------------------------------------------------------------------------------


async def test_errors(fg: FakeFortiGate, versions: Versions) -> None:
    c = connector()
    cases = [
        (target(fg, credential=credential_json("cd" * 15)), DEVICE_AUTH_FAILED),
        (target(fg, credential="not json"), DEVICE_AUTH_FAILED),
        (target(fg, credential='{"api_token": "bad token!"}'), DEVICE_AUTH_FAILED),
        (target(fg, port=1), DEVICE_UNREACHABLE),
    ]
    for t, code in cases:
        with pytest.raises(ConnectorError) as exc:
            await c.read_binding(t, "management")
        assert exc.value.code == code, t
        for text in (str(exc.value), exc.value.detail or ""):
            secrets_absent(text)
            assert "cd" * 15 not in text
    fg.forbidden.add("monitor/vpn-certificate/local/import")
    with pytest.raises(ConnectorError) as exc:
        await c.upload(target(fg), "management", cert_material(versions.material()))
    assert exc.value.code == DEVICE_REJECTED
    assert exc.value.detail == (
        "permission denied or source not a trusted host: POST monitor/vpn-certificate/local/import"
    )


# --- through the agent: the four scenarios --------------------------------------------------------


async def test_success(fg: FakeFortiGate, versions: Versions) -> None:
    result = await agent().run(job(versions, fg))
    assert result.outcome is Outcome.SUCCESS, result
    assert fg.serving.fingerprint == versions.material().fingerprint
    assert result.previous is not None
    assert result.previous.object_name == FACTORY_CERT
    no_secrets(result)


async def test_rolled_back(fg: FakeFortiGate, versions: Versions) -> None:
    result = await agent().run(job(versions, fg, faults=[Fault.POSTCHECK_MISMATCH]))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert fg.admin_cert == FACTORY_CERT
    assert fg.serving is fg.factory
    no_secrets(result)


async def test_rollback_failed(fg: FakeFortiGate, versions: Versions) -> None:
    result = await agent().run(
        job(versions, fg, faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK])
    )
    assert result.outcome is Outcome.ROLLBACK_FAILED, result
    no_secrets(result)


async def test_unreachable_before_the_push(fg: FakeFortiGate, versions: Versions) -> None:
    result = await agent().run(job(versions, fg, port=1))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert fg.requests == []


async def test_bind_without_effect_is_rolled_back(fg: FakeFortiGate, versions: Versions) -> None:
    fg.bind_noop = True
    result = await agent().run(job(versions, fg))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert fg.admin_cert == FACTORY_CERT


# --- through the agent: removal (WP-7, W6-f) ------------------------------------------------------


async def test_remove_binds_the_factory_certificate(fg: FakeFortiGate, versions: Versions) -> None:
    assert (await agent().run(job(versions, fg))).outcome is Outcome.SUCCESS
    pushed = versions.material().fingerprint
    result = await agent().run_remove(remove_job(fg, [pushed]))
    assert result.outcome is Outcome.SUCCESS, result
    assert fg.admin_cert == FACTORY_CERT
    assert fg.serving is fg.factory
    # R-d: the cleanup trusts the factory certificate the device reported before the change,
    # so the imported object and its key are deleted.
    name = object_name(cert_material(versions.material()))
    assert result.warnings == []
    assert result.deleted == [name]
    assert name not in fg.local
    no_secrets(result)


async def test_remove_without_the_factory_fingerprint_leaves_the_object(
    fg: FakeFortiGate, versions: Versions
) -> None:
    assert (await agent().run(job(versions, fg))).outcome is Outcome.SUCCESS
    fg.no_download.add(FACTORY_CERT)
    result = await agent().run_remove(remove_job(fg, [versions.material().fingerprint]))
    assert result.outcome is Outcome.SUCCESS, result
    assert fg.admin_cert == FACTORY_CERT
    # Nothing trusted for the new certificate: the cleanup cannot connect (a warning only).
    assert result.warnings == [CLEANUP_FAILED]
    assert object_name(cert_material(versions.material())) in fg.local


async def test_remove_refuses_someone_elses_certificate(
    fg: FakeFortiGate, versions: Versions
) -> None:
    install_old(fg, versions)
    result = await agent().run_remove(remove_job(fg, [versions.material().fingerprint]))
    assert (result.outcome, result.code) == (Outcome.REJECTED, REMOVE_NOT_OURS)
    assert fg.admin_cert == "www-old"
