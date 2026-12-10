"""Proxmox VE Connector (M4 WP-5b) against the in-process fake node (``tests.proxmox_fake``).

The four scenarios of ``.claude/rules/connectors.md`` (success, rolled back, rollback failed,
unreachable before the push) run through the real agent; so do the rollback from the node's
own certificate (delete the custom one, W5-c), the rollback by re-upload (M4-Q15) and the pins
(M4-Q16). The token never shows up in results, errors or details.
"""

import uuid
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_der_private_key,
)

from app.agent.confirm import CheckTools
from app.agent.policy import AgentPolicy
from app.agent.protocol import (
    Fault,
    JobMessage,
    Material,
    Outcome,
    PostcheckPlan,
    PushPayload,
    ResultMessage,
    TargetSpec,
)
from app.agent.runner import ROLLBACK_UNAVAILABLE, Agent, AgentDeps
from app.agent.secrets import Secret
from app.connectors.base import (
    DEVICE_API_ERROR,
    DEVICE_AUTH_FAILED,
    DEVICE_INVALID_PARAMS,
    DEVICE_REJECTED,
    DEVICE_TIMEOUT,
    DEVICE_TRUST_FAILED,
    DEVICE_UNREACHABLE,
    DEVICE_UNSUPPORTED,
    ROLLBACK_DETAIL,
    ROLLBACK_REUPLOAD,
    CertMaterial,
    ConnectorError,
    ConnectorRegistry,
    DeviceBinding,
    TargetInfo,
)
from app.connectors.devices import (
    DefinitionError,
    credential_bytes,
    default_connectors,
    default_devices,
    validate_params,
)
from app.connectors.proxmox import DEFINITION, ProxmoxConnector
from tests.agent_fixtures import Versions, allow_all, no_sleep, resolve_local
from tests.proxmox_fake import (
    HOST,
    NODE,
    TOKEN_ID,
    TOKEN_SECRET,
    UPID,
    FakePve,
    credential_json,
)


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def pve(tmp_path: Path) -> AsyncIterator[FakePve]:
    fake = FakePve(tmp_path)
    async with fake.serve():
        yield fake


def connector(*, reload_wait: float = 5.0) -> ProxmoxConnector:
    return ProxmoxConnector(
        connect_timeout=2.0,
        timeout=5.0,
        reload_poll=0.0,
        reload_wait=reload_wait,
        reload_settle=0.0,
    )


def target(
    pve: FakePve,
    *,
    pins: Sequence[str] | None = None,
    credential: str | None = None,
    node: str = NODE,
    port: int | None = None,
) -> TargetInfo:
    return TargetInfo(
        kind="proxmox",
        host=HOST,
        port=port or pve.port,
        address="127.0.0.1",
        params={"node": node},
        credential=Secret(credential or credential_json()),
        tls_pins=tuple(pins if pins is not None else (pve.serving.fingerprint,)),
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
    pve: FakePve,
    *,
    material: Material | None = None,
    pins: Sequence[str] | None = None,
    faults: Sequence[Fault] = (),
    rollback_material: Material | None = None,
    accept_no_rollback: bool = False,
    port: int | None = None,
) -> JobMessage:
    material = material or versions.material()
    now = datetime.now(UTC)
    # As the worker does for the management service: the pins plus the new fingerprint.
    pins = list(pins) if pins is not None else [pve.serving.fingerprint, material.fingerprint]
    return JobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-pve",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        push=PushPayload(
            target=TargetSpec(
                kind="proxmox",
                host=HOST,
                port=port or pve.port,
                ip="127.0.0.1",
                params={"node": NODE},
                credential=Secret(credential_json()),
                tls_pins=pins,
            ),
            service="management",
            confirm=f"{HOST}@127.0.0.1:{port or pve.port}",
            material=material,
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
            faults=list(faults),
            rollback_material=rollback_material,
            accept_no_rollback=accept_no_rollback,
        ),
    )


def no_token(result: ResultMessage) -> None:
    text = result.model_dump_json()
    assert TOKEN_SECRET not in text
    assert TOKEN_ID not in text


def install_old(pve: FakePve, versions: Versions) -> Material:
    """The node already serves a custom certificate: the "old" version."""
    old = versions.material(cert=versions.old)
    # Serialized by the library, so no PEM armor literal sits in the source (gitleaks).
    key_pem = (
        load_der_private_key(old.key.reveal(), password=None)
        .private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        .decode("ascii")
    )
    pve.set_custom(old.leaf_pem + old.chain_pem[0], key_pem)
    # A fresh copy: the job wipes the keys of the materials it carries.
    return versions.material(cert=versions.old)


# --- registration ---------------------------------------------------------------------------


def test_registered_with_its_definition() -> None:
    assert default_devices().get("proxmox") is DEFINITION
    assert default_connectors().get("proxmox") is not None
    assert DEFINITION.default_port == 8006
    assert DEFINITION.services == ("management",)
    assert DEFINITION.management_service == "management"
    assert DEFINITION.rollback_by_reupload


def test_params_and_credential_format() -> None:
    assert validate_params(DEFINITION, {"node": "PVE249"}) == {"node": "PVE249"}
    for bad in ({}, {"node": "-x"}, {"node": "a/b"}, {"node": "PVE249", "vdom": "root"}):
        with pytest.raises(DefinitionError):
            validate_params(DEFINITION, bad)
    plain = credential_bytes(DEFINITION, {"token_id": TOKEN_ID, "token_secret": TOKEN_SECRET})
    assert bytes(plain) == credential_json().replace(" ", "").encode()
    for bad_cred in (
        {"token_id": "root@pam", "token_secret": TOKEN_SECRET},
        {"token_id": TOKEN_ID, "token_secret": "x\r\nInjected: 1"},
        {"token_id": TOKEN_ID},
        {"token_id": TOKEN_ID, "token_secret": TOKEN_SECRET, "password": "p"},
    ):
        with pytest.raises(DefinitionError) as exc:
            credential_bytes(DEFINITION, bad_cred)
        assert TOKEN_SECRET not in str(exc.value.fields)


# --- the methods ------------------------------------------------------------------------------


async def test_read_binding(pve: FakePve, versions: Versions) -> None:
    c = connector()
    binding = await c.read_binding(target(pve), "management")
    assert (binding.object_name, binding.fingerprint) == ("pve-ssl.pem", pve.default.fingerprint)
    assert ROLLBACK_DETAIL not in binding.details

    old = install_old(pve, versions)
    binding = await c.read_binding(target(pve), "management")
    assert (binding.object_name, binding.fingerprint) == ("pveproxy-ssl.pem", old.fingerprint)
    assert binding.details[ROLLBACK_DETAIL] == ROLLBACK_REUPLOAD
    assert pve.requests[-1] == ("GET", f"/api2/json/nodes/{NODE}/certificates/info", True)

    with pytest.raises(ConnectorError) as exc:
        await c.read_binding(target(pve), "sslvpn")
    assert exc.value.code == DEVICE_UNSUPPORTED


async def test_upload_writes_and_bind_reloads(pve: FakePve, versions: Versions) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(pve, pins=(pve.default.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    assert obj.object_name == "pveproxy-ssl.pem"
    # W5-g: written, still serving the old certificate until the reload.
    assert pve.custom is not None
    assert pve.custom.fingerprint == new.fingerprint
    assert pve.serving is pve.default
    # The self-signed root is not sent; the intermediate is.
    assert pve.custom.chain_pem.count("BEGIN CERTIFICATE") == 2
    await c.bind(t, "management", obj)
    assert pve.serving.fingerprint == new.fingerprint
    await c.commit(t)
    assert await c.cleanup(t, "management", []) == []
    assert [r[0:2] for r in pve.requests] == [
        ("POST", f"/api2/json/nodes/{NODE}/certificates/custom"),
        ("POST", f"/api2/json/nodes/{NODE}/services/pveproxy/reload"),
        ("GET", f"/api2/json/nodes/{NODE}/tasks/{UPID.format(node=NODE)}/status"),
    ]


# --- reloads (lab run 2026-12-10: two reloads 3 s apart stopped pveproxy) ------------------------


async def test_reload_waits_for_its_task(pve: FakePve, versions: Versions) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(pve, pins=(pve.default.fingerprint, new.fingerprint))
    obj = await c.upload(t, "management", new)
    pve.task_running_polls = 2
    await c.bind(t, "management", obj)
    status = ("GET", f"/api2/json/nodes/{NODE}/tasks/{UPID.format(node=NODE)}/status")
    assert [r[0:2] for r in pve.requests].count(status) == 3


async def test_reload_task_failed_or_not_finished(pve: FakePve, versions: Versions) -> None:
    new = cert_material(versions.material())
    t = target(pve, pins=(pve.default.fingerprint, new.fingerprint))
    obj = await connector().upload(t, "management", new)

    pve.task_exitstatus = "command 'systemctl reload pveproxy' failed: exit code 1"
    with pytest.raises(ConnectorError) as exc:
        await connector().bind(t, "management", obj)
    assert exc.value.code == DEVICE_API_ERROR
    assert exc.value.detail == "pveproxy reload task failed"

    pve.task_exitstatus = "OK"
    pve.task_running_polls = 10_000
    with pytest.raises(ConnectorError) as exc:
        await connector(reload_wait=0.2).bind(t, "management", obj)
    assert exc.value.code == DEVICE_TIMEOUT


async def test_reload_wait_ends_when_another_certificate_is_presented(
    pve: FakePve, versions: Versions
) -> None:
    """WP-7 removal pins only the custom certificate: after the reload the node presents its
    own one, the pin no longer matches, and that means pveproxy has restarted."""
    install_old(pve, versions)
    c = connector()
    custom = target(pve)
    pve.task_running_polls = 10_000
    await c.rollback(
        custom, "management", DeviceBinding(service="management", object_name="pve-ssl.pem")
    )
    assert pve.serving is pve.default
    # The status call was refused before the token was sent.
    assert pve.requests[-1][0:2] == ("POST", f"/api2/json/nodes/{NODE}/services/pveproxy/reload")


async def test_rollback_to_the_node_certificate(pve: FakePve, versions: Versions) -> None:
    c = connector()
    previous = await c.read_binding(target(pve), "management")
    new = cert_material(versions.material())
    t = target(pve, pins=(pve.default.fingerprint, new.fingerprint))
    await c.bind(t, "management", await c.upload(t, "management", new))
    await c.rollback(t, "management", previous)
    assert pve.custom is None
    assert pve.serving is pve.default

    # A custom certificate cannot be bound again: the agent re-uploads instead.
    install_old(pve, versions)
    custom = await c.read_binding(target(pve), "management")
    with pytest.raises(ConnectorError) as exc:
        await c.rollback(target(pve), "management", custom)
    assert exc.value.code == DEVICE_UNSUPPORTED


# --- pins (M4-Q16) ------------------------------------------------------------------------------


async def test_pins_are_checked_before_the_token_is_sent(pve: FakePve) -> None:
    c = connector()
    with pytest.raises(ConnectorError) as exc:
        await c.read_binding(target(pve, pins=("ab" * 32,)), "management")
    assert exc.value.code == DEVICE_TRUST_FAILED
    with pytest.raises(ConnectorError) as exc:
        await c.read_binding(target(pve, pins=()), "management")
    assert exc.value.code == DEVICE_TRUST_FAILED
    # The fake node got TLS handshakes, but not a single request.
    assert pve.requests == []


# --- errors -------------------------------------------------------------------------------------


async def test_errors(pve: FakePve) -> None:
    c = connector()
    cases = [
        (target(pve, credential=credential_json(secret="0" * 36)), DEVICE_AUTH_FAILED),
        (target(pve, credential="not json"), DEVICE_AUTH_FAILED),
        (target(pve, node="bad/node"), DEVICE_INVALID_PARAMS),
        (target(pve, node="PVE250"), "device_api_error"),
        (target(pve, port=1), DEVICE_UNREACHABLE),
    ]
    for t, code in cases:
        with pytest.raises(ConnectorError) as exc:
            await c.read_binding(t, "management")
        assert exc.value.code == code, t
        for text in (str(exc.value), exc.value.detail or ""):
            assert TOKEN_SECRET not in text
            assert "0" * 36 not in text
    pve.forbidden.add("certificates/custom")
    with pytest.raises(ConnectorError) as exc:
        await c.upload(target(pve), "management", cert_material(Versions.make().material()))
    assert exc.value.code == DEVICE_REJECTED
    assert exc.value.detail == "permission denied: POST /certificates/custom"


# --- through the agent: the four scenarios --------------------------------------------------------


async def test_success(pve: FakePve, versions: Versions) -> None:
    result = await agent().run(job(versions, pve))
    assert result.outcome is Outcome.SUCCESS, result
    assert pve.serving.fingerprint == versions.material().fingerprint
    assert result.previous is not None
    assert result.previous.object_name == "pve-ssl.pem"
    no_token(result)


async def test_rolled_back_by_deleting_the_custom_certificate(
    pve: FakePve, versions: Versions
) -> None:
    result = await agent().run(job(versions, pve, faults=[Fault.POSTCHECK_MISMATCH]))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert pve.custom is None
    assert pve.serving is pve.default
    no_token(result)


async def test_rollback_failed(pve: FakePve, versions: Versions) -> None:
    result = await agent().run(
        job(versions, pve, faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK])
    )
    assert result.outcome is Outcome.ROLLBACK_FAILED, result
    no_token(result)


async def test_unreachable_before_the_push(pve: FakePve, versions: Versions) -> None:
    result = await agent().run(job(versions, pve, port=1))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert pve.requests == []


async def test_reload_without_effect_is_rolled_back(pve: FakePve, versions: Versions) -> None:
    pve.reload_noop = True
    result = await agent().run(job(versions, pve))
    # Still the node's own certificate after the reload: rolled back (custom file deleted).
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert pve.custom is None


# --- through the agent: rollback by re-upload (M4-Q15) ------------------------------------------


async def test_rolled_back_by_re_uploading_the_previous_version(
    pve: FakePve, versions: Versions
) -> None:
    old = install_old(pve, versions)
    result = await agent().run(
        job(versions, pve, faults=[Fault.POSTCHECK_MISMATCH], rollback_material=old)
    )
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert pve.custom is not None
    assert pve.custom.fingerprint == old.fingerprint
    assert pve.serving.fingerprint == old.fingerprint
    no_token(result)


async def test_refused_without_a_copy_of_the_custom_certificate(
    pve: FakePve, versions: Versions
) -> None:
    install_old(pve, versions)
    before = len(pve.requests)
    result = await agent().run(job(versions, pve))
    assert (result.outcome, result.code) == (Outcome.REJECTED, ROLLBACK_UNAVAILABLE)
    assert all(r[0] == "GET" for r in pve.requests[before:])

    result = await agent().run(job(versions, pve, accept_no_rollback=True))
    assert result.outcome is Outcome.SUCCESS
    assert result.warnings == [ROLLBACK_UNAVAILABLE]
