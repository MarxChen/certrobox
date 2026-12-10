"""FortiGate management Connector against the lab FortiGate (M4 WP-6). Changes the certificate
of the FortiGate's HTTPS administrative access: run only when asked, on crx-dev,

    uv run pytest -m lab tests/test_fortigate_lab.py -s

It reads ``lab/inventory.yaml`` (format: ``lab/inventory.example.yaml``; filled in by hand,
never committed). Every address must be inside the lab networks. Test certificates are made in
memory for each run (a throwaway CA and leaf); nothing is stored.

Order (one module, shared state):

1. note the certificate the admin interface uses at the start;
2. success: start → test certificate A;
3. rolled back: B with ``postcheck_mismatch`` → A bound again;
4. rollback failed: C with ``postcheck_mismatch`` + ``skip_rollback`` (C stays);
5. unreachable before the push: a closed port;
6. remove from the device (WP-7, W6-f): push E, then a remove job binds ``Fortinet_GUI_Server``
   and its cleanup deletes E (R-d: the factory certificate, reported before, is trusted);
7. clean up: the starting certificate bound again, the test certificates deleted (only those
   carrying the CertRoboX marker; the test CA stays in the CA store, W6-b).

Pins (M4-Q16) are read from the FortiGate over TLS at each step (what a person confirms with
``pins/fetch``), and the job adds the new fingerprint as the worker does. The API paths come
from the FortiOS 7.2 documentation: this run is what verifies them (W6-h).
"""

import asyncio
import dataclasses
import ipaddress
import json
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
import yaml
from cryptography.hazmat.primitives import serialization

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
from app.agent.runner import Agent, AgentDeps
from app.agent.secrets import Secret
from app.certs.parse import fingerprint
from app.connectors.base import ConnectorRegistry, DeviceBinding, TargetInfo
from app.connectors.fortigate import DEFINITION, FACTORY_CERT, FortiGateConnector
from app.egress.guard import system_resolver
from app.probe import Target, probe
from tests import cert_fixtures as cf
from tests.lab_recorder import recording

pytestmark = pytest.mark.lab

INVENTORY = Path(__file__).resolve().parents[2] / "lab" / "inventory.yaml"
LAB_NETWORKS = (ipaddress.ip_network("10.16.0.0/24"), ipaddress.ip_network("172.16.0.0/24"))


def _device() -> dict[str, Any]:
    if not INVENTORY.exists():
        pytest.skip("lab/inventory.yaml not found")
    data = yaml.safe_load(INVENTORY.read_text())
    devices = (data or {}).get("fortigate") or []
    if not devices:
        pytest.skip("no fortigate entry in lab/inventory.yaml")
    device: dict[str, Any] = devices[0]
    address = ipaddress.ip_address(device["address"])
    assert any(address in net for net in LAB_NETWORKS), "address outside the lab networks"
    return device


@pytest.fixture(scope="module")
def device() -> dict[str, Any]:
    return _device()


@pytest.fixture(scope="module", autouse=True)
def _record(device: dict[str, Any]) -> Iterator[None]:
    """``CRX_LAB_RECORD=<dir>`` records the API answers for the fixtures (FX-a)."""
    replace = {
        str(device["host"]): "fortigate.lab.example",
        str(device["address"]): "192.0.2.54",
        str(device.get("name", "")): "fglab",
    }
    with recording("fortigate", {k: v for k, v in replace.items() if k}):
        yield


@pytest.fixture(scope="module")
def pki() -> cf.Hierarchy:
    return cf.hierarchy()


def _policy() -> AgentPolicy:
    return AgentPolicy(blocked=lambda ip: False, device_networks=LAB_NETWORKS, fault_injection=True)


def _agent() -> Agent:
    policy = _policy()
    return Agent(
        AgentDeps(
            connectors=ConnectorRegistry([FortiGateConnector()]),
            policy=policy,
            resolver=system_resolver,
            connect_timeout=10.0,
            check_tools=CheckTools(policy, system_resolver, 10.0),
        )
    )


def _credential(device: dict[str, Any]) -> Secret:
    return Secret(json.dumps({"api_token": device["api_token"]}))


async def _serving(device: dict[str, Any]) -> str:
    """The leaf fingerprint the FortiGate presents now (read-only TLS handshake)."""
    result = await probe(
        Target(
            host=device["host"], port=device["port"], ip=ipaddress.ip_address(device["address"])
        ),
        resolver=system_resolver,
        blocked=lambda ip: not _policy().allows(ip),
        connect_timeout=10.0,
        details=False,
    )
    leaf = next(a.chain[0] for a in result.addresses if a.chain)
    return leaf.sha256


async def _target(device: dict[str, Any]) -> TargetInfo:
    return TargetInfo(
        kind="fortigate",
        host=device["host"],
        port=device["port"],
        address=device["address"],
        params={},
        credential=_credential(device),
        tls_pins=(await _serving(device),),
    )


def _material(pki: cf.Hierarchy, device: dict[str, Any], label: str) -> Material:
    key = cf.ec_key()
    leaf = cf.make_cert(
        f"crx-lab-{label}.invalid",
        key.public_key(),
        issuer=pki.inter,
        issuer_key=pki.inter_key,
        san=(device["host"],),
        not_before=datetime.now(UTC) - timedelta(hours=1),
        not_after=datetime.now(UTC) + timedelta(days=7),
    )
    der = key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    return Material(
        leaf_pem=leaf.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        chain_pem=[pki.inter.public_bytes(serialization.Encoding.PEM).decode("ascii")],
        key=Secret(der),
        fingerprint=fingerprint(leaf),
        short_name=f"crx-lab-{label}",
        not_after=leaf.not_valid_after_utc,
    )


def _plan() -> PostcheckPlan:
    return PostcheckPlan(
        first_wait=DEFINITION.postcheck_first_wait,
        intervals=list(DEFINITION.postcheck_intervals),
    )


def _print(result: ResultMessage) -> None:
    print(f"\n{result.outcome.value} {result.code} warnings={result.warnings}")
    for step in result.steps:
        print(f"  {step.step.value}: ok={step.ok} code={step.code} detail={step.detail}")


async def _run(
    device: dict[str, Any],
    material: Material,
    *,
    faults: list[Fault] | None = None,
    port: int | None = None,
) -> ResultMessage:
    now = datetime.now(UTC)
    current = await _serving(device) if port is None else "0" * 64
    job = JobMessage(
        job_id=uuid.uuid4(),
        trace_id="lab-fortigate",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        push=PushPayload(
            target=TargetSpec(
                kind="fortigate",
                host=device["host"],
                port=port or device["port"],
                ip=device["address"],
                params={},
                credential=_credential(device),
                tls_pins=[current, material.fingerprint],
            ),
            service="management",
            confirm=f"{device['host']}@{device['address']}:{port or device['port']}",
            material=material,
            postcheck=_plan(),
            faults=faults or [],
        ),
    )
    result = await _agent().run(job)
    _print(result)
    return result


class State:
    start: str | None = None
    a: str | None = None


async def test_1_note_the_starting_certificate(device: dict[str, Any]) -> None:
    binding = await FortiGateConnector().read_binding(await _target(device), "management")
    print(f"\nstart: {binding.object_name} {binding.fingerprint}")
    assert binding.object_name
    State.start = binding.object_name


async def test_2_success(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    a = _material(pki, device, "a")
    result = await _run(device, a)
    assert result.outcome is Outcome.SUCCESS
    assert await _serving(device) == a.fingerprint
    State.a = a.fingerprint


async def test_3_rolled_back(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    result = await _run(device, _material(pki, device, "b"), faults=[Fault.POSTCHECK_MISMATCH])
    assert result.outcome is Outcome.ROLLED_BACK
    assert await _serving(device) == State.a


async def test_4_rollback_failed(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    result = await _run(
        device,
        _material(pki, device, "c"),
        faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK],
    )
    assert result.outcome is Outcome.ROLLBACK_FAILED


async def test_5_unreachable_before_the_push(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    result = await _run(device, _material(pki, device, "d"), port=device["port"] + 1)
    assert result.outcome is Outcome.FAILED_UNCHANGED


async def test_6_remove_from_device(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    """WP-7 / W6-f: push E, then remove it: the admin interface uses Fortinet_GUI_Server."""
    e = _material(pki, device, "e")
    assert (await _run(device, e)).outcome is Outcome.SUCCESS
    now = datetime.now(UTC)
    job = RemoveJobMessage(
        job_id=uuid.uuid4(),
        trace_id="lab-fortigate",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=TargetSpec(
                kind="fortigate",
                host=device["host"],
                port=device["port"],
                ip=device["address"],
                params={},
                credential=_credential(device),
                tls_pins=[e.fingerprint],
            ),
            service="management",
            confirm=f"{device['host']}@{device['address']}:{device['port']}",
            fingerprints=[e.fingerprint],
            default=BindingRecord(service="management", object_name=FACTORY_CERT),
            postcheck=_plan(),
        ),
    )
    result = await _agent().run_remove(job)
    _print(result)
    assert result.outcome is Outcome.SUCCESS
    # R-d: the cleanup trusted Fortinet_GUI_Server (reported before the change) and deleted E.
    assert result.warnings == []
    assert any(name.startswith("crx-lab-e-") for name in result.deleted)
    binding = await FortiGateConnector().read_binding(await _target(device), "management")
    assert binding.object_name == FACTORY_CERT


async def _after_switch(device: dict[str, Any], before: str) -> TargetInfo:
    """Wait until the admin interface stops presenting ``before`` and presents one certificate
    three handshakes in a row, then pin both. FortiOS switches the HTTPS certificate a moment
    after the API call returns: a pin read too early fails the next call (lab run 2026-12-11,
    step 7, ``device_trust_failed``)."""
    steady, last = 0, before
    for _ in range(60):
        now = await _serving(device)
        steady = steady + 1 if now != before and now == last else 0
        last = now
        if steady == 3:
            return dataclasses.replace(await _target(device), tls_pins=(before, now))
        await asyncio.sleep(1)
    raise AssertionError("the FortiGate does not present the restored certificate steadily")


async def test_7_clean_up(device: dict[str, Any]) -> None:
    connector = FortiGateConnector()
    assert State.start is not None
    start = DeviceBinding(service="management", object_name=State.start)
    target = await _target(device)
    if (await connector.read_binding(target, "management")).object_name != State.start:
        await connector.rollback(target, "management", start)
        target = await _after_switch(device, target.tls_pins[0])
    deleted = await connector.cleanup(target, "management", [start])
    print(f"\ndeleted: {deleted}")
    assert (await connector.read_binding(target, "management")).object_name == State.start
