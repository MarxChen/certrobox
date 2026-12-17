"""FortiWeb Connector against a lab FortiWeb (M5 WP-2). Changes the certificate of a server
policy, an SNI entry and the administrative GUI: run only when asked, on crx-dev,

    uv run pytest -m lab tests/test_fortiweb_lab.py -s

It reads ``lab/inventory.yaml`` (format: ``lab/inventory.example.yaml``; filled in by hand,
never committed): the first ``fortiweb`` entry, or the one named by
``CRX_LAB_FORTIWEB=<name>`` (run once per FortiWeb version). Every address must be inside the
lab networks. Test certificates are made in memory for each run (a throwaway CA and leaves);
nothing is stored.

Order (one module, shared state):

1. server policy: note the starting certificate and group;
2. success: start -> A;
3. rolled back: B with ``postcheck_mismatch`` -> A bound again;
4. rollback failed: C with ``postcheck_mismatch`` + ``skip_rollback`` (C stays);
5. unreachable before the push: a closed port;
6. server policy back to the start; marked test certificates and groups deleted;
7. SNI entry (when the inventory names one): success D, rolled back E -> D, back to the start;
8. GUI certificate (when ``management: true``): success F (the pins follow), rolled back G
   -> F, remove (WP-7, W2-f: back to ``defaulthttpscert``), then the test certificates deleted.

Pins (M4-Q16) are read from the FortiWeb over TLS at each step (what a person confirms with
``pins/fetch``). The write paths come from Fortinet's documentation: this run is what verifies
them (``docs/connectors/fortiweb.md``). The test intermediate stays in both intermediate
stores (W2-c: intermediates are never deleted).
"""

import asyncio
import dataclasses
import ipaddress
import json
import os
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
from app.connectors.fortiweb import DEFINITION, FACTORY_CERT, FortiWebConnector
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
    devices = (data or {}).get("fortiweb") or []
    wanted = os.environ.get("CRX_LAB_FORTIWEB")
    if wanted:
        devices = [d for d in devices if d.get("name") == wanted]
    if not devices:
        pytest.skip("no fortiweb entry in lab/inventory.yaml")
    device: dict[str, Any] = devices[0]
    for key in ("address", "service_address"):
        address = ipaddress.ip_address(device[key])
        assert any(address in net for net in LAB_NETWORKS), f"{key} outside the lab networks"
    return device


@pytest.fixture(scope="module")
def device() -> dict[str, Any]:
    return _device()


@pytest.fixture(scope="module", autouse=True)
def _record(device: dict[str, Any]) -> Iterator[None]:
    """``CRX_LAB_RECORD=<dir>`` records the API answers for the fixtures (FX-a)."""
    replace = {
        str(device["host"]): "fortiweb.lab.example",
        str(device["address"]): "192.0.2.61",
        str(device["service_address"]): "192.0.2.62",
        str(device.get("name", "")): "fwblab",
    }
    with recording("fortiweb", {k: v for k, v in replace.items() if k}):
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
            connectors=ConnectorRegistry([FortiWebConnector()]),
            policy=policy,
            resolver=system_resolver,
            connect_timeout=10.0,
            check_tools=CheckTools(policy, system_resolver, 10.0),
        )
    )


def _credential(device: dict[str, Any]) -> Secret:
    return Secret(json.dumps({"username": device["username"], "password": device["password"]}))


def _scope(device: dict[str, Any], service: str) -> dict[str, str]:
    if service == "server_policy":
        return {"policy": device["policy"]}
    if service == "sni":
        return {"sni": device["sni"], "domain": device["sni_domain"]}
    return {}


def _confirm(device: dict[str, Any], service: str) -> tuple[str, int, str]:
    """(server name, port, address) where ``service`` presents its certificate."""
    if service == "management":
        return device["host"], device["port"], device["address"]
    name = device["sni_domain"] if service == "sni" else device["check_name"]
    return name, device.get("service_port", 443), device["service_address"]


async def _serving(host: str, port: int, address: str) -> str:
    """The leaf fingerprint presented now (read-only TLS handshake)."""
    result = await probe(
        Target(host=host, port=port, ip=ipaddress.ip_address(address)),
        resolver=system_resolver,
        blocked=lambda ip: not _policy().allows(ip),
        connect_timeout=10.0,
        details=False,
    )
    leaf = next(a.chain[0] for a in result.addresses if a.chain)
    return leaf.sha256


async def _gui(device: dict[str, Any]) -> str:
    return await _serving(device["host"], device["port"], device["address"])


async def _target(device: dict[str, Any], service: str) -> TargetInfo:
    return TargetInfo(
        kind="fortiweb",
        host=device["host"],
        port=device["port"],
        address=device["address"],
        params={},
        credential=_credential(device),
        tls_pins=(await _gui(device),),
        scope=_scope(device, service),
    )


def _material(pki: cf.Hierarchy, device: dict[str, Any], label: str) -> Material:
    key = cf.ec_key()
    names = [device["host"], device["check_name"]]
    if device.get("sni_domain"):
        names.append(device["sni_domain"])
    leaf = cf.make_cert(
        f"crx-lab-{label}.invalid",
        key.public_key(),
        issuer=pki.inter,
        issuer_key=pki.inter_key,
        san=tuple(n for n in names if not n.startswith(".") and "*" not in n[1:]),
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


def _spec(device: dict[str, Any], service: str, pins: list[str], port: int | None) -> TargetSpec:
    return TargetSpec(
        kind="fortiweb",
        host=device["host"],
        port=port or device["port"],
        ip=device["address"],
        params={},
        credential=_credential(device),
        tls_pins=pins,
        scope=_scope(device, service),
    )


async def _run(
    device: dict[str, Any],
    service: str,
    material: Material,
    *,
    faults: list[Fault] | None = None,
    port: int | None = None,
) -> ResultMessage:
    now = datetime.now(UTC)
    pins = [await _gui(device) if port is None else "0" * 64]
    if service == "management":
        # As the worker does for the management service.
        pins.append(material.fingerprint)
    name, check_port, address = _confirm(device, service)
    if service == "management" and port is not None:
        check_port = port
    job = JobMessage(
        job_id=uuid.uuid4(),
        trace_id="lab-fortiweb",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        push=PushPayload(
            target=_spec(device, service, pins, port),
            service=service,
            confirm=f"{name}@{address}:{check_port}",
            material=material,
            postcheck=_plan(),
            faults=faults or [],
        ),
    )
    result = await _agent().run(job)
    _print(result)
    return result


async def _presented(device: dict[str, Any], service: str) -> str:
    return await _serving(*_confirm(device, service))


async def _restore(device: dict[str, Any], service: str, start: DeviceBinding) -> None:
    connector = FortiWebConnector()
    target = await _target(device, service)
    if await connector.read_binding(target, service) != start:
        await connector.rollback(target, service, start)
    deleted = await connector.cleanup(target, service, [start])
    print(f"\ndeleted: {deleted}")
    assert (await connector.read_binding(target, service)).object_name == start.object_name


class State:
    policy_start: DeviceBinding | None = None
    sni_start: DeviceBinding | None = None
    gui_start: DeviceBinding | None = None
    a: str | None = None


# --- server policy --------------------------------------------------------------------------


async def test_1_note_the_policy_certificate(device: dict[str, Any]) -> None:
    binding = await FortiWebConnector().read_binding(
        await _target(device, "server_policy"), "server_policy"
    )
    print(f"\nstart: {binding}")
    assert binding.object_name
    State.policy_start = binding


async def test_2_success(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    a = _material(pki, device, "a")
    result = await _run(device, "server_policy", a)
    assert result.outcome is Outcome.SUCCESS
    assert await _presented(device, "server_policy") == a.fingerprint
    State.a = a.fingerprint


async def test_3_rolled_back(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    result = await _run(
        device, "server_policy", _material(pki, device, "b"), faults=[Fault.POSTCHECK_MISMATCH]
    )
    assert result.outcome is Outcome.ROLLED_BACK
    assert await _presented(device, "server_policy") == State.a


async def test_4_rollback_failed(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    result = await _run(
        device,
        "server_policy",
        _material(pki, device, "c"),
        faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK],
    )
    assert result.outcome is Outcome.ROLLBACK_FAILED


async def test_5_unreachable_before_the_push(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    result = await _run(
        device, "server_policy", _material(pki, device, "d"), port=device["port"] + 1
    )
    assert result.outcome is Outcome.FAILED_UNCHANGED


async def test_6_policy_back_to_the_start(device: dict[str, Any]) -> None:
    assert State.policy_start is not None
    await _restore(device, "server_policy", State.policy_start)


# --- SNI ------------------------------------------------------------------------------------


async def test_7_sni_entry(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    if not device.get("sni"):
        pytest.skip("no SNI configuration in the inventory")
    connector = FortiWebConnector()
    State.sni_start = await connector.read_binding(await _target(device, "sni"), "sni")
    print(f"\nstart: {State.sni_start}")
    d = _material(pki, device, "sni-d")
    assert (await _run(device, "sni", d)).outcome is Outcome.SUCCESS
    assert await _presented(device, "sni") == d.fingerprint
    result = await _run(
        device, "sni", _material(pki, device, "sni-e"), faults=[Fault.POSTCHECK_MISMATCH]
    )
    assert result.outcome is Outcome.ROLLED_BACK
    assert await _presented(device, "sni") == d.fingerprint
    await _restore(device, "sni", State.sni_start)


# --- the administrative GUI -------------------------------------------------------------------


async def _after_switch(device: dict[str, Any], before: str) -> TargetInfo:
    """Wait until the GUI stops presenting ``before`` and presents one certificate three
    handshakes in a row, then pin both (as for FortiGate, M4 lab run 2026-12-11)."""
    steady, last = 0, before
    for _ in range(60):
        now = await _gui(device)
        steady = steady + 1 if now != before and now == last else 0
        last = now
        if steady == 3:
            return dataclasses.replace(await _target(device, "management"), tls_pins=(before, now))
        await asyncio.sleep(1)
    raise AssertionError("the FortiWeb does not present the GUI certificate steadily")


async def test_8_gui_certificate(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    if not device.get("management"):
        pytest.skip("management: true not set in the inventory")
    connector = FortiWebConnector()
    State.gui_start = await connector.read_binding(
        await _target(device, "management"), "management"
    )
    print(f"\nstart: {State.gui_start}")
    f = _material(pki, device, "gui-f")
    assert (await _run(device, "management", f)).outcome is Outcome.SUCCESS
    assert await _gui(device) == f.fingerprint
    result = await _run(
        device, "management", _material(pki, device, "gui-g"), faults=[Fault.POSTCHECK_MISMATCH]
    )
    assert result.outcome is Outcome.ROLLED_BACK
    assert await _gui(device) == f.fingerprint

    # WP-7 / W2-f: remove F, the GUI is back on defaulthttpscert.
    now = datetime.now(UTC)
    job = RemoveJobMessage(
        job_id=uuid.uuid4(),
        trace_id="lab-fortiweb",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=_spec(device, "management", [f.fingerprint], None),
            service="management",
            confirm=f"{device['host']}@{device['address']}:{device['port']}",
            fingerprints=[f.fingerprint],
            default=BindingRecord(service="management", object_name=FACTORY_CERT),
            postcheck=_plan(),
        ),
    )
    result = await _agent().run_remove(job)
    _print(result)
    assert result.outcome is Outcome.SUCCESS
    target = await _after_switch(device, f.fingerprint)
    assert (await connector.read_binding(target, "management")).object_name == FACTORY_CERT

    start = State.gui_start
    if start.object_name != FACTORY_CERT:
        await connector.rollback(target, "management", start)
        target = await _after_switch(device, target.tls_pins[1])
    deleted = await connector.cleanup(target, "management", [start])
    print(f"\ndeleted: {deleted}")
    assert any(name.startswith("crx-lab-gui-f-") for name in deleted)
