"""Proxmox VE Connector against the lab node (M4 WP-5b). Changes the node's management
certificate: run only when asked, on crx-dev,

    uv run pytest -m lab tests/test_proxmox_lab.py -s

It reads ``lab/inventory.yaml`` (format: ``lab/inventory.example.yaml``; filled in by hand,
never committed). Every address must be inside the lab networks. Test certificates are made in
memory for each run (a throwaway CA and leaf); nothing is stored.

Order (one module, shared state):

1. back to the node's own certificate if a custom one is installed (``DELETE`` + reload, then
   wait until three handshakes in a row get it: old workers linger after a reload);
2. success: the node's certificate → test certificate A;
3. rolled back: B with ``postcheck_mismatch`` → A is uploaded again (M4-Q15);
4. rollback failed: B with ``postcheck_mismatch`` + ``skip_rollback`` (B stays);
5. unreachable before the push: a closed port;
6. from the node's own certificate, rolled back by deleting the custom one (W5-c);
7. remove from the device (WP-7): push E, then a remove job brings back the node's own one;
8. clean up: the node's own certificate again.

Pins (M4-Q16) are read from the node over TLS at each step (what a person confirms with
``pins/fetch``), and the job adds the new fingerprint as the worker does.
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
from app.connectors.proxmox import DEFINITION, ProxmoxConnector
from app.egress.guard import system_resolver
from app.probe import Target, probe
from tests import cert_fixtures as cf
from tests.lab_recorder import recording

pytestmark = pytest.mark.lab

INVENTORY = Path(__file__).resolve().parents[2] / "lab" / "inventory.yaml"
LAB_NETWORKS = (ipaddress.ip_network("10.16.0.0/24"), ipaddress.ip_network("172.16.0.0/24"))


def _node() -> dict[str, Any]:
    if not INVENTORY.exists():
        pytest.skip("lab/inventory.yaml not found")
    data = yaml.safe_load(INVENTORY.read_text())
    nodes = (data or {}).get("proxmox") or []
    if not nodes:
        pytest.skip("no proxmox entry in lab/inventory.yaml")
    node: dict[str, Any] = nodes[0]
    address = ipaddress.ip_address(node["address"])
    assert any(address in net for net in LAB_NETWORKS), "address outside the lab networks"
    return node


@pytest.fixture(scope="module")
def node() -> dict[str, Any]:
    return _node()


@pytest.fixture(scope="module", autouse=True)
def _record(node: dict[str, Any]) -> Iterator[None]:
    """``CRX_LAB_RECORD=<dir>`` records the API answers for the fixtures (FX-a)."""
    replace = {
        str(node["host"]): "pve.lab.example",
        str(node["address"]): "192.0.2.49",
        str(node["node"]): "pvelab",
        str(node.get("name", node["node"])): "pvelab",
    }
    with recording("proxmox", replace):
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
            connectors=ConnectorRegistry([ProxmoxConnector()]),
            policy=policy,
            resolver=system_resolver,
            connect_timeout=10.0,
            check_tools=CheckTools(policy, system_resolver, 10.0),
        )
    )


def _credential(node: dict[str, Any]) -> Secret:
    return Secret(json.dumps({"token_id": node["token_id"], "token_secret": node["token_secret"]}))


async def _serving(node: dict[str, Any], port: int | None = None) -> str:
    """The leaf fingerprint the node presents now (read-only TLS handshake)."""
    result = await probe(
        Target(
            host=node["host"], port=port or node["port"], ip=ipaddress.ip_address(node["address"])
        ),
        resolver=system_resolver,
        blocked=lambda ip: not _policy().allows(ip),
        connect_timeout=10.0,
        details=False,
    )
    leaf = next(a.chain[0] for a in result.addresses if a.chain)
    return leaf.sha256


def _material(pki: cf.Hierarchy, node: dict[str, Any], label: str) -> Material:
    key = cf.ec_key()
    leaf = cf.make_cert(
        f"crx-lab-{label}.invalid",
        key.public_key(),
        issuer=pki.inter,
        issuer_key=pki.inter_key,
        san=(node["host"],),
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


def _copy(m: Material) -> Material:
    """A copy whose key the job may wipe."""
    return m.model_copy(update={"key": Secret(m.key.reveal())})


async def _run(
    node: dict[str, Any],
    material: Material,
    *,
    faults: list[Fault] | None = None,
    rollback: Material | None = None,
    port: int | None = None,
) -> ResultMessage:
    now = datetime.now(UTC)
    current = await _serving(node) if port is None else "0" * 64
    job = JobMessage(
        job_id=uuid.uuid4(),
        trace_id="lab-proxmox",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        push=PushPayload(
            target=TargetSpec(
                kind="proxmox",
                host=node["host"],
                port=port or node["port"],
                ip=node["address"],
                params={"node": node["node"]},
                credential=_credential(node),
                tls_pins=[current, material.fingerprint],
            ),
            service="management",
            confirm=f"{node['host']}@{node['address']}:{port or node['port']}",
            material=_copy(material),
            postcheck=PostcheckPlan(
                first_wait=DEFINITION.postcheck_first_wait,
                intervals=list(DEFINITION.postcheck_intervals),
            ),
            faults=faults or [],
            rollback_material=None if rollback is None else _copy(rollback),
        ),
    )
    result = await _agent().run(job)
    print(f"\n{result.outcome.value} {result.code} warnings={result.warnings}")
    for step in result.steps:
        print(f"  {step.step.value}: ok={step.ok} code={step.code} detail={step.detail}")
    return result


async def _back_to_node_certificate(node: dict[str, Any]) -> None:
    connector = ProxmoxConnector()
    target = TargetInfo(
        kind="proxmox",
        host=node["host"],
        port=node["port"],
        address=node["address"],
        params={"node": node["node"]},
        credential=_credential(node),
        tls_pins=(await _serving(node),),
    )
    binding = await connector.read_binding(target, "management")
    if binding.object_name != "pve-ssl.pem":
        await connector.rollback(
            target, "management", DeviceBinding(service="management", object_name="pve-ssl.pem")
        )
    # The node's own certificate, as the node reports it. Either worker generation may answer:
    # pin the certificate from before the rollback and the one presented now.
    pins = (*target.tls_pins, await _serving(node))
    own = await connector.read_binding(dataclasses.replace(target, tls_pins=pins), "management")
    assert own.object_name == "pve-ssl.pem"
    assert own.fingerprint is not None
    # Old pveproxy workers keep serving the previous certificate for a few seconds after a
    # reload: wait until three handshakes in a row get the node's own one, or the next step's
    # precheck may record the old one (lab runs 2026-12-10, step 6).
    steady = 0
    for _ in range(60):
        steady = steady + 1 if await _serving(node) == own.fingerprint else 0
        if steady == 3:
            return
        await asyncio.sleep(1)
    raise AssertionError("pveproxy does not serve the node's own certificate steadily")


class State:
    a: Material | None = None


async def test_1_start_from_the_node_certificate(node: dict[str, Any]) -> None:
    await _back_to_node_certificate(node)


async def test_2_success(node: dict[str, Any], pki: cf.Hierarchy) -> None:
    State.a = _material(pki, node, "a")
    result = await _run(node, State.a)
    assert result.outcome is Outcome.SUCCESS
    assert await _serving(node) == State.a.fingerprint


async def test_3_rolled_back_by_re_upload(node: dict[str, Any], pki: cf.Hierarchy) -> None:
    assert State.a is not None
    b = _material(pki, node, "b")
    result = await _run(node, b, faults=[Fault.POSTCHECK_MISMATCH], rollback=State.a)
    assert result.outcome is Outcome.ROLLED_BACK
    assert await _serving(node) == State.a.fingerprint


async def test_4_rollback_failed(node: dict[str, Any], pki: cf.Hierarchy) -> None:
    assert State.a is not None
    b = _material(pki, node, "b")
    result = await _run(
        node, b, faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK], rollback=State.a
    )
    assert result.outcome is Outcome.ROLLBACK_FAILED


async def test_5_unreachable_before_the_push(node: dict[str, Any], pki: cf.Hierarchy) -> None:
    result = await _run(node, _material(pki, node, "c"), port=node["port"] + 1)
    assert result.outcome is Outcome.FAILED_UNCHANGED


async def test_6_rolled_back_by_deleting_the_custom_certificate(
    node: dict[str, Any], pki: cf.Hierarchy
) -> None:
    await _back_to_node_certificate(node)
    own = await _serving(node)
    result = await _run(node, _material(pki, node, "d"), faults=[Fault.POSTCHECK_MISMATCH])
    assert result.outcome is Outcome.ROLLED_BACK
    assert await _serving(node) == own


async def test_7_remove_from_device(node: dict[str, Any], pki: cf.Hierarchy) -> None:
    """WP-7 (R-g): push E, then remove it: the node serves its own pve-ssl.pem again."""
    await _back_to_node_certificate(node)
    own = await _serving(node)
    e = _material(pki, node, "e")
    assert (await _run(node, e)).outcome is Outcome.SUCCESS
    now = datetime.now(UTC)
    job = RemoveJobMessage(
        job_id=uuid.uuid4(),
        trace_id="lab-proxmox",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=TargetSpec(
                kind="proxmox",
                host=node["host"],
                port=node["port"],
                ip=node["address"],
                params={"node": node["node"]},
                credential=_credential(node),
                tls_pins=[e.fingerprint],
            ),
            service="management",
            confirm=f"{node['host']}@{node['address']}:{node['port']}",
            fingerprints=[e.fingerprint],
            default=BindingRecord(service="management", object_name="pve-ssl.pem"),
            postcheck=PostcheckPlan(
                first_wait=DEFINITION.postcheck_first_wait,
                intervals=list(DEFINITION.postcheck_intervals),
            ),
        ),
    )
    result = await _agent().run_remove(job)
    print(f"\n{result.outcome.value} {result.code} warnings={result.warnings}")
    for step in result.steps:
        print(f"  {step.step.value}: ok={step.ok} code={step.code}")
    assert result.outcome is Outcome.SUCCESS
    assert await _serving(node) == own


async def test_8_clean_up(node: dict[str, Any]) -> None:
    await _back_to_node_certificate(node)
