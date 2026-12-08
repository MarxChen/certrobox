"""crx-agent local policy (M4 WP-1, M4-Q11, W1-e)."""

import ipaddress
from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from app.agent.policy import AgentPolicy, IPAddress
from app.agent.protocol import Fault, Outcome
from app.agent.runner import (
    ADDRESS_NOT_ALLOWED,
    CONNECTOR_UNKNOWN,
    FAULT_INJECTION_DISABLED,
)
from app.core.config import Settings
from app.egress.aia import address_blocked
from tests.agent_fixtures import Device, FakeConnector, Versions, allow_all, make_agent, make_job

LAB = (ipaddress.ip_network("10.16.0.0/24"), ipaddress.ip_network("172.16.0.0/24"))


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def device(tmp_path: Path, versions: Versions) -> AsyncIterator[Device]:
    dev = Device(tmp_path, versions)
    async with dev.serve():
        yield dev


def ip(text: str) -> IPAddress:
    return ipaddress.ip_address(text)


def test_allows() -> None:
    policy = AgentPolicy(blocked=lambda a: a == ip("10.16.0.1"), device_networks=LAB)
    assert policy.allows(ip("10.16.0.5"))
    assert policy.allows(ip("172.16.0.200"))
    assert policy.allows(ip("::ffff:10.16.0.5"))  # IPv4-mapped is the IPv4 address
    assert not policy.allows(ip("10.16.1.5"))
    assert not policy.allows(ip("192.0.2.10"))
    assert not policy.allows(ip("10.16.0.1"))  # blocked wins
    assert not policy.allows(ip("2001:db8::1"))


def test_no_networks_means_only_the_guard() -> None:
    policy = AgentPolicy(blocked=allow_all)
    assert policy.allows(ip("192.0.2.10"))


def test_platform_guard_blocks_the_platform_itself() -> None:
    settings = Settings(docker_network="10.77.77.0/24")  # type: ignore[call-arg]
    policy = AgentPolicy(blocked=lambda a: address_blocked(a, settings))
    for text in ("127.0.0.1", "169.254.169.254", "10.77.77.10", "::1"):
        assert not policy.allows(ip(text)), text
    assert policy.allows(ip("10.16.0.5"))


def test_job_types() -> None:
    policy = AgentPolicy(blocked=allow_all)
    assert policy.accepts_job_type("push")
    assert not policy.accepts_job_type("inspect")
    assert not AgentPolicy(blocked=allow_all, job_types=frozenset()).accepts_job_type("push")
    # A type the agent does not know is refused even if a policy lists it.
    assert not AgentPolicy(blocked=allow_all, job_types=frozenset({"x"})).accepts_job_type("x")


async def test_management_address_outside_networks_is_rejected(
    device: Device, versions: Versions
) -> None:
    connector = FakeConnector(device)
    policy = AgentPolicy(blocked=allow_all, device_networks=LAB)
    result = await make_agent(connector, policy=policy).run(make_job(versions, device))

    assert (result.outcome, result.code) == (Outcome.REJECTED, ADDRESS_NOT_ALLOWED)
    assert connector.calls == []
    assert result.precheck is None


async def test_blocked_management_address_is_rejected(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device)
    policy = AgentPolicy(blocked=lambda a: a.is_loopback)
    job = make_job(versions, device, ip=None, confirm=None)  # resolves to 127.0.0.1
    result = await make_agent(connector, policy=policy).run(job)

    assert (result.outcome, result.code) == (Outcome.REJECTED, ADDRESS_NOT_ALLOWED)
    assert connector.calls == []


async def test_confirmation_address_outside_networks_is_rejected(
    device: Device, versions: Versions
) -> None:
    connector = FakeConnector(device)
    policy = AgentPolicy(blocked=allow_all, device_networks=LAB)
    job = make_job(versions, device, ip="10.16.0.5", confirm="www.example.com@192.0.2.10:443")
    result = await make_agent(connector, policy=policy).run(job)

    assert (result.outcome, result.code) == (Outcome.REJECTED, ADDRESS_NOT_ALLOWED)
    assert connector.calls == []


async def test_unknown_connector_is_rejected(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device)
    result = await make_agent(connector).run(make_job(versions, device, kind="fortigate"))

    assert (result.outcome, result.code) == (Outcome.REJECTED, CONNECTOR_UNKNOWN)
    assert connector.calls == []


@pytest.mark.parametrize("fault", list(Fault))
async def test_fault_injection_needs_the_policy(
    device: Device, versions: Versions, fault: Fault
) -> None:
    connector = FakeConnector(device)
    result = await make_agent(connector).run(make_job(versions, device, faults=[fault]))

    assert (result.outcome, result.code) == (Outcome.REJECTED, FAULT_INJECTION_DISABLED)
    assert connector.calls == []
    assert device.bound == "old-object"
