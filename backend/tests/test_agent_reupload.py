"""Rollback on devices that keep one certificate (M4-Q15, WP-5a) and pinned management API
fingerprints passed to the Connector (M4-Q16)."""

from collections.abc import AsyncIterator
from pathlib import Path

import pytest

from app.agent.protocol import Outcome, Step
from app.agent.runner import ROLLBACK_UNAVAILABLE
from tests.agent_fixtures import (
    CREDENTIAL_CANARY,
    Device,
    FakeConnector,
    Versions,
    make_agent,
    make_job,
)


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def device(tmp_path: Path, versions: Versions) -> AsyncIterator[Device]:
    dev = Device(tmp_path, versions)
    async with dev.serve():
        yield dev


def steps(result: object) -> list[tuple[str, bool, str | None]]:
    return [(s.step.value, s.ok, s.code) for s in result.steps]  # type: ignore[attr-defined]


async def test_refused_without_a_copy_of_the_current_certificate(
    device: Device, versions: Versions
) -> None:
    connector = FakeConnector(device, single_slot=True)
    result = await make_agent(connector).run(make_job(versions, device))
    assert (result.outcome, result.code) == (Outcome.REJECTED, ROLLBACK_UNAVAILABLE)
    assert "upload" not in connector.calls
    assert steps(result)[-1] == ("read_binding", False, ROLLBACK_UNAVAILABLE)

    # A copy of another certificate does not help.
    connector = FakeConnector(device, single_slot=True)
    stranger = versions.material(cert=versions.other)
    result = await make_agent(connector).run(make_job(versions, device, rollback_material=stranger))
    assert (result.outcome, result.code) == (Outcome.REJECTED, ROLLBACK_UNAVAILABLE)


async def test_success_keeps_the_copy_unused(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, single_slot=True)
    old = versions.material(cert=versions.old)
    job = make_job(versions, device, rollback_material=old)
    result = await make_agent(connector).run(job)
    assert result.outcome is Outcome.SUCCESS
    assert connector.calls.count("upload") == 1
    # The job's secrets are wiped, the spare key included.
    assert job.push.rollback_material is not None
    assert job.push.rollback_material.key.reveal() == b""


async def test_rolled_back_by_uploading_the_copy(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, single_slot=True, bind_wrong=True)
    old = versions.material(cert=versions.old)
    result = await make_agent(connector).run(make_job(versions, device, rollback_material=old))
    assert result.outcome is Outcome.ROLLED_BACK
    # The Connector's own rollback is not used; the copy is uploaded and bound instead.
    assert "rollback" not in connector.calls
    assert connector.calls.count("upload") == 2
    assert device.fingerprints[device.bound] == old.fingerprint
    rollback = next(s for s in result.steps if s.step is Step.ROLLBACK)
    assert rollback.ok
    assert rollback.detail == f"www-example-{versions.old.not_valid_after_utc:%Y%m%d}"


async def test_accepted_without_rollback(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, single_slot=True)
    result = await make_agent(connector).run(make_job(versions, device, accept_no_rollback=True))
    assert result.outcome is Outcome.SUCCESS
    assert result.warnings == [ROLLBACK_UNAVAILABLE]

    device.bound = "old-object"
    connector = FakeConnector(device, single_slot=True, bind_wrong=True)
    result = await make_agent(connector).run(make_job(versions, device, accept_no_rollback=True))
    assert result.outcome is Outcome.ROLLBACK_FAILED
    assert ("rollback", False, ROLLBACK_UNAVAILABLE) in steps(result)
    assert "rollback" not in connector.calls


async def test_pins_reach_the_connector(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device)
    pins = ("a" * 64, "b" * 64)
    result = await make_agent(connector).run(make_job(versions, device, tls_pins=pins))
    assert result.outcome is Outcome.SUCCESS
    assert set(connector.seen_pins) == {pins}
    assert CREDENTIAL_CANARY not in result.model_dump_json()
