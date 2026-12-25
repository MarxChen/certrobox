"""crx-agent cleanup jobs (M4-Q09, WP-2b): delete a service's old objects, keep the current
and the previous ones, never when the service no longer uses one of them."""

import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.agent.channel import LocalChannel
from app.agent.policy import AgentPolicy
from app.agent.protocol import (
    ALSO_KEEP_MAX,
    BindingRecord,
    CleanupJobMessage,
    CleanupPayload,
    JobType,
    Outcome,
    ResultMessage,
    Step,
    TargetSpec,
)
from app.agent.runner import (
    ADDRESS_NOT_ALLOWED,
    CLEANUP_BINDING_CHANGED,
    CONNECTOR_UNKNOWN,
    JOB_TYPE_NOT_ALLOWED,
)
from app.agent.secrets import REVEAL, Secret
from app.connectors.base import DEVICE_API_ERROR, ConnectorError
from tests.agent_fixtures import (
    CREDENTIAL_CANARY,
    SERVICE,
    Device,
    FakeConnector,
    Versions,
    allow_all,
    make_agent,
)

BOTH = frozenset({JobType.PUSH.value, JobType.CLEANUP.value})


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
def device(tmp_path: Path, versions: Versions) -> Device:
    dev = Device(tmp_path, versions)
    dev.add("older-1", [versions.old, versions.pki.inter], versions.old_key)
    dev.add("older-2", [versions.old, versions.pki.inter], versions.old_key)
    dev.add("previous", [versions.old, versions.pki.inter], versions.old_key)
    return dev


def cleanup_job(
    keep: list[str],
    *,
    kind: str = "fake",
    ip: str = "127.0.0.1",
    also_keep: tuple[str, ...] = (),
) -> CleanupJobMessage:
    now = datetime.now(UTC)
    return CleanupJobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-c",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        cleanup=CleanupPayload(
            target=TargetSpec(
                kind=kind,
                host="device.example",
                port=443,
                ip=ip,
                credential=Secret(CREDENTIAL_CANARY),
            ),
            service=SERVICE,
            keep=[BindingRecord(service=SERVICE, object_name=name) for name in keep],
            also_keep=[BindingRecord(service="other", object_name=name) for name in also_keep],
        ),
    )


def agent(connector: FakeConnector) -> LocalChannel:
    return LocalChannel(
        make_agent(connector, policy=AgentPolicy(blocked=allow_all, job_types=BOTH))
    )


async def test_cleanup_deletes_older_objects(device: Device) -> None:
    connector = FakeConnector(device)
    job = cleanup_job(["old-object", "previous"])
    result = await agent(connector).submit(job)

    assert (result.outcome, result.code) == (Outcome.SUCCESS, None)
    assert result.deleted == ["older-1", "older-2"]
    assert set(device.objects) == {"old-object", "previous", "stranger"}
    assert [(s.step, s.ok) for s in result.steps] == [
        (Step.POLICY, True),
        (Step.READ_BINDING, True),
        (Step.CLEANUP, True),
    ]
    assert connector.calls == ["read_binding", "cleanup"]
    # Secrets wiped on both sides, never in the result.
    assert job.cleanup.target.credential.reveal() == b""
    assert CREDENTIAL_CANARY not in result.model_dump_json()


async def test_cleanup_keeps_what_other_bindings_keep(device: Device) -> None:
    """M5 WP-3c (C-1): the objects of the target's other bindings are not deleted, and they
    do not count as "the service still uses one of them"."""
    connector = FakeConnector(device)
    job = cleanup_job(["old-object", "previous"], also_keep=("older-2",))
    result = await agent(connector).submit(job)
    assert (result.outcome, result.code) == (Outcome.SUCCESS, None)
    assert result.deleted == ["older-1"]
    assert "older-2" in device.objects

    device.bound = "older-2"
    result = await agent(FakeConnector(device)).submit(
        cleanup_job(["old-object", "previous"], also_keep=("older-2",))
    )
    assert (result.outcome, result.code) == (Outcome.REJECTED, CLEANUP_BINDING_CHANGED)


def test_also_keep_is_optional_and_bounded() -> None:
    """An older console sends no ``also_keep``; at most ``ALSO_KEEP_MAX`` entries."""
    raw = cleanup_job(["old-object"]).model_dump(mode="json", context={REVEAL: True})
    del raw["cleanup"]["also_keep"]
    assert CleanupJobMessage.model_validate(raw).cleanup.also_keep == []
    raw["cleanup"]["also_keep"] = [
        {"service": "other", "object_name": f"o-{i}"} for i in range(ALSO_KEEP_MAX + 1)
    ]
    with pytest.raises(ValidationError):
        CleanupJobMessage.model_validate(raw)


async def test_cleanup_refused_when_the_binding_changed(device: Device) -> None:
    device.bound = "older-1"
    connector = FakeConnector(device)
    result = await agent(connector).submit(cleanup_job(["old-object", "previous"]))

    assert (result.outcome, result.code) == (Outcome.REJECTED, CLEANUP_BINDING_CHANGED)
    assert "cleanup" not in connector.calls
    assert "older-2" in device.objects


async def test_cleanup_error_leaves_service_unchanged(device: Device) -> None:
    connector = FakeConnector(device, fail={"cleanup": ConnectorError(DEVICE_API_ERROR)})
    result = await agent(connector).submit(cleanup_job(["old-object"]))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_API_ERROR)


async def test_cleanup_policy(device: Device) -> None:
    connector = FakeConnector(device)
    # Not a job type the default policy allows.
    raw = cleanup_job(["old-object"]).model_dump_json(context={REVEAL: True})
    answer = ResultMessage.model_validate_json(await make_agent(connector).handle(raw))
    assert (answer.outcome, answer.code) == (Outcome.REJECTED, JOB_TYPE_NOT_ALLOWED)
    # Unknown kind, address outside the allowed networks.
    result = await agent(connector).submit(cleanup_job(["old-object"], kind="other"))
    assert (result.outcome, result.code) == (Outcome.REJECTED, CONNECTOR_UNKNOWN)
    channel = LocalChannel(
        make_agent(
            connector,
            policy=AgentPolicy(blocked=lambda ip: True, job_types=BOTH),
        )
    )
    result = await channel.submit(cleanup_job(["old-object"]))
    assert (result.outcome, result.code) == (Outcome.REJECTED, ADDRESS_NOT_ALLOWED)
    assert connector.calls == []
