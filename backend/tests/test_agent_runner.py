"""crx-agent push state machine (M4 WP-1) with a fake Connector and a local TLS "device".

Covers the four cases of .claude/rules/connectors.md (success, rolled back, rollback failed,
not reachable before the push) and every other row of the decision table.
"""

import logging
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.agent.policy import AgentPolicy
from app.agent.protocol import Fault, Outcome, Step, Verdict
from app.agent.runner import (
    AGENT_ERROR,
    BINDING_NOT_NEW,
    BINDING_VERIFIED,
    CHAIN_INCOMPLETE,
    FAULT_SKIP_ROLLBACK,
    JOB_DEADLINE,
    _with_default_pin,
)
from app.agent.secrets import Secret
from app.connectors.base import (
    DEFAULT_FINGERPRINT_DETAIL,
    DEVICE_API_ERROR,
    DEVICE_AUTH_FAILED,
    ConnectorError,
    DeviceBinding,
    TargetInfo,
)
from tests.agent_fixtures import (
    CREDENTIAL_CANARY,
    Device,
    FakeConnector,
    Versions,
    allow_all,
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


def steps(result: object) -> list[tuple[str, bool]]:
    return [(s.step.value, s.ok) for s in result.steps]  # type: ignore[attr-defined]


# --- the four cases of connectors.md --------------------------------------------------------


async def test_success(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device)
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.SUCCESS
    assert result.code is None
    assert result.precheck is not None
    assert result.precheck.verdict is Verdict.MISMATCH
    assert result.postcheck is not None
    assert result.postcheck.verdict is Verdict.MATCH
    assert result.previous is not None
    assert result.previous.object_name == "old-object"
    assert result.uploaded is not None
    assert result.uploaded.object_name == f"www-example-{versions.new.not_valid_after_utc:%Y%m%d}"
    assert result.warnings == []
    # Read once more at the end, for the record only (M5 WP-4t, T-14).
    assert connector.calls == [
        "services",
        "read_binding",
        "upload",
        "bind",
        "commit",
        "verify_binding",
    ]
    assert result.current is not None
    assert result.current.object_name == result.uploaded.object_name
    assert [s for s, _ in steps(result)] == [
        "policy",
        "precheck",
        "read_binding",
        "upload",
        "bind",
        "commit",
        "postcheck",
    ]
    # The Connector got the credential; the result does not carry it.
    assert connector.seen_credential == [CREDENTIAL_CANARY]
    assert CREDENTIAL_CANARY not in result.model_dump_json()


async def test_not_the_new_certificate_is_rolled_back(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, bind_noop=True)
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.ROLLED_BACK
    assert result.postcheck is not None
    assert result.postcheck.verdict is Verdict.MISMATCH
    # Every attempt of the plan was made before giving up (first + 2 intervals).
    assert len(result.postcheck.attempts) == 3
    assert result.rollback_check is not None
    assert result.rollback_check.verdict is Verdict.MATCH
    assert result.rollback_check.expected == [result.precheck.attempts[0].addresses[0].leaf]  # type: ignore[union-attr]
    assert "rollback" in connector.calls
    assert device.bound == "old-object"


async def test_rollback_failed(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, bind_wrong=True, rollback_noop=True)
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.ROLLBACK_FAILED
    assert result.rollback_check is not None
    assert result.rollback_check.verdict is Verdict.MISMATCH
    assert ("rollback_check", False) in steps(result)


async def test_rollback_error_is_rollback_failed(device: Device, versions: Versions) -> None:
    connector = FakeConnector(
        device, bind_wrong=True, fail={"rollback": ConnectorError(DEVICE_API_ERROR)}
    )
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.ROLLBACK_FAILED
    assert ("rollback", False) in steps(result)


async def test_unreachable_before_and_after_is_unconfirmed(
    device: Device, versions: Versions
) -> None:
    device.up = False
    connector = FakeConnector(device)
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.UNCONFIRMED
    assert result.precheck is not None
    assert result.precheck.verdict is Verdict.UNREACHABLE
    assert "rollback" not in connector.calls


# --- the other rows of the decision table ---------------------------------------------------


async def test_unreachable_before_new_after(device: Device, versions: Versions) -> None:
    device.up = False
    connector = FakeConnector(device, commit_brings_up=True)
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.SUCCESS_UNVERIFIED_BEFORE


async def test_unreachable_before_old_after_is_not_rolled_back(
    device: Device, versions: Versions
) -> None:
    device.up = False
    connector = FakeConnector(device, commit_brings_up=True, bind_noop=True)
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.FAILED_NOT_ROLLED_BACK
    assert "rollback" not in connector.calls


async def test_already_current(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device)
    job = make_job(versions, device, material=versions.material(cert=versions.old))
    result = await make_agent(connector).run(job)

    assert result.outcome is Outcome.ALREADY_CURRENT
    assert connector.calls == []


async def test_upload_error_with_binding_unchanged(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, fail={"upload": ConnectorError(DEVICE_API_ERROR, "HTTP 500")})
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.FAILED_UNCHANGED
    assert result.code == DEVICE_API_ERROR
    assert ("upload", False) in steps(result)
    assert ("verify_binding", True) in steps(result)
    assert "bind" not in connector.calls


async def test_bind_error_after_a_change_rolls_back(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, bind_then_fail=ConnectorError(DEVICE_API_ERROR))
    result = await make_agent(connector).run(make_job(versions, device))

    assert ("verify_binding", False) in steps(result)
    assert result.outcome is Outcome.ROLLED_BACK
    assert result.code == DEVICE_API_ERROR


async def test_verify_binding_unreadable_counts_as_changed(
    device: Device, versions: Versions
) -> None:
    connector = FakeConnector(
        device,
        fail={
            "upload": ConnectorError(DEVICE_API_ERROR),
            "verify_binding": ConnectorError(DEVICE_AUTH_FAILED),
        },
    )
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.ROLLED_BACK


async def test_commit_error_rolls_back(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, fail={"commit": ConnectorError(DEVICE_API_ERROR)})
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.ROLLED_BACK
    assert "verify_binding" not in [s for s, _ in steps(result)]


async def test_commit_error_unreachable_before_is_unconfirmed(
    device: Device, versions: Versions
) -> None:
    device.up = False
    connector = FakeConnector(device, fail={"commit": ConnectorError(DEVICE_API_ERROR)})
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.UNCONFIRMED
    assert "rollback" not in connector.calls


async def test_no_confirmation_address(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device)
    result = await make_agent(connector).run(make_job(versions, device, confirm=None))

    assert result.outcome is Outcome.WRITTEN_UNCONFIRMED
    assert result.precheck is None
    assert result.postcheck is None


async def test_no_confirmation_address_reads_the_setting_back(
    device: Device, versions: Versions
) -> None:
    """M5 WP-3b (B-2): the setting names the new object: written, confirmed by the device."""
    connector = FakeConnector(device)
    result = await make_agent(connector).run(make_job(versions, device, confirm=None))

    assert result.outcome is Outcome.WRITTEN_UNCONFIRMED
    assert result.code == BINDING_VERIFIED
    assert steps(result)[-1] == ("verify_binding", True)
    assert result.warnings == []


async def test_no_confirmation_address_setting_not_new_is_a_warning(
    device: Device, versions: Versions
) -> None:
    """B-3: the bind call succeeded but the setting names something else: no rollback."""
    connector = FakeConnector(device, bind_wrong=True)
    result = await make_agent(connector).run(make_job(versions, device, confirm=None))

    assert result.outcome is Outcome.WRITTEN_UNCONFIRMED
    assert result.code is None
    assert steps(result)[-1] == ("verify_binding", False)
    assert result.warnings == [BINDING_NOT_NEW]
    assert "rollback" not in connector.calls


async def test_no_confirmation_address_setting_unreadable(
    device: Device, versions: Versions
) -> None:
    connector = FakeConnector(device, fail={"verify_binding": ConnectorError(DEVICE_API_ERROR)})
    result = await make_agent(connector).run(make_job(versions, device, confirm=None))

    assert result.outcome is Outcome.WRITTEN_UNCONFIRMED
    assert result.code is None
    assert steps(result)[-1] == ("verify_binding", False)
    assert "rollback" not in connector.calls


async def test_unreachable_before_tries_once_after(device: Device, versions: Versions) -> None:
    """B-5: an address that did not answer before the change is tried once afterwards, not
    through the whole back-off (the device stays locked to this job meanwhile)."""
    device.up = False
    result = await make_agent(FakeConnector(device)).run(make_job(versions, device))

    assert result.outcome is Outcome.UNCONFIRMED
    assert result.postcheck is not None
    assert len(result.postcheck.attempts) == 1


async def test_reachable_before_keeps_the_back_off(device: Device, versions: Versions) -> None:
    """B-5 leaves a device that answered before alone: a mismatch is retried before rolling
    back (e.g. a service restarting after the change)."""
    connector = FakeConnector(device, bind_noop=True)
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.postcheck is not None
    assert len(result.postcheck.attempts) > 1


async def test_no_confirmation_address_commit_error(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, fail={"commit": ConnectorError(DEVICE_API_ERROR)})
    result = await make_agent(connector).run(make_job(versions, device, confirm=None))

    assert result.outcome is Outcome.UNCONFIRMED
    assert "rollback" not in connector.calls


async def test_incomplete_chain_is_a_warning(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, drop_chain=True)
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.SUCCESS
    assert result.warnings == [CHAIN_INCOMPLETE]


async def test_read_binding_error_stops_before_upload(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, fail={"read_binding": ConnectorError(DEVICE_AUTH_FAILED)})
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.FAILED_UNCHANGED
    assert result.code == DEVICE_AUTH_FAILED
    assert "upload" not in connector.calls


async def test_service_not_offered(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, offered=("sslvpn",))
    result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.FAILED_UNCHANGED
    assert result.code == "service_unsupported"
    assert "upload" not in connector.calls


async def test_deadline_passed_before_upload(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device)
    job = make_job(versions, device, deadline=datetime.now(UTC) - timedelta(seconds=1))
    result = await make_agent(connector).run(job)

    assert result.outcome is Outcome.FAILED_UNCHANGED
    assert result.code == JOB_DEADLINE
    assert "upload" not in connector.calls


async def test_unexpected_error_after_upload(
    device: Device, versions: Versions, caplog: pytest.LogCaptureFixture
) -> None:
    connector = FakeConnector(device, crash_after_upload=RuntimeError(f"boom {CREDENTIAL_CANARY}"))
    with caplog.at_level(logging.ERROR):
        result = await make_agent(connector).run(make_job(versions, device))

    assert result.outcome is Outcome.UNCONFIRMED
    assert result.code == AGENT_ERROR
    assert "RuntimeError" in caplog.text
    assert CREDENTIAL_CANARY not in caplog.text
    assert CREDENTIAL_CANARY not in result.model_dump_json()


async def test_unexpected_error_before_upload(device: Device, versions: Versions) -> None:
    class Broken(FakeConnector):
        async def services(self, target):  # type: ignore[no-untyped-def]
            raise KeyError("x")

    result = await make_agent(Broken(device)).run(make_job(versions, device))

    assert result.outcome is Outcome.FAILED_UNCHANGED
    assert result.code == AGENT_ERROR


async def test_secrets_are_wiped_after_the_job(device: Device, versions: Versions) -> None:
    job = make_job(versions, device)
    await make_agent(FakeConnector(device)).run(job)

    assert job.push.material.key.reveal() == b""
    assert job.push.target.credential.reveal() == b""


# --- fault injection (W1-e) ------------------------------------------------------------------


async def test_fault_postcheck_mismatch_really_rolls_back(
    device: Device, versions: Versions
) -> None:
    connector = FakeConnector(device)
    policy = AgentPolicy(blocked=allow_all, fault_injection=True)
    job = make_job(versions, device, faults=[Fault.POSTCHECK_MISMATCH])
    result = await make_agent(connector, policy=policy).run(job)

    assert result.outcome is Outcome.ROLLED_BACK
    assert result.faults == [Fault.POSTCHECK_MISMATCH]
    # The device really served the new certificate, then the old one again.
    assert result.postcheck is not None
    assert result.postcheck.attempts[-1].verdict is Verdict.MATCH
    assert device.bound == "old-object"


async def test_fault_skip_rollback(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device)
    policy = AgentPolicy(blocked=allow_all, fault_injection=True)
    job = make_job(versions, device, faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK])
    result = await make_agent(connector, policy=policy).run(job)

    assert result.outcome is Outcome.ROLLBACK_FAILED
    assert "rollback" not in connector.calls
    record = next(s for s in result.steps if s.step is Step.ROLLBACK)
    assert (record.ok, record.code) == (False, FAULT_SKIP_ROLLBACK)


# --- removal cleanup pin (R-d, M4 closing 2026-12-10) -----------------------------------------


def test_cleanup_after_removal_trusts_only_the_reported_default() -> None:
    target = TargetInfo(
        kind="fake",
        host="device.example",
        port=443,
        address="127.0.0.1",
        params={},
        credential=Secret("x"),
        tls_pins=("a" * 64,),
    )

    def binding(details: dict[str, str]) -> DeviceBinding:
        return DeviceBinding(service="management", object_name="ours", details=details)

    reported = "b" * 64
    assert _with_default_pin(target, binding({DEFAULT_FINGERPRINT_DETAIL: reported})).tls_pins == (
        "a" * 64,
        reported,
    )
    # Nothing reported, already pinned, or not a SHA-256: the job's pins only.
    for details in (
        {},
        {DEFAULT_FINGERPRINT_DETAIL: "a" * 64},
        {DEFAULT_FINGERPRINT_DETAIL: "B" * 64},
        {DEFAULT_FINGERPRINT_DETAIL: "*"},
        {"other": reported},
    ):
        assert _with_default_pin(target, binding(details)) is target
