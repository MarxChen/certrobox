"""crx-agent: force push and automatic pins (M5 WP-4t, T-1..T-15), with the fake Connector and a
local TLS "device"."""

import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.agent.policy import AgentPolicy
from app.agent.protocol import (
    BindingRecord,
    CleanupJobMessage,
    CleanupPayload,
    Fault,
    JobMessage,
    Outcome,
    PushPayload,
    TargetSpec,
    Verdict,
)
from app.agent.readback import uses
from app.agent.runner import (
    BINDING_NOT_NEW,
    BINDING_UNPROVEN,
    BINDING_VERIFIED,
    FORCE_UNSUPPORTED,
    FORCED_CHECK_FAILED,
    PINS_UPDATED,
)
from app.agent.secrets import Secret
from app.certs.parse import fingerprint
from app.connectors.base import (
    DEVICE_API_ERROR,
    DEVICE_AUTH_FAILED,
    DEVICE_UNREACHABLE,
    SERIAL_DETAIL,
    SHA1_DETAIL,
    ConnectorError,
    DeviceBinding,
)
from tests.agent_fixtures import (
    CREDENTIAL_CANARY,
    Device,
    FakeConnector,
    Versions,
    allow_all,
    identity,
    make_agent,
    make_job,
)

WEB = "web"
FAULTS = AgentPolicy(blocked=allow_all, fault_injection=True)


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def device(tmp_path: Path, versions: Versions) -> AsyncIterator[Device]:
    dev = Device(tmp_path, versions)
    async with dev.serve():
        yield dev


def fake(device: Device, tells: str | None = "values", **options: object) -> FakeConnector:
    return FakeConnector(device, offered=(WEB,), tells=tells, **options)  # type: ignore[arg-type]


def forced(versions: Versions, device: Device, **options: object) -> JobMessage:
    return make_job(versions, device, service=WEB, force=True, **options)  # type: ignore[arg-type]


# --- judging by the values read back (T-15) ---------------------------------------------------


def test_uses(versions: Versions) -> None:
    new = versions.new
    values = identity(new)

    def told(fp: str | None = None, name: str | None = "x", **details: str) -> DeviceBinding:
        return DeviceBinding(service=WEB, object_name=name, fingerprint=fp, details=details)

    assert uses(told(fingerprint(new)), new) is True
    assert uses(told(fingerprint(versions.old)), new) is False
    assert uses(told(**values), new) is True
    assert uses(told(**identity(versions.old)), new) is False
    # One value that differs is enough.
    assert uses(told(**{**values, SHA1_DETAIL: "0" * 40}), new) is False
    assert uses(told(**{**values, SERIAL_DETAIL: "1"}), new) is False
    # FortiWeb 7.6 tells the serial number only; without it nothing is proven, nor by the name.
    assert uses(told(**{SERIAL_DETAIL: values[SERIAL_DETAIL]}), new) is True
    assert uses(told(**{k: v for k, v in values.items() if k != SERIAL_DETAIL}), new) is None
    assert uses(told(), new) is None
    # Nothing in use at all.
    assert uses(told(name=None), new) is False


# --- force push (T-1..T-7, T-13..T-15) --------------------------------------------------------


@pytest.mark.parametrize("tells", ["values", "sha256"])
async def test_ssl_check_passes(device: Device, versions: Versions, tells: str) -> None:
    result = await make_agent(fake(device, tells)).run(forced(versions, device))
    assert (result.outcome, result.code, result.warnings) == (Outcome.SUCCESS, None, [])
    # Before and after, as the device told them (T-14).
    assert result.previous is not None
    assert result.current is not None
    if tells == "values":
        assert result.previous.details == identity(versions.old)
        assert result.current.details == identity(versions.new)
    else:
        assert result.previous.fingerprint == fingerprint(versions.old)
        assert result.current.fingerprint == fingerprint(versions.new)
    assert [s.step.value for s in result.steps][-2:] == ["verify_binding", "postcheck"]


async def test_ssl_check_does_not_count(device: Device, versions: Versions) -> None:
    """T-2, T-4: another certificate at the address, before and after: written, not undone."""
    connector = fake(device)
    job = forced(versions, device, faults=[Fault.POSTCHECK_MISMATCH])
    result = await make_agent(connector, policy=FAULTS).run(job)
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED)
    assert result.warnings == [FORCED_CHECK_FAILED]
    assert device.leaves[device.bound] == versions.new
    assert "rollback" not in connector.calls


async def test_ssl_check_not_answering(device: Device, versions: Versions) -> None:
    device.up = False
    result = await make_agent(fake(device)).run(forced(versions, device))
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED)
    assert result.warnings == [FORCED_CHECK_FAILED]
    assert result.postcheck is not None
    assert result.postcheck.verdict is Verdict.UNREACHABLE
    # It did not answer before either: one try, not minutes of them.
    assert len(result.postcheck.attempts) == 1


async def test_wrong_address_is_shown_not_refused(device: Device, versions: Versions) -> None:
    """The address presents another certificate than the device says it uses: an ordinary push
    stops before a change (M5 WP-4e), a forced one goes on."""
    job = make_job(versions, device, service=WEB)
    result = await make_agent(fake(device, "sha256", tells_other="stranger")).run(job)
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, "confirm_wrong_certificate")

    class Elsewhere(FakeConnector):
        """The place changed is not the one behind the address."""

        used = "stranger"

        async def read_binding(self, target, service):  # type: ignore[no-untyped-def]
            self.calls.append("read_binding")
            return DeviceBinding(service, self.used, self.device.fingerprints[self.used])

        async def bind(self, target, service, obj):  # type: ignore[no-untyped-def]
            self.used = obj.object_name

    connector = Elsewhere(device, offered=(WEB,))
    result = await make_agent(connector).run(forced(versions, device))
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED)
    assert result.warnings == [FORCED_CHECK_FAILED]
    assert connector.used.startswith("www-example-")
    # What the check before the change found stays visible.
    [found] = [s for s in result.steps if s.code == "confirm_wrong_certificate"]
    assert not found.ok
    assert result.postcheck is not None
    assert len(result.postcheck.attempts) == 1


async def test_no_address(device: Device, versions: Versions) -> None:
    result = await make_agent(fake(device)).run(forced(versions, device, confirm=None))
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED)
    assert result.warnings == []


async def test_already_current_needs_the_devices_word(device: Device, versions: Versions) -> None:
    agent = make_agent(fake(device))
    await agent.run(forced(versions, device))
    result = await agent.run(forced(versions, device))
    assert result.outcome is Outcome.ALREADY_CURRENT
    assert result.previous is not None
    assert result.current == result.previous


@pytest.mark.parametrize("code", [DEVICE_UNREACHABLE, DEVICE_AUTH_FAILED])
async def test_device_first(device: Device, versions: Versions, code: str) -> None:
    """T-3, T-13: no connection, no login or no reading: nothing is changed."""
    connector = fake(device, fail={"read_binding": ConnectorError(code)})
    result = await make_agent(connector).run(forced(versions, device))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, code)
    assert "upload" not in connector.calls


@pytest.mark.parametrize("tells", ["values", "sha256"])
async def test_other_certificate_is_rolled_back(
    device: Device, versions: Versions, tells: str
) -> None:
    connector = fake(device, tells, bind_wrong=True)
    result = await make_agent(connector).run(forced(versions, device))
    assert (result.outcome, result.code) == (Outcome.ROLLED_BACK, BINDING_NOT_NEW)
    assert device.bound == "old-object"
    assert result.current == result.previous
    assert [(s.step.value, s.ok) for s in result.steps][-3:] == [
        ("verify_binding", False),
        ("rollback", True),
        ("verify_binding", True),
    ]


async def test_same_name_other_values_is_rolled_back(device: Device, versions: Versions) -> None:
    """T-15: the name alone does not count."""

    class SameName(FakeConnector):
        async def bind(self, target, service, obj):  # type: ignore[no-untyped-def]
            await super().bind(target, service, obj)
            self.device.leaves[obj.object_name] = versions.other

    connector = SameName(device, offered=(WEB,), tells="values")
    result = await make_agent(connector).run(forced(versions, device))
    assert (result.outcome, result.code) == (Outcome.ROLLED_BACK, BINDING_NOT_NEW)


@pytest.mark.parametrize("skipped", [False, True])
async def test_rollback_failed(device: Device, versions: Versions, skipped: bool) -> None:
    connector = fake(device, bind_wrong=True, rollback_noop=not skipped)
    faults = [Fault.SKIP_ROLLBACK] if skipped else []
    agent = make_agent(connector, policy=FAULTS)
    result = await agent.run(forced(versions, device, faults=faults))
    assert (result.outcome, result.code) == (Outcome.ROLLBACK_FAILED, BINDING_NOT_NEW)
    assert device.bound == "stranger"


async def test_failed_steps(device: Device, versions: Versions) -> None:
    error = ConnectorError(DEVICE_API_ERROR)
    connector = fake(device, fail={"upload": error})
    result = await make_agent(connector).run(forced(versions, device))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_API_ERROR)

    # Rolled back although the SSL Check never answered: the setting tells it worked.
    device.up = False
    connector = fake(device, bind_then_fail=error)
    result = await make_agent(connector).run(forced(versions, device))
    assert (result.outcome, result.code) == (Outcome.ROLLED_BACK, DEVICE_API_ERROR)
    assert device.bound == "old-object"


async def test_unproven_is_unconfirmed(device: Device, versions: Versions) -> None:
    connector = fake(device, None)
    result = await make_agent(connector).run(forced(versions, device))
    assert (result.outcome, result.code) == (Outcome.UNCONFIRMED, BINDING_UNPROVEN)
    assert "rollback" not in connector.calls

    connector = fake(device, fail={"verify_binding": ConnectorError(DEVICE_UNREACHABLE)})
    device.bound = "old-object"
    result = await make_agent(connector).run(forced(versions, device))
    assert (result.outcome, result.code) == (Outcome.UNCONFIRMED, DEVICE_UNREACHABLE)


async def test_not_for_the_management_service(device: Device, versions: Versions) -> None:
    connector = FakeConnector(device, tells="sha256")
    result = await make_agent(connector).run(make_job(versions, device, force=True))
    assert (result.outcome, result.code) == (Outcome.REJECTED, FORCE_UNSUPPORTED)
    assert connector.calls == []


async def test_ordinary_push_without_address_compares_values(
    device: Device, versions: Versions
) -> None:
    connector = fake(device, tells_other="stranger")
    result = await make_agent(connector).run(make_job(versions, device, service=WEB, confirm=None))
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, None)
    assert BINDING_NOT_NEW in result.warnings


# --- automatic pins (T-8..T-12) ---------------------------------------------------------------

OLD_PIN = "c" * 64


async def test_changed_management_certificate_is_trusted(
    device: Device, versions: Versions
) -> None:
    connector = fake(device)
    job = make_job(
        versions, device, service=WEB, port=device.port, tls_pins=[OLD_PIN], auto_pin=True
    )
    result = await make_agent(connector).run(job)
    assert result.outcome is Outcome.SUCCESS
    assert result.warnings == [PINS_UPDATED]
    assert result.repinned is not None
    old = versions.old
    assert result.repinned.fingerprint == fingerprint(old)
    assert result.repinned.subject == old.subject.rfc4514_string()
    assert result.repinned.issuer == old.issuer.rfc4514_string()
    assert result.repinned.not_after == old.not_valid_after_utc
    # One update per job (T-12): the device presents the new certificate by the last read, and
    # the job still trusts only what it found at the start.
    assert set(connector.seen_pins) == {(OLD_PIN, fingerprint(old))}
    assert CREDENTIAL_CANARY not in result.model_dump_json()


@pytest.mark.parametrize(
    ("pins", "auto"),
    [
        # T-9: never pinned: a person decides.
        ([], True),
        # Not allowed by the console (the management address changed).
        ([OLD_PIN], False),
    ],
)
async def test_not_trusted(device: Device, versions: Versions, pins: list[str], auto: bool) -> None:
    connector = fake(device)
    job = make_job(versions, device, service=WEB, port=device.port, tls_pins=pins, auto_pin=auto)
    result = await make_agent(connector).run(job)
    assert (result.repinned, result.warnings) == (None, [])
    assert set(connector.seen_pins) == {tuple(pins)}


async def test_still_pinned_or_not_answering(device: Device, versions: Versions) -> None:
    job = make_job(
        versions,
        device,
        service=WEB,
        port=device.port,
        tls_pins=[fingerprint(versions.old)],
        auto_pin=True,
    )
    result = await make_agent(fake(device)).run(job)
    assert (result.repinned, result.warnings) == (None, [])
    device.up = False
    job = make_job(
        versions, device, service=WEB, port=device.port, tls_pins=[OLD_PIN], auto_pin=True
    )
    # The Connector is asked all the same and reports what is wrong.
    connector = fake(device)
    result = await make_agent(connector).run(job)
    assert result.repinned is None
    assert "read_binding" in connector.calls


async def test_cleanup_reports_it_too(device: Device, versions: Versions) -> None:
    connector = fake(device)
    now = datetime.now(UTC)
    job = CleanupJobMessage(
        job_id=uuid.uuid4(),
        trace_id=None,
        issued_at=now,
        deadline=now + timedelta(minutes=5),
        cleanup=CleanupPayload(
            target=TargetSpec(
                kind="fake",
                host="device.example",
                port=device.port,
                ip="127.0.0.1",
                credential=Secret(CREDENTIAL_CANARY),
                tls_pins=[OLD_PIN],
                auto_pin=True,
            ),
            service=WEB,
            keep=[BindingRecord(service=WEB, object_name="old-object")],
        ),
    )
    result = await make_agent(connector).run_cleanup(job)
    assert result.outcome is Outcome.SUCCESS
    assert result.warnings == [PINS_UPDATED]
    assert result.repinned is not None
    assert result.repinned.fingerprint == fingerprint(versions.old)


def test_off_unless_the_console_says_so(versions: Versions) -> None:
    """Messages from before WP-4t have neither field."""
    push = PushPayload(
        target=TargetSpec(
            kind="fake", host="device.example", port=443, credential=Secret(CREDENTIAL_CANARY)
        ),
        service=WEB,
        material=versions.material(),
    )
    assert (push.force, push.target.auto_pin) == (False, False)
