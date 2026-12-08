"""Work protocol v1, secrets and the local channel (M4 WP-1)."""

import base64
import json
import logging
import pickle
import uuid
from pathlib import Path

import pytest
from pydantic import ValidationError

from app.agent.channel import LocalChannel
from app.agent.protocol import JobMessage, Outcome, ResultMessage
from app.agent.runner import (
    JOB_INVALID,
    JOB_TYPE_NOT_ALLOWED,
    PROTOCOL_UNSUPPORTED,
)
from app.agent.secrets import MASK, REVEAL, Secret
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


# --- secrets ---------------------------------------------------------------------------------


def test_secret_never_shows_its_value(caplog: pytest.LogCaptureFixture) -> None:
    secret = Secret(CREDENTIAL_CANARY)
    with caplog.at_level(logging.INFO):
        logging.getLogger("t").info("value %s %r", secret, secret)
    shown = [repr(secret), str(secret), f"{secret}", f"{secret!r}", caplog.text]
    assert all(CREDENTIAL_CANARY not in text for text in shown)
    assert secret.reveal_text() == CREDENTIAL_CANARY


def test_secret_cannot_be_pickled() -> None:
    with pytest.raises(TypeError):
        pickle.dumps(Secret(CREDENTIAL_CANARY))


def test_wipe() -> None:
    secret = Secret(b"key material")
    secret.wipe()
    assert secret.reveal() == b""
    assert not secret


def test_message_dump_masks_secrets_unless_revealed(versions: Versions) -> None:
    job = make_job(versions, None, confirm=None)
    plain = job.model_dump_json()
    assert CREDENTIAL_CANARY not in plain
    assert json.loads(plain)["push"]["target"]["credential"] == MASK
    assert job.model_dump()["push"]["material"]["key"] == MASK
    assert CREDENTIAL_CANARY not in repr(job)

    revealed = json.loads(job.model_dump_json(context={REVEAL: True}))
    credential = revealed["push"]["target"]["credential"]
    assert base64.b64decode(credential).decode() == CREDENTIAL_CANARY


def test_masked_value_is_not_a_secret(versions: Versions) -> None:
    """A message dumped without REVEAL cannot be sent by mistake: the mask does not parse."""
    job = make_job(versions, None, confirm=None)
    with pytest.raises(ValidationError):
        JobMessage.model_validate_json(job.model_dump_json())


def test_validation_errors_do_not_echo_input(versions: Versions) -> None:
    job = make_job(versions, None, confirm=None)
    data = json.loads(job.model_dump_json(context={REVEAL: True}))
    data["push"]["target"]["port"] = 0
    data["push"]["material"]["fingerprint"] = "not-a-fingerprint"
    with pytest.raises(ValidationError) as info:
        JobMessage.model_validate(data)
    text = str(info.value)
    assert data["push"]["target"]["credential"] not in text
    assert "not-a-fingerprint" not in text


# --- messages --------------------------------------------------------------------------------


def test_round_trip(versions: Versions) -> None:
    job = make_job(versions, None, confirm="www.example.com@10.16.0.5:8443")
    again = JobMessage.model_validate_json(job.model_dump_json(context={REVEAL: True}))
    assert again.push.target.credential.reveal_text() == CREDENTIAL_CANARY
    assert again.push.material.key.reveal() == job.push.material.key.reveal()
    assert again.model_dump() == job.model_dump()


@pytest.mark.parametrize(
    ("path", "value"),
    [
        (("unexpected",), 1),
        (("push", "unexpected"), 1),
        (("push", "target", "kind"), "Bad Kind"),
        (("push", "target", "ip"), "not-an-ip"),
        (("push", "confirm"), "ftp://example.com"),
        (("push", "material", "short_name"), "../etc"),
        (("push", "faults"), ["unknown_fault"]),
        (("issued_at",), "2026-12-08T10:00:00"),  # no time zone
    ],
)
def test_invalid_job_is_refused(versions: Versions, path: tuple[str, ...], value: object) -> None:
    data = json.loads(
        make_job(versions, None, confirm=None).model_dump_json(context={REVEAL: True})
    )
    node = data
    for key in path[:-1]:
        node = node[key]
    node[path[-1]] = value
    with pytest.raises(ValidationError):
        JobMessage.model_validate(data)


# --- the agent's boundary --------------------------------------------------------------------


def _raw(versions: Versions, **changes: object) -> str:
    data = json.loads(
        make_job(versions, None, confirm=None).model_dump_json(context={REVEAL: True})
    )
    data.update(changes)
    return json.dumps(data)


async def test_handle_refuses_other_protocol_versions(tmp_path: Path, versions: Versions) -> None:
    connector = FakeConnector(Device(tmp_path, versions))
    answer = ResultMessage.model_validate_json(
        await make_agent(connector).handle(_raw(versions, protocol_version=2))
    )
    assert (answer.outcome, answer.code) == (Outcome.REJECTED, PROTOCOL_UNSUPPORTED)
    assert connector.calls == []


async def test_handle_refuses_unknown_job_types(tmp_path: Path, versions: Versions) -> None:
    connector = FakeConnector(Device(tmp_path, versions))
    answer = ResultMessage.model_validate_json(
        await make_agent(connector).handle(_raw(versions, job_type="inspect"))
    )
    assert (answer.outcome, answer.code) == (Outcome.REJECTED, JOB_TYPE_NOT_ALLOWED)


async def test_handle_refuses_invalid_jobs(tmp_path: Path, versions: Versions) -> None:
    connector = FakeConnector(Device(tmp_path, versions))
    job_id = str(uuid.uuid4())
    answer = ResultMessage.model_validate_json(
        await make_agent(connector).handle(_raw(versions, job_id=job_id, deadline="soon"))
    )
    assert (answer.outcome, answer.code) == (Outcome.REJECTED, JOB_INVALID)
    assert str(answer.job_id) == job_id


async def test_handle_without_an_id_raises(tmp_path: Path, versions: Versions) -> None:
    connector = FakeConnector(Device(tmp_path, versions))
    with pytest.raises(ValueError, match=JOB_INVALID):
        await make_agent(connector).handle('{"hello": 1}')


async def test_local_channel(tmp_path: Path, versions: Versions) -> None:
    device = Device(tmp_path, versions)
    async with device.serve():
        connector = FakeConnector(device)
        job = make_job(versions, device)
        result = await LocalChannel(make_agent(connector)).submit(job)

    assert result.outcome is Outcome.SUCCESS
    assert result.job_id == job.job_id
    # The agent worked on its own parsed copy, and the console's copy is wiped too.
    assert connector.seen_credential == [CREDENTIAL_CANARY]
    assert job.push.target.credential.reveal() == b""
    assert job.push.material.key.reveal() == b""
