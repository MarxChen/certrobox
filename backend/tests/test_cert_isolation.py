"""Certificate parsing in a resource-limited child process (M2 WP-3, app.certs.isolation)."""

import asyncio
import logging
import time

import pytest

from app.certs.errors import IssueCode
from app.certs.isolation import (
    CertParser,
    ImportRequest,
    ParseFailed,
    ParserBusy,
    ParseResourceLimit,
    evaluate,
)
from app.certs.limits import ImportLimits
from app.certs.parse import private_key_pkcs8_der
from tests import cert_fixtures as f

SECRET_MESSAGE = "do-not-log-this-text"


def _request(*files: bytes, password: str | None = None, require: bool = True) -> ImportRequest:
    return ImportRequest(
        files=files,
        password=password,
        now=f.NOW,
        expiring_within_days=30,
        require_private_key=require,
        limits=ImportLimits(),
    )


# Work functions run in the child, so they live at module level (imported by name there).


def _sleep(seconds: float) -> str:
    time.sleep(seconds)
    return "slept"


def _spin(_: object) -> None:
    while True:
        pass


def _allocate(megabytes: int) -> int:
    return len(bytearray(megabytes * 1024 * 1024))


def _fail(_: object) -> None:
    raise ValueError(SECRET_MESSAGE)


def test_evaluate_accepted_returns_key_and_chain() -> None:
    h = f.hierarchy()
    outcome = evaluate(_request(f.pem(h.leaf, h.inter, h.root), f.key_bytes(h.leaf_key)))
    assert outcome.accepted
    assert outcome.leaf_der == f.der(h.leaf)
    assert outcome.chain_der == (f.der(h.inter),)
    assert outcome.has_private_key
    assert outcome.private_key_der == private_key_pkcs8_der(h.leaf_key)
    assert outcome.formats == ("key", "pem")
    assert "private_key_der" not in repr(outcome)


def test_evaluate_rejected_keeps_no_key() -> None:
    h = f.hierarchy()
    outcome = evaluate(_request(f.pem(h.leaf), f.key_bytes(f.ec_key())))
    assert not outcome.accepted
    assert outcome.has_private_key
    assert outcome.private_key_der is None
    assert IssueCode.PRIVATE_KEY_MISMATCH in {x.code for x in outcome.findings}


def test_evaluate_parse_error_is_a_finding() -> None:
    outcome = evaluate(_request(b"not a certificate"))
    assert not outcome.accepted
    assert [x.code for x in outcome.findings] == [IssueCode.UNPARSEABLE]


def test_request_repr_hides_files_and_password() -> None:
    request = _request(b"file-content", password=f.PASSWORD)
    assert "file-content" not in repr(request)
    assert f.PASSWORD not in repr(request)


async def test_parser_runs_in_child_process() -> None:
    h = f.hierarchy()
    parser = CertParser(workers=2, cpu_seconds=10, memory_mb=1024)
    outcome = await parser.evaluate(
        _request(f.pfx(h.leaf_key, h.leaf, [h.inter]), password=f.PASSWORD)
    )
    assert outcome.accepted
    assert outcome.formats == ("pkcs12",)
    assert outcome.private_key_der == private_key_pkcs8_der(h.leaf_key)


async def test_parser_busy_when_all_slots_are_used() -> None:
    parser = CertParser(workers=1, cpu_seconds=10, memory_mb=1024)
    first = asyncio.create_task(parser.run(_sleep, 1.0))
    await asyncio.sleep(0.05)
    with pytest.raises(ParserBusy):
        await parser.run(_sleep, 0)
    assert await first == "slept"
    # The slot is free again.
    assert await parser.run(_sleep, 0) == "slept"


async def test_cpu_limit_stops_the_child() -> None:
    parser = CertParser(workers=1, cpu_seconds=1, memory_mb=1024)
    started = time.monotonic()
    with pytest.raises(ParseResourceLimit):
        await parser.run(_spin, None)
    assert time.monotonic() - started < 10
    # The parser keeps working afterwards.
    assert await parser.run(_sleep, 0) == "slept"


async def test_memory_limit_stops_the_child() -> None:
    parser = CertParser(workers=1, cpu_seconds=10, memory_mb=512)
    with pytest.raises(ParseResourceLimit):
        await parser.run(_allocate, 2048)
    assert await parser.run(_allocate, 1) == 1024 * 1024


async def test_unexpected_error_is_logged_by_type_only(caplog: pytest.LogCaptureFixture) -> None:
    parser = CertParser(workers=1, cpu_seconds=10, memory_mb=1024)
    with caplog.at_level(logging.ERROR), pytest.raises(ParseFailed) as info:
        await parser.run(_fail, None)
    assert "ValueError" in caplog.text
    assert SECRET_MESSAGE not in caplog.text
    assert SECRET_MESSAGE not in repr(info.value)
