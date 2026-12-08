"""Push result decision (02 section 2.2, W1-a) and the TLS check verdict (M4 WP-1)."""

import pytest

from app.agent.confirm import verdict
from app.agent.decision import Next, after_error, after_push, after_rollback
from app.agent.protocol import AddressCheck, Outcome, Verdict

M, X, U = Verdict.MATCH, Verdict.MISMATCH, Verdict.UNREACHABLE
NEW, OLD = "a" * 64, "b" * 64


@pytest.mark.parametrize(
    ("pre", "post", "expected"),
    [
        (X, M, Outcome.SUCCESS),
        (X, X, Next.ROLLBACK),
        (X, U, Next.ROLLBACK),
        (U, M, Outcome.SUCCESS_UNVERIFIED_BEFORE),
        (U, U, Outcome.UNCONFIRMED),
        (U, X, Outcome.FAILED_NOT_ROLLED_BACK),
        (None, None, Outcome.WRITTEN_UNCONFIRMED),
    ],
)
def test_after_push(pre: Verdict | None, post: Verdict | None, expected: object) -> None:
    assert after_push(pre, post) == expected


@pytest.mark.parametrize(
    ("pre", "unchanged", "expected"),
    [
        (X, True, Outcome.FAILED_UNCHANGED),
        (U, True, Outcome.FAILED_UNCHANGED),
        (None, True, Outcome.FAILED_UNCHANGED),
        (X, False, Next.ROLLBACK),
        (U, False, Outcome.UNCONFIRMED),
        (None, False, Outcome.UNCONFIRMED),
    ],
)
def test_after_error(pre: Verdict | None, unchanged: bool, expected: object) -> None:
    assert after_error(pre, unchanged) == expected


@pytest.mark.parametrize(
    ("check", "expected"),
    [(M, Outcome.ROLLED_BACK), (X, Outcome.ROLLBACK_FAILED), (U, Outcome.ROLLBACK_FAILED)],
)
def test_after_rollback(check: Verdict, expected: Outcome) -> None:
    assert after_rollback(check) == expected


def address(ip: str, leaf: str | None, result: str = "ok") -> AddressCheck:
    return AddressCheck(ip=ip, result=result, leaf=leaf, chain=[] if leaf is None else [leaf])


@pytest.mark.parametrize(
    ("addresses", "expected"),
    [
        ([address("10.16.0.5", NEW)], M),
        ([address("10.16.0.5", OLD)], X),
        ([], U),
        ([address("10.16.0.5", None, "egress_unreachable")], U),
        # Several addresses (W1-a 3): every one that answers must serve the new leaf.
        ([address("10.16.0.5", NEW), address("10.16.0.6", OLD)], X),
        ([address("10.16.0.5", NEW), address("10.16.0.6", None, "egress_timeout")], M),
        ([address("10.16.0.5", NEW), address("10.16.0.6", NEW)], M),
    ],
)
def test_verdict(addresses: list[AddressCheck], expected: Verdict) -> None:
    assert verdict(addresses, {NEW}) is expected
