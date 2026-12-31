"""TLS checks before and after a push, with ``app.probe`` (D2: in the agent, not a Connector).

One check = one probe of the confirmation address with ``details=False`` (handshake and chain
only), every address it resolves to. The verdict against the expected fingerprints:

- ``match``: at least one address answered, and every address that answered serves an
  expected leaf (W1-a 3: with several addresses, all of them);
- ``unreachable``: no address answered with a certificate;
- ``mismatch``: otherwise.

After a push the check repeats with back-off (``PostcheckPlan``) until it matches, because the
device may be restarting its service.
"""

import asyncio
import contextlib
from collections.abc import Awaitable, Callable, Collection, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from app.agent.policy import AgentPolicy, Resolver
from app.agent.protocol import AddressCheck, CheckAttempt, CheckRecord, PostcheckPlan, Verdict
from app.certs.parse import public_key_pin
from app.checker.order import pick_leaf
from app.probe import AddressResult, Target, probe
from app.probe.result import HANDSHAKE_FAILED, OK

# One check: the probe's own deadline (the default 60 s is meant for inspections).
CHECK_DEADLINE_SECONDS = 30.0

Sleep = Callable[[float], Awaitable[None]]


@dataclass(frozen=True)
class CheckTools:
    policy: AgentPolicy
    resolver: Resolver
    connect_timeout: float
    sleep: Sleep = asyncio.sleep


def _leaf(address: AddressResult) -> tuple[str | None, x509.Certificate | None]:
    """The leaf's fingerprint and the leaf (``None`` when it cannot be read)."""
    if not address.chain:
        return None, None
    try:
        certs = [x509.load_der_x509_certificate(sent.der()) for sent in address.chain]
    except ValueError:
        return address.chain[0].sha256, None
    leaf = pick_leaf(certs)
    sha256 = next(
        (sent.sha256 for sent, cert in zip(address.chain, certs, strict=True) if cert is leaf),
        address.chain[0].sha256,
    )
    return sha256, leaf


def public_keys(leaves: Mapping[str, x509.Certificate]) -> dict[str, str]:
    """The public key's pin of each leaf, without those whose key cannot be read."""
    keys: dict[str, str] = {}
    for sha256, leaf in leaves.items():
        with contextlib.suppress(ValueError, UnsupportedAlgorithm):
            keys[sha256] = public_key_pin(leaf)
    return keys


def verdict(addresses: Sequence[AddressCheck], expected: Collection[str]) -> Verdict:
    answered = [a for a in addresses if a.result == OK and a.leaf is not None]
    if not answered:
        return Verdict.UNREACHABLE
    if all(a.leaf in expected for a in answered):
        return Verdict.MATCH
    return Verdict.MISMATCH


def verdict_gone(addresses: Sequence[AddressCheck], absent: Collection[str]) -> Verdict:
    """Remove jobs (WP-7): ``match`` when every address that answered serves none of
    ``absent``."""
    answered = [a for a in addresses if a.result == OK and a.leaf is not None]
    if not answered:
        return Verdict.UNREACHABLE
    if all(a.leaf not in absent for a in answered):
        return Verdict.MATCH
    return Verdict.MISMATCH


def refused(attempt: CheckAttempt) -> bool:
    """Every address checked was reached and refused the TLS handshake."""
    return bool(attempt.addresses) and all(a.result == HANDSHAKE_FAILED for a in attempt.addresses)


async def check_once(
    target: Target,
    expected: Collection[str],
    tools: CheckTools,
    *,
    absent: Collection[str] | None = None,
) -> CheckAttempt:
    """One check; with ``absent`` the verdict is ``verdict_gone`` instead."""
    return (await check_with_leaves(target, expected, tools, absent=absent))[0]


async def check_with_leaves(
    target: Target,
    expected: Collection[str],
    tools: CheckTools,
    *,
    absent: Collection[str] | None = None,
) -> tuple[CheckAttempt, dict[str, x509.Certificate]]:
    """``check_once``, and each leaf seen by its fingerprint (M5 WP-4e; not reported)."""
    at = datetime.now(UTC)
    result = await probe(
        target,
        resolver=tools.resolver,
        blocked=lambda ip: not tools.policy.allows(ip),
        connect_timeout=tools.connect_timeout,
        deadline_seconds=CHECK_DEADLINE_SECONDS,
        details=False,
    )
    addresses: list[AddressCheck] = []
    leaves: dict[str, x509.Certificate] = {}
    for a in result.addresses:
        leaf, cert = _leaf(a)
        if leaf is not None and cert is not None:
            leaves[leaf] = cert
        addresses.append(
            AddressCheck(
                ip=a.ip, result=a.result, leaf=leaf, chain=[sent.sha256 for sent in a.chain]
            )
        )
    judged = verdict(addresses, expected) if absent is None else verdict_gone(addresses, absent)
    attempt = CheckAttempt(at=at, verdict=judged, addresses=addresses, error=result.error)
    return attempt, leaves


async def check_until_match(
    target: Target, expected: Collection[str], plan: PostcheckPlan, tools: CheckTools
) -> CheckRecord:
    attempts: list[CheckAttempt] = []
    waits = [plan.first_wait, *plan.intervals]
    for wait in waits:
        if wait > 0:
            await tools.sleep(wait)
        attempt = await check_once(target, expected, tools)
        attempts.append(attempt)
        if attempt.verdict is Verdict.MATCH:
            break
    return CheckRecord(expected=sorted(expected), verdict=attempts[-1].verdict, attempts=attempts)


async def check_until_gone(
    target: Target,
    absent: Collection[str],
    plan: PostcheckPlan,
    tools: CheckTools,
    rightful: Collection[str] = (),
    *,
    until_refused: bool = False,
) -> CheckRecord:
    """After a removal: repeat with back-off until no address serves any of ``absent``.
    ``rightful`` (M5 WP-4p): public keys of the certificates the device now uses there; one of
    ``absent`` with such a key is the certificate from before, not one left behind.
    ``until_refused`` (M5 WP-4s): stop as well once the device refuses the handshake."""
    attempts: list[CheckAttempt] = []
    for wait in [plan.first_wait, *plan.intervals]:
        if wait > 0:
            await tools.sleep(wait)
        attempt, leaves = await check_with_leaves(target, (), tools, absent=absent)
        back = {sha256 for sha256, key in public_keys(leaves).items() if key in rightful}
        if back:
            judged = verdict_gone(attempt.addresses, set(absent) - back)
            attempt = attempt.model_copy(update={"verdict": judged})
        attempts.append(attempt)
        if attempt.verdict is Verdict.MATCH or (until_refused and refused(attempt)):
            break
    return CheckRecord(
        expected=[], verdict=attempts[-1].verdict, attempts=attempts, absent=sorted(absent)
    )


def chain_complete(record: CheckRecord, expected_chain: Collection[str]) -> bool:
    """Every address that served the new leaf also sent every intermediate of the version
    (W1-c; a root need not be sent)."""
    final = record.attempts[-1]
    served = [a for a in final.addresses if a.result == OK and a.leaf in record.expected]
    return all(set(expected_chain) <= set(a.chain) for a in served)
