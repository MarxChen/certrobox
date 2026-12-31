"""Pushes and removals of a certificate that several servers of the device present, each checked
on its own address (M5 WP-4m, S-4..S-8, approved 2026-12-26). Since WP-4u (2026-12-31) the setting
read back from the device decides about a push, not the checks. The servers are TLS services on
127.0.0.1, one port each, that follow what the fake device binds."""

import json
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest
from cryptography import x509
from pydantic import ValidationError

from app.agent.address_guard import AddressVerdict, Place, is_gone, judge_place, place_of
from app.agent.decision import Next, after_push, after_push_servers, together
from app.agent.policy import AgentPolicy
from app.agent.protocol import (
    AddressCheck,
    BindingRecord,
    CheckAttempt,
    Fault,
    JobMessage,
    JobType,
    Outcome,
    PostcheckPlan,
    PushPayload,
    RemoveJobMessage,
    RemovePayload,
    ResultMessage,
    ServerConfirm,
    Step,
    TargetSpec,
    Verdict,
)
from app.agent.runner import (
    BINDING_NOT_NEW,
    BINDING_VERIFIED,
    CONFIRM_NOT_COMPARED,
    CONFIRM_SERVER_GONE,
    CONFIRM_SERVER_UNREACHABLE,
    CONFIRM_WRONG_ADDRESS,
    REMOVE_NOT_CONFIRMED,
    REMOVE_REFUSED,
    REMOVE_STILL_SERVED,
    SHARED_CHECK_FAILED,
)
from app.agent.secrets import REVEAL, Secret
from app.certs.parse import fingerprint, public_key_pin
from app.connectors.base import (
    ADDRESSES_DETAIL,
    DEVICE_API_ERROR,
    PUBLIC_KEY_DETAIL,
    SERVES_DETAIL,
    SERVES_LISTED,
    USED_BY_MAX,
    ConnectorError,
    DeviceBinding,
    DeviceInventory,
    InventoryObject,
    ScopeOption,
    TargetInfo,
    UploadedObject,
)
from app.probe import parse_target
from tests.agent_fixtures import (
    SERVICE,
    Device,
    FakeConnector,
    Versions,
    allow_all,
    make_agent,
    make_job,
)

M, X, U = Verdict.MATCH, Verdict.MISMATCH, Verdict.UNREACHABLE
A, B = "root: www-vs", "vd1: www-vs"


@dataclass
class SharedConnector(FakeConnector):
    """One certificate, presented by ``servers``; those in ``stuck`` keep what they had."""

    servers: dict[str, Device] = field(default_factory=dict)
    stuck: set[str] = field(default_factory=set)
    # Go down when the certificate changes, and stay down.
    drops: set[str] = field(default_factory=set)
    # What the device lists: by default every server, where it listens.
    used_by: tuple[str, ...] | None = None
    unreadable: bool = False
    bound_key: str = ""

    def _follow(self) -> None:
        for name, server in self.servers.items():
            if name in self.drops:
                server.up = False
            if name not in self.stuck:
                server.objects = self.device.objects
                server.bound = self.device.bound

    async def read_binding(self, target: TargetInfo, service: str) -> DeviceBinding:
        binding = await super().read_binding(target, service)
        details = {**binding.details, SERVES_DETAIL: SERVES_LISTED}
        return DeviceBinding(service, binding.object_name, None, details)

    async def bind(self, target: TargetInfo, service: str, obj: UploadedObject) -> None:
        try:
            await super().bind(target, service, obj)
        finally:
            self._follow()

    async def rollback(self, target: TargetInfo, service: str, previous: DeviceBinding) -> None:
        await super().rollback(target, service, previous)
        self._follow()

    async def inventory(self, target: TargetInfo) -> DeviceInventory:
        if self.unreadable:
            raise ConnectorError(DEVICE_API_ERROR)
        names = tuple(self.servers) if self.used_by is None else self.used_by
        listed = ";".join(f"127.0.0.1:{self.servers[n].port}" for n in names if n in self.servers)
        option = ScopeOption(
            {}, {PUBLIC_KEY_DETAIL: self.bound_key, ADDRESSES_DETAIL: listed}, names
        )
        return DeviceInventory(
            {SERVICE: [option]}, [InventoryObject(n, True) for n in self.device.objects]
        )


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def shared(tmp_path: Path, versions: Versions) -> AsyncIterator[SharedConnector]:
    device = Device(tmp_path, versions)
    first, second = Device(tmp_path, versions), Device(tmp_path, versions)
    async with first.serve(), second.serve():
        yield SharedConnector(
            device,
            servers={A: first, B: second},
            bound_key=public_key_pin(versions.old),
            tells="values",
        )


def confirms(shared: SharedConnector) -> list[ServerConfirm]:
    return [ServerConfirm(server=n, address=s.confirm()) for n, s in shared.servers.items()]


def job_for(
    versions: Versions,
    shared: SharedConnector,
    *,
    faults: Sequence[Fault] = (),
    to: Sequence[ServerConfirm] | None = None,
) -> JobMessage:
    job = make_job(versions, None, faults=faults)
    chosen = confirms(shared) if to is None else list(to)
    return job.model_copy(update={"push": job.push.model_copy(update={"confirms": chosen})})


async def push(versions: Versions, shared: SharedConnector, **more: object) -> ResultMessage:
    policy = AgentPolicy(blocked=allow_all, fault_injection=True)
    return await make_agent(shared, policy=policy).run(job_for(versions, shared, **more))  # type: ignore[arg-type]


def steps(result: ResultMessage, step: Step) -> list[tuple[bool, str | None, str | None]]:
    return [
        (s.ok, s.code, s.detail and s.detail.split(" · ")[0])
        for s in result.steps
        if s.step is step
    ]


# --- the decision ----------------------------------------------------------------------------


@pytest.mark.parametrize("pre", [X, U])
@pytest.mark.parametrize("post", [M, X, U])
def test_one_server_is_decided_as_one_address(pre: Verdict, post: Verdict) -> None:
    assert after_push_servers([(pre, post)]) == after_push(pre, post)


@pytest.mark.parametrize(
    ("checks", "expected"),
    [
        ([], Outcome.WRITTEN_UNCONFIRMED),
        ([(X, M), (X, M)], Outcome.SUCCESS),
        ([(X, M), (U, M)], Outcome.SUCCESS),
        ([(U, M), (U, M)], Outcome.SUCCESS_UNVERIFIED_BEFORE),
        # S-6: silent before and after says nothing about this push.
        ([(X, M), (U, U)], Outcome.SUCCESS),
        ([(U, M), (U, U)], Outcome.SUCCESS_UNVERIFIED_BEFORE),
        # S-7: at least one has it, so it stays.
        ([(X, M), (X, X)], Outcome.PARTLY_CONFIRMED),
        ([(X, M), (X, U)], Outcome.PARTLY_CONFIRMED),
        ([(X, M), (U, X)], Outcome.PARTLY_CONFIRMED),
        ([(M, M), (X, X)], Outcome.PARTLY_CONFIRMED),
        # None has it.
        ([(X, X), (X, X)], Next.ROLLBACK),
        ([(X, U), (U, U)], Next.ROLLBACK),
        ([(M, U), (X, X)], Next.ROLLBACK),
        ([(U, U), (U, U)], Outcome.UNCONFIRMED),
        ([(U, X), (U, U)], Outcome.FAILED_NOT_ROLLED_BACK),
    ],
)
def test_several_servers(checks: list[tuple[Verdict, Verdict]], expected: object) -> None:
    assert after_push_servers(checks) == expected


def test_together() -> None:
    assert [together(v) for v in ([], [M, U], [M, X], [U, U])] == [None, M, X, U]


# --- the messages ----------------------------------------------------------------------------


def test_messages_name_each_server_once(versions: Versions) -> None:
    payload = json.loads(make_job(versions, None).push.model_dump_json(context={REVEAL: True}))
    one = {"server": A, "address": "www.example.com@10.16.0.64:443"}

    def refused(**update: object) -> bool:
        try:
            PushPayload.model_validate({**payload, **update})
        except ValidationError:
            return True
        return False

    assert not refused(confirms=[one])
    assert refused(confirms=[one, one])
    assert refused(confirms=[one], confirm="www.example.com:443")
    assert refused(confirms=[{**one, "address": "10.16.0.64:x"}])
    assert refused(confirms=[{**one, "server": str(n)} for n in range(USED_BY_MAX + 1)])


# --- whose address it is ---------------------------------------------------------------------


def test_an_address_belongs_to_its_own_server() -> None:
    names = (A, B, "vd1: third-vs")
    details = {ADDRESSES_DETAIL: "10.16.0.64:443;172.16.0.164:443 8443;", PUBLIC_KEY_DETAIL: "k"}
    found = DeviceInventory({"cert_group": [ScopeOption({"group": "g"}, details, names)]})

    def place(server: str) -> Place:
        place = place_of(found, "cert_group", {"group": "g"}, server)
        assert place is not None
        return place

    def judged(server: str, address: str) -> AddressVerdict:
        where = parse_target(f"www.example.com@{address}")
        seen = AddressCheck(ip=str(where.ip), result="ok", leaf="a" * 64)
        attempt = CheckAttempt(at=datetime.now(UTC), verdict=X, addresses=[seen])
        # Every server presents the shared certificate.
        return judge_place(where, attempt, {"a" * 64: "k"}, place(server), "new")

    assert place(A).addresses == ("10.16.0.64:443",)
    assert judged(A, "10.16.0.64:443") is AddressVerdict.OK
    assert judged(B, "172.16.0.164:8443") is AddressVerdict.OK
    # S-4: another server's address proves nothing about this one.
    assert judged(A, "172.16.0.164:443") is AddressVerdict.WRONG_ADDRESS
    assert judged(names[2], "10.16.0.64:443") is AddressVerdict.WRONG_ADDRESS
    # NAT, and a server whose own address the device did not tell.
    assert judged(A, "192.0.2.10:443") is AddressVerdict.ELSEWHERE
    assert judged(names[2], "192.0.2.10:443") is AddressVerdict.OK

    assert not is_gone(found, "cert_group", {"group": "g"}, A)
    assert is_gone(found, "cert_group", {"group": "g"}, "root: old-vs")
    assert not is_gone(found, "cert_group", {"group": "other"}, "root: old-vs")
    # A full list may have been cut.
    full = ScopeOption({"group": "g"}, {}, tuple(str(n) for n in range(USED_BY_MAX)))
    assert not is_gone(DeviceInventory({"cert_group": [full]}), "cert_group", {"group": "g"}, A)


# --- pushes ----------------------------------------------------------------------------------


async def test_every_server_is_checked(shared: SharedConnector, versions: Versions) -> None:
    result = await push(versions, shared)
    assert (result.outcome, result.warnings) == (Outcome.SUCCESS, []), result
    new, old = fingerprint(versions.new), fingerprint(versions.old)
    assert [s.server for s in result.servers] == [A, B]
    for server in result.servers:
        assert server.precheck is not None
        assert server.postcheck is not None
        assert server.precheck.attempts[-1].addresses[0].leaf == old
        assert server.postcheck.attempts[-1].addresses[0].leaf == new
    assert steps(result, Step.PRECHECK) == [(True, None, A), (True, None, B)]
    assert steps(result, Step.POSTCHECK) == [(True, None, A), (True, None, B)]
    # Together, for what looks at the job as a whole.
    assert result.postcheck is not None
    assert result.postcheck.verdict is M
    assert len(result.postcheck.attempts[-1].addresses) == 2

    # Again: nothing to do.
    again = await push(versions, shared)
    assert again.outcome is Outcome.ALREADY_CURRENT
    shared.servers[B].up = False
    again = await push(versions, shared)
    assert again.outcome is Outcome.ALREADY_CURRENT
    assert again.warnings == [CONFIRM_SERVER_UNREACHABLE]


@pytest.mark.parametrize("how", ["stuck", "drops"])
async def test_one_server_without_it_keeps_the_new_certificate(
    shared: SharedConnector, versions: Versions, how: str
) -> None:
    getattr(shared, how).add(A)
    result = await push(versions, shared)
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert result.warnings == [SHARED_CHECK_FAILED]
    assert steps(result, Step.VERIFY_BINDING) == [(True, None, None)]
    assert "rollback" not in shared.calls
    assert shared.device.bound != "old-object"
    code = "mismatch" if how == "stuck" else "unreachable"
    assert steps(result, Step.POSTCHECK) == [(False, code, A), (True, None, B)]
    # The confirmed one first: the job shows the certificate it has now.
    assert result.postcheck is not None
    leaves = [a.leaf for a in result.postcheck.attempts[-1].addresses if a.leaf]
    assert leaves[0] == fingerprint(versions.new)

    # Pushed again: the device says it has the certificate already.
    assert (await push(versions, shared)).outcome is Outcome.ALREADY_CURRENT


@pytest.mark.parametrize("silent", [False, True])
async def test_no_server_with_it_keeps_it_too(
    shared: SharedConnector, versions: Versions, silent: bool
) -> None:
    """WP-4u U-4: only what the device says counts, whatever the SSL Checks see."""
    if silent:
        for server in shared.servers.values():
            server.up = False
    else:
        shared.stuck = {A, B}
    result = await push(versions, shared)
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert result.warnings == [SHARED_CHECK_FAILED]
    code = "unreachable" if silent else "mismatch"
    assert steps(result, Step.POSTCHECK) == [(False, code, A), (False, code, B)]
    assert "rollback" not in shared.calls


@pytest.mark.parametrize("fails", [False, True])
async def test_the_device_uses_another_certificate(
    shared: SharedConnector, versions: Versions, fails: bool
) -> None:
    """The setting read back is not the certificate pushed: rolled back for every server, judged by
    the setting again."""
    shared.bind_wrong, shared.rollback_noop = True, fails
    shared.drops = {B}
    result = await push(versions, shared)
    expected = Outcome.ROLLBACK_FAILED if fails else Outcome.ROLLED_BACK
    assert (result.outcome, result.code) == (expected, BINDING_NOT_NEW), result
    assert steps(result, Step.POSTCHECK) == steps(result, Step.ROLLBACK_CHECK) == []
    if not fails:
        assert {s.bound for s in shared.servers.values()} == {"old-object"}


async def test_one_server_left_is_judged_by_its_check(
    shared: SharedConnector, versions: Versions
) -> None:
    """Nobody else is held back by it, so WP-4m and M4 apply as before."""
    shared.used_by = (A,)
    to = confirms(shared)[:1]
    result = await push(versions, shared, to=to, faults=[Fault.POSTCHECK_MISMATCH])
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert steps(result, Step.ROLLBACK_CHECK) == [(True, None, A)]


async def test_one_address_of_a_shared_place(shared: SharedConnector, versions: Versions) -> None:
    """The device tells how many servers there are, not how many have an address."""
    to = confirms(shared)[:1]
    result = await push(versions, shared, to=to, faults=[Fault.POSTCHECK_MISMATCH])
    assert (result.outcome, result.warnings) == (Outcome.WRITTEN_UNCONFIRMED, [SHARED_CHECK_FAILED])


async def test_silent_before_the_push(shared: SharedConnector, versions: Versions) -> None:
    """S-6: it neither stops the push nor rolls it back; the result says so."""
    shared.servers[B].up = False
    result = await push(versions, shared)
    assert result.outcome is Outcome.SUCCESS, result
    assert result.warnings == [CONFIRM_SERVER_UNREACHABLE]
    assert steps(result, Step.POSTCHECK) == [(True, None, A), (False, "unreachable", B)]
    # One try for the silent one.
    silent = result.servers[1].postcheck
    assert silent is not None
    assert len(silent.attempts) == 1


async def test_a_wrong_address(shared: SharedConnector, versions: Versions) -> None:
    """S-4: B's address entered for A. The result names A; the push stops only when no other
    server would be held back (WP-4u)."""
    b = shared.servers[B].confirm()
    to = [ServerConfirm(server=A, address=b), ServerConfirm(server=B, address=b)]
    result = await push(versions, shared, to=to)
    assert result.outcome is Outcome.SUCCESS, result
    [found] = [s for s in result.steps if s.code == CONFIRM_WRONG_ADDRESS]
    assert (found.step, found.ok) == (Step.PRECHECK, False)
    assert found.detail == f"{A} · {b} ≠ 127.0.0.1:{shared.servers[A].port}"


async def test_a_wrong_address_of_the_only_server_stops_the_push(
    shared: SharedConnector, versions: Versions
) -> None:
    b = shared.servers[B].confirm()
    shared.used_by = (A,)
    shared.servers[B].bound = "stranger"
    result = await push(versions, shared, to=[ServerConfirm(server=A, address=b)])
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, CONFIRM_WRONG_ADDRESS)
    assert "upload" not in shared.calls
    last = result.steps[-1]
    assert last.detail == f"{A} · {b} ≠ 127.0.0.1:{shared.servers[A].port}"


async def test_a_server_that_left_is_not_checked(
    shared: SharedConnector, versions: Versions
) -> None:
    shared.used_by = (A,)
    shared.stuck = {B}
    result = await push(versions, shared)
    assert (result.outcome, result.warnings) == (Outcome.SUCCESS, [CONFIRM_SERVER_GONE]), result
    assert [(s.server, s.gone) for s in result.servers] == [(A, False), (B, True)]
    assert steps(result, Step.POSTCHECK) == [(True, None, A)]


async def test_all_servers_left(shared: SharedConnector, versions: Versions) -> None:
    """Nothing to check any more: the device's setting is read back, as without an address."""
    shared.used_by = ()
    result = await push(versions, shared)
    assert result.outcome is Outcome.WRITTEN_UNCONFIRMED, result
    assert steps(result, Step.POSTCHECK) == []


async def test_unreadable_list_goes_on(shared: SharedConnector, versions: Versions) -> None:
    shared.unreadable = True
    result = await push(versions, shared)
    assert (result.outcome, result.warnings) == (Outcome.SUCCESS, [CONFIRM_NOT_COMPARED])


async def test_an_error_after_the_change_rolls_back(
    shared: SharedConnector, versions: Versions
) -> None:
    shared.servers[B].up = False
    shared.bind_then_fail = ConnectorError(DEVICE_API_ERROR)
    result = await push(versions, shared)
    assert (result.outcome, result.code) == (Outcome.ROLLED_BACK, DEVICE_API_ERROR), result


async def test_an_address_outside_the_device_networks(
    shared: SharedConnector, versions: Versions
) -> None:
    policy = AgentPolicy(blocked=lambda ip: str(ip) == "127.0.0.9")
    to = [*confirms(shared)[:1], ServerConfirm(server=B, address="127.0.0.9:443")]
    result = await make_agent(shared, policy=policy).run(job_for(versions, shared, to=to))
    assert (result.outcome, result.code) == (Outcome.REJECTED, "address_not_allowed")
    assert steps(result, Step.POLICY) == [(False, "address_not_allowed", B)]
    assert shared.calls == []


# --- removals --------------------------------------------------------------------------------


async def remove(shared: SharedConnector, gone: x509.Certificate) -> ResultMessage:
    """Give the servers ``old-object`` back; ``gone`` must not be presented any more."""
    now = datetime.now(UTC)
    policy = AgentPolicy(blocked=allow_all, job_types=frozenset({JobType.REMOVE}))
    message = RemoveJobMessage(
        job_id=uuid4(),
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=TargetSpec(
                kind="fake",
                host="device.example",
                port=443,
                ip="127.0.0.1",
                credential=Secret("credential"),
            ),
            service=SERVICE,
            confirms=confirms(shared),
            fingerprints=[fingerprint(gone)],
            default=BindingRecord(service=SERVICE, object_name="old-object"),
            objects=[shared.device.bound],
            postcheck=PostcheckPlan(first_wait=0, intervals=[0]),
        ),
    )
    return await make_agent(shared, policy=policy).run_remove(message)


def attempts(result: ResultMessage) -> list[int]:
    return [0 if s.postcheck is None else len(s.postcheck.attempts) for s in result.servers]


async def test_removal_is_checked_on_every_server(
    shared: SharedConnector, versions: Versions
) -> None:
    assert (await push(versions, shared)).outcome is Outcome.SUCCESS
    result = await remove(shared, versions.new)
    assert result.outcome is Outcome.SUCCESS, result
    assert steps(result, Step.POSTCHECK) == [(True, None, A), (True, None, B)]
    assert [s.server for s in result.servers] == [A, B]


async def test_removal_one_server_still_presents_it(
    shared: SharedConnector, versions: Versions
) -> None:
    assert (await push(versions, shared)).outcome is Outcome.SUCCESS
    shared.stuck = {A}
    result = await remove(shared, versions.new)
    assert (result.outcome, result.code) == (Outcome.UNCONFIRMED, REMOVE_STILL_SERVED), result
    assert steps(result, Step.POSTCHECK) == [(False, REMOVE_STILL_SERVED, A), (True, None, B)]


async def test_removal_with_silent_servers(shared: SharedConnector, versions: Versions) -> None:
    assert (await push(versions, shared)).outcome is Outcome.SUCCESS
    shared.servers[B].up = False
    result = await remove(shared, versions.new)
    assert result.outcome is Outcome.SUCCESS, result
    assert result.warnings == [CONFIRM_SERVER_UNREACHABLE]


async def test_removal_with_every_handshake_refused(
    shared: SharedConnector, versions: Versions
) -> None:
    """WP-4s S-1: no certificate for the domain any more, so the device refuses the handshake;
    the setting read back decides and the cleanup goes on. A management interface is tried until
    the end of the plan: it may be restarting (S-2 is in ``test_fortiadc_sni``)."""
    assert (await push(versions, shared)).outcome is Outcome.SUCCESS
    shared.drops = {A, B}
    result = await remove(shared, versions.new)
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert steps(result, Step.POSTCHECK) == [(False, REMOVE_REFUSED, A), (False, REMOVE_REFUSED, B)]
    assert steps(result, Step.VERIFY_BINDING) == [(True, None, None)]
    assert attempts(result) == [2, 2]
    assert result.warnings == [CONFIRM_SERVER_UNREACHABLE]
    assert shared.calls[-1] == "cleanup"


async def test_removal_confirmed_by_one_server_and_the_setting(
    shared: SharedConnector, versions: Versions
) -> None:
    assert (await push(versions, shared)).outcome is Outcome.SUCCESS
    shared.drops = {A}
    result = await remove(shared, versions.new)
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert steps(result, Step.POSTCHECK) == [(False, REMOVE_REFUSED, A), (True, None, B)]


async def test_removal_with_nobody_listening(shared: SharedConnector, versions: Versions) -> None:
    """An address that does not answer at all is tried until the end of the plan."""
    assert (await push(versions, shared)).outcome is Outcome.SUCCESS
    for server in shared.servers.values():
        server.port = 1
    result = await remove(shared, versions.new)
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert steps(result, Step.POSTCHECK) == [
        (False, REMOVE_NOT_CONFIRMED, A),
        (False, REMOVE_NOT_CONFIRMED, B),
    ]
    assert attempts(result) == [2, 2]


async def test_removal_whose_setting_was_not_put_back(
    shared: SharedConnector, versions: Versions
) -> None:
    """S-3: nothing is deleted while the device still names the certificate."""
    assert (await push(versions, shared)).outcome is Outcome.SUCCESS
    shared.drops, shared.rollback_noop = {A, B}, True
    result = await remove(shared, versions.new)
    assert (result.outcome, result.code) == (Outcome.UNCONFIRMED, REMOVE_NOT_CONFIRMED), result
    assert steps(result, Step.VERIFY_BINDING) == [(False, None, None)]
    assert "cleanup" not in shared.calls
