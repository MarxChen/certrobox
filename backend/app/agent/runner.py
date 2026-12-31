"""The crx-agent: runs a push job (02 section 2.1) and reports the result (M4 WP-1).

Precheck (TLS + read back the binding) -> Upload -> Bind -> Commit / reload -> Postcheck ->
decision (``app.agent.decision``) -> if needed Rollback -> check the old certificate is back.

``Agent.handle`` is the protocol boundary: JSON in, JSON out. It never puts a secret, a
device's response text or an exception message in the result; unexpected errors are logged by
type only. The secrets in the job are wiped when it ends.

Several servers sharing the certificate may each have an address (``confirms``, M5 WP-4m): all
are checked, at the same time, before and after. What the checks say is reported, but the setting
read back from the device decides, as in a forced push (WP-4u): one server that cannot be
confirmed does not hold back the others.

Deadline: checked before the upload, the first step that changes the device. Once the device
may have changed, the job runs to the end (a rollback is never skipped for time); each
Connector keeps its own time limits.

Cleanup (deleting old objects, M4-Q09) is not part of a push: the console schedules a separate
``cleanup`` job (WP-2b, ``Agent.run_cleanup``).

Devices that keep one certificate and overwrite it (Proxmox VE) mark the binding they read back
with ``ROLLBACK_DETAIL = ROLLBACK_REUPLOAD`` (M4-Q15, WP-5a). The rollback then uploads and binds
the console's copy of that certificate (``rollback_material``, used only when its fingerprint is
the one the device reported). Without a matching copy the push is refused before anything
changes (``rollback_unavailable``), unless the person accepted pushing without a rollback.
"""

import asyncio
import contextlib
import ipaddress
import logging
import re
from collections.abc import Awaitable, Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

from cryptography import x509
from pydantic import ValidationError

from app.agent.address_guard import (
    AddressVerdict,
    is_gone,
    is_management,
    judge_certificate,
    judge_place,
    name_missing,
    name_taken,
    place_of,
)
from app.agent.confirm import (
    CheckTools,
    chain_complete,
    check_once,
    check_until_gone,
    check_until_match,
    check_with_leaves,
    public_keys,
    refused,
)
from app.agent.decision import (
    Next,
    after_error,
    after_push_servers,
    after_rollback,
    together,
)
from app.agent.policy import AgentPolicy, IPAddress, Resolver, normalize
from app.agent.protocol import (
    PROTOCOL_VERSION,
    AnyJob,
    BindingRecord,
    CheckAttempt,
    CheckRecord,
    CleanupJobMessage,
    DiscoverJobMessage,
    Envelope,
    Fault,
    InventoryObjectRecord,
    InventoryRecord,
    JobMessage,
    JobType,
    Material,
    Outcome,
    PinRecord,
    PostcheckPlan,
    RemoveJobMessage,
    ResultMessage,
    ScopeOptionRecord,
    ServerCheck,
    ServerConfirm,
    Step,
    StepRecord,
    TargetSpec,
    Verdict,
)
from app.agent.readback import uses
from app.certs.parse import fingerprint, public_key_pin
from app.checker.certs import is_self_signed
from app.checker.hostname import named_for
from app.connectors.base import (
    DEFAULT_FINGERPRINT_DETAIL,
    DETAIL_MAX,
    DEVICE_INVALID_PARAMS,
    DEVICE_UNREACHABLE,
    INVENTORY_MAX,
    MANAGEMENT_SERVICE,
    REPLACED_DETAIL,
    ROLLBACK_DETAIL,
    ROLLBACK_REUPLOAD,
    SERVES_DETAIL,
    SERVES_ELSEWHERE,
    SERVES_LISTED,
    USED_BY_MAX,
    CertMaterial,
    Connector,
    ConnectorError,
    ConnectorRegistry,
    DeviceBinding,
    DeviceInventory,
    InventoryObject,
    TargetInfo,
    UploadedObject,
    find_option,
    inventory_of,
)
from app.probe import Target, parse_target
from app.probe.result import OK

logger = logging.getLogger(__name__)

# Result codes of the agent itself (Connector codes are in app.connectors.base).
PROTOCOL_UNSUPPORTED = "protocol_unsupported"
JOB_INVALID = "job_invalid"
JOB_TYPE_NOT_ALLOWED = "job_type_not_allowed"
CONNECTOR_UNKNOWN = "connector_unknown"
ADDRESS_NOT_ALLOWED = "address_not_allowed"
FAULT_INJECTION_DISABLED = "fault_injection_disabled"
JOB_DEADLINE = "job_deadline"
SERVICE_UNSUPPORTED = "service_unsupported"
AGENT_ERROR = "agent_error"
FAULT_SKIP_ROLLBACK = "fault_skip_rollback"
CHAIN_INCOMPLETE = "chain_incomplete"
# Cleanup refused: the service no longer uses any of the objects to keep.
CLEANUP_BINDING_CHANGED = "cleanup_binding_changed"
# The device cannot bind its current object again and the console has no copy of it that
# matches (M4-Q15): refused before the upload unless the person accepted it.
ROLLBACK_UNAVAILABLE = "rollback_unavailable"
# Remove jobs (WP-7).
REMOVE_ALREADY_DEFAULT = "remove_already_default"
REMOVE_NOT_OURS = "remove_not_ours"
REMOVE_STILL_SERVED = "remove_still_served"
REMOVE_NOT_CONFIRMED = "remove_not_confirmed"
# M5 WP-4s: the address answers and refuses the TLS handshake after the removal.
REMOVE_REFUSED = "remove_refused"
REMOVE_UNVERIFIED_BEFORE = "remove_unverified_before"
CLEANUP_FAILED = "cleanup_failed"
# M5 WP-2b: the Connector has no ``inventory()``.
INVENTORY_UNSUPPORTED = "inventory_unsupported"
# Remove jobs without a factory object (W2b-b): refused while the service still uses the
# certificate, or while anything on the device uses one of its objects; not every object could
# be deleted; nothing of the binding was left on the device; the binding's scope is gone.
REMOVE_STILL_BOUND = "remove_still_bound"
REMOVE_STILL_USED = "remove_still_used"
REMOVE_NOT_DELETED = "remove_not_deleted"
REMOVE_NOTHING_LEFT = "remove_nothing_left"
REMOVE_SCOPE_GONE = "remove_scope_gone"
# M5 WP-3c (C-1): what is left of the binding on the device is kept for another binding.
REMOVE_KEPT_FOR_OTHERS = "remove_kept_for_others"
# M5 WP-4c (T-7): the certificate the service used before the push is not on the device any more.
REMOVE_PREVIOUS_GONE = "remove_previous_gone"
# M5 WP-3b (B-2, B-3): a push without an SSL Check address reads the setting back. The code of a
# ``written_unconfirmed`` result says the device's setting names the new certificate; the warning
# says it names something else (not rolled back: the bind call succeeded).
BINDING_VERIFIED = "binding_verified"
BINDING_NOT_NEW = "binding_not_new"
# M5 WP-4t: after the rollback of a forced push the setting is not the one from before.
BINDING_NOT_RESTORED = "binding_not_restored"
# M5 WP-4e: refused before any change, the SSL Check address is not the place being changed
# (K-12: neither one of its addresses nor presenting its certificate; K-1: another certificate).
CONFIRM_WRONG_ADDRESS = "confirm_wrong_address"
CONFIRM_WRONG_CERTIFICATE = "confirm_wrong_certificate"
# M5 WP-4k, a certificate added beside others and picked by name (SNI), refused before any
# change: the entry's number is used by a certificate that is not the binding's (K-3); the SSL
# Check address has no domain of the new certificate (K-5); another certificate there is for the
# domain already, so the new one would not be picked (K-6).
ENTRY_TAKEN = "entry_taken"
CONFIRM_NAME_NOT_COVERED = "confirm_name_not_covered"
CONFIRM_NAME_TAKEN = "confirm_name_taken"
# M5 WP-4r, refused before any change: the virtual server refuses clients without SNI, and the
# SSL Check address has no domain to send.
CONFIRM_NEEDS_NAME = "confirm_needs_name"
# Warnings: the address presents the right certificate but is not one the device names (K-11);
# the device could not be asked, so nothing was compared.
CONFIRM_OTHER_ADDRESS = "confirm_other_address"
CONFIRM_NOT_COMPARED = "confirm_not_compared"
# M5 WP-4m, warnings of jobs with one address per server: a server no longer uses the place (not
# checked after the push); a server that did not answer before did not after either.
CONFIRM_SERVER_GONE = "confirm_server_gone"
CONFIRM_SERVER_UNREACHABLE = "confirm_server_unreachable"
# M5 WP-4t, forced pushes: refused for the management service (T-6); the device does not tell the
# values of the certificate it uses, so nothing is proven (T-15); warning, the SSL Check did not
# pass and was not counted (T-4).
FORCE_UNSUPPORTED = "force_unsupported"
BINDING_UNPROVEN = "binding_unproven"
FORCED_CHECK_FAILED = "forced_check_failed"
# M5 WP-4t (T-8), warning: the management API presented a certificate that was not pinned; the
# agent trusted it for this job and reports it.
PINS_UPDATED = "pins_updated"

# M5 WP-4u, warning: several servers use the place, and the SSL Check did not pass for one of them
# that answered. Like a forced push's it was not counted: the device's setting decides.
SHARED_CHECK_FAILED = "shared_check_failed"

# Outcomes that say the SSL Check passed, when the setting decides (T-4).
_CHECK_PASSED = frozenset({Outcome.SUCCESS, Outcome.SUCCESS_UNVERIFIED_BEFORE})

Clock = Callable[[], datetime]


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass
class AgentDeps:
    connectors: ConnectorRegistry
    policy: AgentPolicy
    resolver: Resolver
    connect_timeout: float
    clock: Clock = _now
    check_tools: CheckTools | None = None

    def tools(self) -> CheckTools:
        return self.check_tools or CheckTools(self.policy, self.resolver, self.connect_timeout)


class _Rejected(Exception):
    def __init__(self, code: str, detail: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.detail = detail


@dataclass
class _Check:
    """One confirmation address of a job and what was seen there."""

    address: str
    where: Target
    # M5 WP-4m: the server it is for; None for the job's only address (``confirm``).
    server: str | None = None
    precheck: CheckRecord | None = None
    # Each leaf the precheck saw, by its fingerprint.
    leaves: Mapping[str, x509.Certificate] = field(default_factory=dict)
    postcheck: CheckRecord | None = None
    rollback_check: CheckRecord | None = None
    gone: bool = False

    @property
    def before(self) -> Verdict:
        return Verdict.UNREACHABLE if self.precheck is None else self.precheck.verdict

    @property
    def after(self) -> Verdict:
        return Verdict.UNREACHABLE if self.postcheck is None else self.postcheck.verdict

    @property
    def detail(self) -> str | None:
        """What a step says it is about."""
        return None if self.server is None else f"{self.server} · {self.address}"[:DETAIL_MAX]


def _checks(confirm: str | None, confirms: Sequence[ServerConfirm]) -> list[_Check]:
    if confirm is not None:
        return [_Check(confirm, parse_target(confirm))]
    return [_Check(c.address, parse_target(c.address), c.server) for c in confirms]


def _joined(checks: Sequence[_Check], records: Sequence[CheckRecord | None]) -> CheckRecord | None:
    """The checks of a job as one record: the only one, or every server's last attempt."""
    if len(checks) == 1 and checks[0].server is None:
        return records[0]
    known = [r for r in records if r is not None]
    verdict = together([r.verdict for r in known])
    if verdict is None:
        return None
    # The confirmed ones first: the console shows the first certificate seen.
    known.sort(key=lambda r: r.verdict is not Verdict.MATCH)
    last = [r.attempts[-1] for r in known]
    return CheckRecord(
        expected=sorted({f for r in known for f in r.expected}),
        absent=sorted({f for r in known for f in r.absent}),
        verdict=verdict,
        attempts=[
            CheckAttempt(
                at=max(a.at for a in last),
                verdict=verdict,
                addresses=[address for a in last for address in a.addresses],
                error=next((a.error for a in last if a.error is not None), None),
            )
        ],
    )


def _server_records(checks: Sequence[_Check]) -> list[ServerCheck]:
    return [
        ServerCheck(
            server=c.server,
            address=c.address,
            precheck=c.precheck,
            postcheck=c.postcheck,
            rollback_check=c.rollback_check,
            gone=c.gone,
        )
        for c in checks
        if c.server is not None
    ]


@dataclass
class _Run:
    """The state of one job while it runs."""

    job: JobMessage
    deps: AgentDeps
    started_at: datetime
    steps: list[StepRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    checks: list[_Check] = field(default_factory=list)
    previous: DeviceBinding | None = None
    uploaded: UploadedObject | None = None
    # Set before the first call that may change the device (the upload).
    touched: bool = False
    # The previous object cannot be bound again: roll back by re-uploading this copy (None:
    # no rollback possible, accepted by the person).
    reupload: bool = False
    rollback_with: CertMaterial | None = None
    # Read after the push when it changed what the device's places are (``Agent._read_again``).
    inventory: InventoryRecord | None = None
    # What the service uses at the end, read from the device (WP-4t, T-14).
    current: DeviceBinding | None = None
    repinned: PinRecord | None = None
    # Several servers use the place this push changes, by the device's own list (WP-4u).
    shared: bool = False

    @property
    def by_setting(self) -> bool:
        """The setting read back from the device decides; the SSL Check is made and reported,
        but neither stops nor rolls back the push: the person forced it (WP-4t), or one server
        that cannot be confirmed would hold back all that share the certificate (WP-4u)."""
        return self.job.push.force or self.shared

    @property
    def active(self) -> list[_Check]:
        """The addresses that count: not those of servers that left the place."""
        return [c for c in self.checks if not c.gone]

    @property
    def reached(self) -> Verdict | None:
        """The precheck for ``after_error``: ``mismatch`` when any address answered."""
        if not self.active:
            return None
        answered = any(c.before is not Verdict.UNREACHABLE for c in self.active)
        return Verdict.MISMATCH if answered else Verdict.UNREACHABLE

    def warn(self, code: str) -> None:
        if code not in self.warnings:
            self.warnings.append(code)

    def record(
        self,
        step: Step,
        started: datetime,
        ok: bool,
        code: str | None = None,
        detail: str | None = None,
        finished: datetime | None = None,
    ) -> None:
        self.steps.append(
            StepRecord(
                step=step,
                started_at=started,
                finished_at=finished or self.deps.clock(),
                ok=ok,
                code=code,
                detail=detail,
            )
        )

    def result(self, outcome: Outcome, code: str | None = None) -> ResultMessage:
        return ResultMessage(
            job_id=self.job.job_id,
            outcome=outcome,
            code=code,
            started_at=self.started_at,
            finished_at=self.deps.clock(),
            precheck=_joined(self.checks, [c.precheck for c in self.checks]),
            previous=_binding_record(self.previous),
            current=_binding_record(self.current),
            repinned=self.repinned,
            uploaded=None
            if self.uploaded is None
            else BindingRecord(
                service=self.job.push.service,
                object_name=self.uploaded.object_name,
                fingerprint=self.job.push.material.fingerprint,
                details=dict(self.uploaded.details),
            ),
            postcheck=_joined(self.checks, [c.postcheck for c in self.checks]),
            rollback_check=_joined(self.checks, [c.rollback_check for c in self.checks]),
            servers=_server_records(self.checks),
            steps=self.steps,
            warnings=self.warnings,
            inventory=self.inventory,
            faults=list(self.job.push.faults),
        )


class Agent:
    def __init__(self, deps: AgentDeps) -> None:
        self._deps = deps

    async def handle(self, raw: str) -> str:
        """One job message (JSON) in, one result message (JSON) out.

        Raises ``ValueError(JOB_INVALID)`` only when the message has no readable id to answer
        to; the channel reports that failure itself."""
        started = self._deps.clock()
        try:
            envelope = Envelope.model_validate_json(raw)
        except ValidationError:
            # Not even an id to answer to: the channel reports the failure.
            raise ValueError(JOB_INVALID) from None

        def refused(code: str) -> str:
            return ResultMessage(
                job_id=envelope.job_id,
                outcome=Outcome.REJECTED,
                code=code,
                started_at=started,
                finished_at=self._deps.clock(),
            ).model_dump_json()

        if envelope.protocol_version != PROTOCOL_VERSION:
            return refused(PROTOCOL_UNSUPPORTED)
        if not self._deps.policy.accepts_job_type(envelope.job_type):
            return refused(JOB_TYPE_NOT_ALLOWED)
        try:
            job: AnyJob
            if envelope.job_type == JobType.CLEANUP:
                job = CleanupJobMessage.model_validate_json(raw)
            elif envelope.job_type == JobType.REMOVE:
                job = RemoveJobMessage.model_validate_json(raw)
            elif envelope.job_type == JobType.DISCOVER:
                job = DiscoverJobMessage.model_validate_json(raw)
            else:
                job = JobMessage.model_validate_json(raw)
        except ValidationError:
            return refused(JOB_INVALID)
        if isinstance(job, CleanupJobMessage):
            result = await self.run_cleanup(job)
        elif isinstance(job, RemoveJobMessage):
            result = await self.run_remove(job)
        elif isinstance(job, DiscoverJobMessage):
            result = await self.run_discover(job)
        else:
            result = await self.run(job)
        return result.model_dump_json()

    async def run_remove(self, job: RemoveJobMessage) -> ResultMessage:
        """Take the certificate off a service (WP-7, R-a..R-d).

        Policy -> precheck (TLS, when there is an address) -> read back the binding -> bind the
        factory default object (``Connector.rollback``) -> check that none of the certificate's
        versions is served any more -> ``Connector.cleanup`` keeping the default. The cleanup
        also trusts the default's certificate when the device reported its fingerprint before
        the change (``DEFAULT_FINGERPRINT_DETAIL``, R-d).

        A service without a factory object (W2b-b): the certificate is deleted when nothing uses
        it. When the job names what the service used before the push (M5 WP-4c), that takes the
        place of the default while the service still uses the binding's object.

        Refused before any change when the device shows a certificate that is not one of the
        job's (``remove_not_ours``). Nothing is rolled back: putting the certificate back would
        undo what the person asked for, so a removal that cannot be confirmed is ``unconfirmed``
        for a person to look at (R-c). When the address does not answer after the change, the
        setting read back decides (M5 WP-4s): put back is ``written_unconfirmed`` with
        ``binding_verified``, and the cleanup goes on. A cleanup failure is only a warning."""
        deps = self._deps
        remove = job.remove
        started_at = deps.clock()
        steps: list[StepRecord] = []
        warnings: list[str] = []
        current: DeviceBinding | None = None
        checks: list[_Check] = []
        deleted: list[str] = []
        inventory: InventoryRecord | None = None
        repinned: PinRecord | None = None
        now_used: DeviceBinding | None = None
        touched = False
        absent = set(remove.fingerprints)

        def record(
            step: Step,
            started: datetime,
            ok: bool,
            code: str | None = None,
            detail: str | None = None,
        ) -> None:
            steps.append(
                StepRecord(
                    step=step,
                    started_at=started,
                    finished_at=deps.clock(),
                    ok=ok,
                    code=code,
                    detail=detail,
                )
            )

        def result(outcome: Outcome, code: str | None = None) -> ResultMessage:
            return ResultMessage(
                job_id=job.job_id,
                outcome=outcome,
                code=code,
                started_at=started_at,
                finished_at=deps.clock(),
                precheck=_joined(checks, [c.precheck for c in checks]),
                previous=_binding_record(current),
                current=_binding_record(now_used),
                repinned=repinned,
                postcheck=_joined(checks, [c.postcheck for c in checks]),
                servers=_server_records(checks),
                steps=steps,
                warnings=warnings,
                deleted=deleted[:100],
                inventory=inventory,
            )

        try:
            started = deps.clock()
            connector = deps.connectors.get(remove.target.kind)
            if connector is None:
                record(Step.POLICY, started, False, CONNECTOR_UNKNOWN)
                return result(Outcome.REJECTED, CONNECTOR_UNKNOWN)
            try:
                address = await self._management_address(
                    remove.target.host, remove.target.port, remove.target.ip
                )
                wanted = _checks(remove.confirm, remove.confirms)
                for check in wanted:
                    await self._check_confirm_addresses(check)
                checks = wanted
            except ConnectorError as error:
                record(Step.POLICY, started, False, error.code)
                return result(Outcome.FAILED_UNCHANGED, error.code)
            except _Rejected as rejected:
                record(Step.POLICY, started, False, rejected.code, rejected.detail)
                return result(Outcome.REJECTED, rejected.code)
            record(Step.POLICY, started, True)
            if deps.clock() >= job.deadline:
                return result(Outcome.FAILED_UNCHANGED, JOB_DEADLINE)
            target, repinned = await self._with_current_pin(
                remove.target, _target_info(remove.target, address)
            )
            if repinned is not None:
                warnings.append(PINS_UPDATED)

            objects = set(remove.objects)
            # WP-4c (T-5, T-6): what the service used before the push is bound again only while
            # the service uses the binding's own object.
            restores = False
            if remove.default is not None and objects:
                with contextlib.suppress(ConnectorError):  # read again and reported below
                    bound = await connector.read_binding(target, remove.service)
                    restores = bound.object_name in objects

            if remove.default is None or (objects and not restores):
                # W2b-b: no factory object; delete the certificate only when nothing uses it.
                started = deps.clock()
                try:
                    current = await connector.read_binding(target, remove.service)
                except ConnectorError as error:
                    if error.code != DEVICE_INVALID_PARAMS:
                        record(Step.READ_BINDING, started, False, error.code)
                        return result(Outcome.FAILED_UNCHANGED, error.code)
                    # The policy or SNI entry is gone: it uses nothing any more.
                    record(Step.READ_BINDING, started, True, REMOVE_SCOPE_GONE)
                else:
                    if current.object_name in objects or current.fingerprint in absent:
                        record(Step.READ_BINDING, started, False, REMOVE_STILL_BOUND)
                        return result(Outcome.REJECTED, REMOVE_STILL_BOUND)
                    record(Step.READ_BINDING, started, True)
                started = deps.clock()
                reader = inventory_of(connector)
                if reader is None:
                    record(Step.INVENTORY, started, False, INVENTORY_UNSUPPORTED)
                    return result(Outcome.REJECTED, INVENTORY_UNSUPPORTED)
                try:
                    found = await reader.inventory(target)
                except ConnectorError as error:
                    record(Step.INVENTORY, started, False, error.code)
                    return result(Outcome.FAILED_UNCHANGED, error.code)
                inventory = _inventory_record(found)
                # C-1 (M5 WP-3c): an object another binding of the target keeps (pushes reuse
                # an object of the same name) stays, whether or not that binding uses it now.
                shared = _devices(remove.also_keep)
                others = {k.object_name for k in shared if k.object_name}
                listed = {o.name for o in found.objects if o.name in objects}
                present = listed - others
                if any(_in_use(o) for o in found.objects if o.name in present):
                    record(Step.INVENTORY, started, False, REMOVE_STILL_USED)
                    return result(Outcome.REJECTED, REMOVE_STILL_USED)
                record(Step.INVENTORY, started, True)
                if not present:
                    return result(
                        Outcome.SUCCESS, REMOVE_KEPT_FOR_OTHERS if listed else REMOVE_NOTHING_LEFT
                    )
                started = deps.clock()
                touched = True
                try:
                    deleted = list(await connector.cleanup(target, remove.service, shared))
                except ConnectorError as error:
                    record(Step.CLEANUP, started, False, error.code)
                    return result(Outcome.FAILED_UNCHANGED, error.code)
                if present - set(deleted):
                    record(Step.CLEANUP, started, False, REMOVE_NOT_DELETED)
                    return result(Outcome.FAILED_UNCHANGED, REMOVE_NOT_DELETED)
                record(Step.CLEANUP, started, True)
                return result(Outcome.SUCCESS)

            default = DeviceBinding(
                service=remove.service,
                object_name=remove.default.object_name,
                fingerprint=remove.default.fingerprint,
                details=dict(remove.default.details),
            )

            async def before(check: _Check) -> None:
                attempt = await check_once(check.where, (), deps.tools(), absent=absent)
                check.precheck = CheckRecord(
                    expected=[], verdict=attempt.verdict, attempts=[attempt], absent=sorted(absent)
                )

            served: set[str] = set()
            if checks:
                started = deps.clock()
                await asyncio.gather(*(before(check) for check in checks))
                for check in checks:
                    leaves = _leaves(check.precheck)
                    record(Step.PRECHECK, started, bool(leaves), detail=check.detail)
                    served |= leaves

            started = deps.clock()
            try:
                current = await connector.read_binding(target, remove.service)
            except ConnectorError as error:
                record(Step.READ_BINDING, started, False, error.code)
                return result(Outcome.FAILED_UNCHANGED, error.code)
            if _same_object(current, default):
                record(Step.READ_BINDING, started, True, REMOVE_ALREADY_DEFAULT)
                return result(Outcome.SUCCESS, REMOVE_ALREADY_DEFAULT)
            if restores:
                # The object's name tells whose it is, whatever the address serves.
                if current.object_name not in objects:
                    record(Step.READ_BINDING, started, False, REMOVE_NOT_OURS)
                    return result(Outcome.REJECTED, REMOVE_NOT_OURS)
            else:
                known = {current.fingerprint} if current.fingerprint is not None else served
                if known and not known <= absent:
                    record(Step.READ_BINDING, started, False, REMOVE_NOT_OURS)
                    return result(Outcome.REJECTED, REMOVE_NOT_OURS)
                if not known:
                    warnings.append(REMOVE_UNVERIFIED_BEFORE)
            record(Step.READ_BINDING, started, True)

            # M5 WP-4k (K-7): before the push there was no entry; the rollback deletes ours.
            added = default.object_name is None
            # WP-4p (O-5): the place itself goes away and the one before is used again, with
            # whatever certificate it has now.
            undoes = REPLACED_DETAIL in default.details
            if (
                restores
                and not added
                and not undoes
                and (reader := inventory_of(connector)) is not None
            ):
                # T-7: the previous certificate may have been deleted since.
                started = deps.clock()
                try:
                    found = await reader.inventory(target)
                except ConnectorError as error:
                    record(Step.INVENTORY, started, False, error.code)
                    return result(Outcome.FAILED_UNCHANGED, error.code)
                listed = {o.name for o in found.objects}
                if default.object_name not in listed and not found.truncated:
                    # Reported only now: after the change below this read is out of date.
                    inventory = _inventory_record(found)
                    record(Step.INVENTORY, started, False, REMOVE_PREVIOUS_GONE)
                    return result(Outcome.REJECTED, REMOVE_PREVIOUS_GONE)
                record(Step.INVENTORY, started, True)

            started = deps.clock()
            touched = True
            try:
                await connector.rollback(target, remove.service, default)
            except ConnectorError as error:
                record(Step.REMOVE, started, False, error.code)
                try:
                    again = await connector.read_binding(target, remove.service)
                except ConnectorError:
                    return result(Outcome.UNCONFIRMED, error.code)
                unchanged = (
                    _same_object(again, current) and again.fingerprint == current.fingerprint
                )
                return result(
                    Outcome.FAILED_UNCHANGED if unchanged else Outcome.UNCONFIRMED, error.code
                )
            record(Step.REMOVE, started, True)

            # The management API may present the factory certificate from now on (R-d).
            after = _with_default_pin(target, current)

            async def follow() -> None:
                """M5 WP-4t (T-8): our own change made the management API present the device's
                default certificate; trust and report that one too, whatever it is."""
                nonlocal after, repinned
                if remove.service != MANAGEMENT_SERVICE:
                    return
                # Against the pins before ``_with_default_pin``: the console has to learn that one.
                _, seen = await self._with_current_pin(remove.target, target)
                if seen is not None:
                    after = replace(after, tls_pins=(*after.tls_pins, seen.fingerprint))
                    repinned = seen
                    if PINS_UPDATED not in warnings:
                        warnings.append(PINS_UPDATED)

            async def put_back() -> bool:
                """The device's setting is the one from before the push (or the default)."""
                nonlocal now_used
                await follow()
                started = deps.clock()
                try:
                    again = await connector.read_binding(after, remove.service)
                except ConnectorError as error:
                    record(Step.VERIFY_BINDING, started, False, error.code)
                    return False
                now_used = again
                back = (
                    (undoes and REPLACED_DETAIL in again.details)
                    or _same_object(again, default)
                    or (added and again.object_name is None)
                )
                record(Step.VERIFY_BINDING, started, back)
                return back

            verified: str | None = None
            if restores and not checks and await put_back():
                # As a push without an SSL Check address (WP-3b B-2).
                verified = BINDING_VERIFIED

            # WP-4p: the place now has the certificate from before the push again. It may be
            # another version of the binding's own, which is then rightly served.
            restored: DeviceInventory | None = None
            if checks and restores and (reader := inventory_of(connector)) is not None:
                with contextlib.suppress(ConnectorError):
                    restored = await reader.inventory(target)

            async def gone(check: _Check) -> None:
                place = (
                    None
                    if restored is None
                    else place_of(
                        restored, remove.service, target.scope, check.server, target.adds_entry
                    )
                )
                rightful = frozenset() if place is None else place.public_keys
                check.postcheck = await check_until_gone(
                    check.where,
                    absent,
                    remove.postcheck,
                    deps.tools(),
                    rightful,
                    # A management interface refuses handshakes while it restarts.
                    until_refused=remove.service != MANAGEMENT_SERVICE,
                )

            if checks:
                started = deps.clock()
                await asyncio.gather(*(gone(check) for check in checks))
                failures = {
                    Verdict.MISMATCH: REMOVE_STILL_SERVED,
                    Verdict.UNREACHABLE: REMOVE_NOT_CONFIRMED,
                }
                for check in checks:
                    code = failures.get(check.after)
                    if check.postcheck is not None and refused(check.postcheck.attempts[-1]):
                        code = REMOVE_REFUSED
                    record(Step.POSTCHECK, started, code is None, code, check.detail)
                # M5 WP-4m: a server that did not answer before the change either does not
                # count, unless no server confirms the removal.
                silent = [c for c in checks if c.before is c.after is Verdict.UNREACHABLE]
                counted = [c for c in checks if c not in silent] or checks
                left = {c.after for c in counted} - {Verdict.MATCH}
                if Verdict.MISMATCH in left:
                    return result(Outcome.UNCONFIRMED, REMOVE_STILL_SERVED)
                if left:
                    # M5 WP-4s (S-1): no certificate for the domain any more may well mean no
                    # answer (FortiADC with Client SNI Required), so the setting decides.
                    if not await put_back():
                        return result(Outcome.UNCONFIRMED, REMOVE_NOT_CONFIRMED)
                    verified = BINDING_VERIFIED
                if left or silent:
                    warnings.append(CONFIRM_SERVER_UNREACHABLE)

            if verified is None:
                await follow()
            started = deps.clock()
            try:
                deleted = list(
                    await connector.cleanup(
                        after,
                        remove.service,
                        [default, *_devices(remove.also_keep)],
                    )
                )
                record(Step.CLEANUP, started, True)
            except ConnectorError as error:
                # The certificate is off the service; leftover objects are only untidy.
                record(Step.CLEANUP, started, False, error.code)
                warnings.append(CLEANUP_FAILED)
            if undoes:
                inventory = await self._read_again(connector, target)
            if checks and verified is None:
                return result(Outcome.SUCCESS)
            return result(Outcome.WRITTEN_UNCONFIRMED, verified)
        except Exception as exc:
            logger.error("remove job %s failed: %s", job.job_id, type(exc).__name__)
            return result(Outcome.UNCONFIRMED if touched else Outcome.FAILED_UNCHANGED, AGENT_ERROR)
        finally:
            job.wipe()

    async def run_cleanup(self, job: CleanupJobMessage) -> ResultMessage:
        """Delayed cleanup (M4-Q09): delete the service's objects older than ``keep``.

        Refused when the service no longer uses one of the objects to keep (someone changed
        the device since the push). Cleanup never changes what a service uses, so a failure is
        ``failed_unchanged`` with the Connector's code."""
        deps = self._deps
        cleanup = job.cleanup
        started_at = deps.clock()
        steps: list[StepRecord] = []
        current: DeviceBinding | None = None
        deleted: list[str] = []
        repinned: PinRecord | None = None

        def record(step: Step, started: datetime, ok: bool, code: str | None = None) -> None:
            steps.append(
                StepRecord(
                    step=step, started_at=started, finished_at=deps.clock(), ok=ok, code=code
                )
            )

        def result(outcome: Outcome, code: str | None = None) -> ResultMessage:
            return ResultMessage(
                job_id=job.job_id,
                outcome=outcome,
                code=code,
                started_at=started_at,
                finished_at=deps.clock(),
                previous=_binding_record(current),
                repinned=repinned,
                steps=steps,
                warnings=[] if repinned is None else [PINS_UPDATED],
                deleted=deleted[:100],
            )

        try:
            started = deps.clock()
            connector = deps.connectors.get(cleanup.target.kind)
            if connector is None:
                record(Step.POLICY, started, False, CONNECTOR_UNKNOWN)
                return result(Outcome.REJECTED, CONNECTOR_UNKNOWN)
            try:
                address = await self._management_address(
                    cleanup.target.host, cleanup.target.port, cleanup.target.ip
                )
            except ConnectorError as error:
                record(Step.POLICY, started, False, error.code)
                return result(Outcome.FAILED_UNCHANGED, error.code)
            except _Rejected as rejected:
                record(Step.POLICY, started, False, rejected.code)
                return result(Outcome.REJECTED, rejected.code)
            record(Step.POLICY, started, True)
            if deps.clock() >= job.deadline:
                return result(Outcome.FAILED_UNCHANGED, JOB_DEADLINE)
            target, repinned = await self._with_current_pin(
                cleanup.target, _target_info(cleanup.target, address)
            )
            keep = [
                DeviceBinding(
                    service=k.service,
                    object_name=k.object_name,
                    fingerprint=k.fingerprint,
                    details=dict(k.details),
                )
                for k in cleanup.keep
            ]
            started = deps.clock()
            try:
                current = await connector.read_binding(target, cleanup.service)
            except ConnectorError as error:
                record(Step.READ_BINDING, started, False, error.code)
                return result(Outcome.FAILED_UNCHANGED, error.code)
            if not any(_same_object(current, k) for k in keep):
                record(Step.READ_BINDING, started, False, CLEANUP_BINDING_CHANGED)
                return result(Outcome.REJECTED, CLEANUP_BINDING_CHANGED)
            record(Step.READ_BINDING, started, True)
            started = deps.clock()
            try:
                # C-1 (M5 WP-3c): nor anything the target's other bindings keep.
                deleted = list(
                    await connector.cleanup(
                        target, cleanup.service, [*keep, *_devices(cleanup.also_keep)]
                    )
                )
            except ConnectorError as error:
                record(Step.CLEANUP, started, False, error.code)
                return result(Outcome.FAILED_UNCHANGED, error.code)
            record(Step.CLEANUP, started, True)
            return result(Outcome.SUCCESS)
        except Exception as exc:
            logger.error("cleanup job %s failed: %s", job.job_id, type(exc).__name__)
            return result(Outcome.FAILED_UNCHANGED, AGENT_ERROR)
        finally:
            job.wipe()

    async def run_discover(self, job: DiscoverJobMessage) -> ResultMessage:
        """Read what the device offers (M5 WP-2b): policy -> ``Connector.inventory``.
        Read-only; a failure is ``failed_unchanged`` with the Connector's code."""
        deps = self._deps
        spec = job.discover.target
        started_at = deps.clock()
        steps: list[StepRecord] = []
        inventory: InventoryRecord | None = None
        repinned: PinRecord | None = None

        def record(
            step: Step,
            started: datetime,
            ok: bool,
            code: str | None = None,
            detail: str | None = None,
        ) -> None:
            steps.append(
                StepRecord(
                    step=step,
                    started_at=started,
                    finished_at=deps.clock(),
                    ok=ok,
                    code=code,
                    detail=detail,
                )
            )

        def result(outcome: Outcome, code: str | None = None) -> ResultMessage:
            return ResultMessage(
                job_id=job.job_id,
                outcome=outcome,
                code=code,
                started_at=started_at,
                finished_at=deps.clock(),
                steps=steps,
                warnings=[] if repinned is None else [PINS_UPDATED],
                repinned=repinned,
                inventory=inventory,
            )

        try:
            started = deps.clock()
            connector = deps.connectors.get(spec.kind)
            if connector is None:
                record(Step.POLICY, started, False, CONNECTOR_UNKNOWN)
                return result(Outcome.REJECTED, CONNECTOR_UNKNOWN)
            reader = inventory_of(connector)
            if reader is None:
                record(Step.POLICY, started, False, INVENTORY_UNSUPPORTED)
                return result(Outcome.REJECTED, INVENTORY_UNSUPPORTED)
            try:
                address = await self._management_address(spec.host, spec.port, spec.ip)
            except ConnectorError as error:
                record(Step.POLICY, started, False, error.code)
                return result(Outcome.FAILED_UNCHANGED, error.code)
            except _Rejected as rejected:
                record(Step.POLICY, started, False, rejected.code)
                return result(Outcome.REJECTED, rejected.code)
            record(Step.POLICY, started, True)
            if deps.clock() >= job.deadline:
                return result(Outcome.FAILED_UNCHANGED, JOB_DEADLINE)
            started = deps.clock()
            try:
                target, repinned = await self._with_current_pin(spec, _target_info(spec, address))
                found = await reader.inventory(target)
            except ConnectorError as error:
                record(Step.INVENTORY, started, False, error.code, error.detail)
                return result(Outcome.FAILED_UNCHANGED, error.code)
            inventory = _inventory_record(found)
            record(Step.INVENTORY, started, True)
            return result(Outcome.SUCCESS)
        except Exception as exc:
            logger.error("discover job %s failed: %s", job.job_id, type(exc).__name__)
            return result(Outcome.FAILED_UNCHANGED, AGENT_ERROR)
        finally:
            job.wipe()

    async def run(self, job: JobMessage) -> ResultMessage:
        run = _Run(job=job, deps=self._deps, started_at=self._deps.clock())
        try:
            return await self._run(run)
        except _Rejected as rejected:
            return run.result(Outcome.REJECTED, rejected.code)
        except Exception as exc:
            # Never the message: it may come from a library that saw a secret.
            logger.error("push job %s failed: %s", job.job_id, type(exc).__name__)
            # The device may have changed: a person has to look.
            outcome = Outcome.UNCONFIRMED if run.touched else Outcome.FAILED_UNCHANGED
            return run.result(outcome, AGENT_ERROR)
        finally:
            job.wipe()

    # --- steps ------------------------------------------------------------------------------

    async def _run(self, run: _Run) -> ResultMessage:
        push = run.job.push
        deps = self._deps
        policy = deps.policy

        started = deps.clock()
        if push.faults and not policy.fault_injection:
            run.record(Step.POLICY, started, False, FAULT_INJECTION_DISABLED)
            raise _Rejected(FAULT_INJECTION_DISABLED)
        connector = deps.connectors.get(push.target.kind)
        if connector is None:
            run.record(Step.POLICY, started, False, CONNECTOR_UNKNOWN)
            raise _Rejected(CONNECTOR_UNKNOWN)
        if push.force and push.service == MANAGEMENT_SERVICE:
            run.record(Step.POLICY, started, False, FORCE_UNSUPPORTED)
            raise _Rejected(FORCE_UNSUPPORTED)
        try:
            address = await self._management_address(
                push.target.host, push.target.port, push.target.ip
            )
            for check in _checks(push.confirm, push.confirms):
                await self._check_confirm_addresses(check)
                run.checks.append(check)
        except ConnectorError as error:
            run.record(Step.POLICY, started, False, error.code)
            return run.result(Outcome.FAILED_UNCHANGED, error.code)
        except _Rejected as rejected:
            run.checks = []
            run.record(Step.POLICY, started, False, rejected.code, rejected.detail)
            raise
        run.record(Step.POLICY, started, True)

        target = _target_info(push.target, address)
        material = _cert_material(push.material)
        new = {material.fingerprint}

        # Precheck: TLS, then the binding.
        async def before(check: _Check) -> None:
            attempt, check.leaves = await check_with_leaves(check.where, new, deps.tools())
            check.precheck = CheckRecord(
                expected=sorted(new), verdict=attempt.verdict, attempts=[attempt]
            )

        def already_current() -> ResultMessage:
            if any(c.before is Verdict.UNREACHABLE for c in run.checks):
                run.warn(CONFIRM_SERVER_UNREACHABLE)
            return run.result(Outcome.ALREADY_CURRENT)

        current = False
        if run.checks:
            await self._each(
                run,
                Step.PRECHECK,
                run.checks,
                before,
                lambda c: (True, None if c.before is Verdict.MISMATCH else c.before.value),
            )
            current = together([c.before for c in run.checks]) is Verdict.MATCH
            # An entry still to be added cannot be what presents it: ``_check_places`` tells. Nor
            # can a place still to be created (``REPLACED_DETAIL``), which only a scope names.
            if current and not target.scope and not push.force:
                return already_current()

        target, run.repinned = await self._with_current_pin(push.target, target)
        if run.repinned is not None:
            run.warn(PINS_UPDATED)
        started = deps.clock()
        try:
            if push.service not in await connector.services(target):
                run.record(Step.READ_BINDING, started, False, SERVICE_UNSUPPORTED)
                return run.result(Outcome.FAILED_UNCHANGED, SERVICE_UNSUPPORTED)
            run.previous = await connector.read_binding(target, push.service)
        except ConnectorError as error:
            run.record(Step.READ_BINDING, started, False, error.code, error.detail)
            return run.result(Outcome.FAILED_UNCHANGED, error.code)
        if run.previous.details.get(ROLLBACK_DETAIL) == ROLLBACK_REUPLOAD:
            # M4-Q15: only the console's copy of exactly this certificate can restore it.
            run.reupload = True
            spare = push.rollback_material
            if spare is not None and spare.fingerprint == run.previous.fingerprint:
                run.rollback_with = _cert_material(spare)
            elif not push.accept_no_rollback:
                run.record(Step.READ_BINDING, started, False, ROLLBACK_UNAVAILABLE)
                raise _Rejected(ROLLBACK_UNAVAILABLE)
            else:
                run.warnings.append(ROLLBACK_UNAVAILABLE)
        there = run.previous.object_name
        if target.adds_entry is not None and there is not None and there not in push.entry_objects:
            # K-3: somebody else used the entry's number meanwhile.
            run.record(Step.READ_BINDING, started, False, ENTRY_TAKEN, there[:DETAIL_MAX])
            return run.result(Outcome.FAILED_UNCHANGED, ENTRY_TAKEN)
        run.record(Step.READ_BINDING, started, True)
        creates = REPLACED_DETAIL in run.previous.details
        leaf = x509.load_pem_x509_certificate(material.leaf_pem.encode())
        found = await self._read_places(run, connector, target) if run.checks else None
        run.shared = self._is_shared(run, target, found)
        if run.by_setting:
            # Only the device's own values say so, never the address (T-15).
            current = uses(run.previous, leaf) is True
        if current and not creates and (there is not None or target.adds_entry is None):
            run.current = run.previous
            return already_current()

        if (
            target.adds_entry is not None
            and not run.by_setting
            and self._names_not_covered(run, material)
        ):
            return run.result(Outcome.FAILED_UNCHANGED, CONFIRM_NAME_NOT_COVERED)
        wrong: str | None = None
        if run.checks:
            wrong = self._check_places(run, target, material, found)
            if wrong is not None and not run.by_setting:
                return run.result(Outcome.FAILED_UNCHANGED, wrong)

        if deps.clock() >= run.job.deadline:
            return run.result(Outcome.FAILED_UNCHANGED, JOB_DEADLINE)

        # Upload, bind, commit.
        failed = await self._change(run, connector, target, material)
        if failed is not None:
            failed_step, change_error = failed
            unchanged = False
            if failed_step in (Step.UPLOAD, Step.BIND):
                unchanged = await self._binding_unchanged(run, connector, target)
            if run.by_setting and not unchanged:
                return await self._rollback_by_setting(run, connector, target, change_error.code)
            decision = after_error(run.reached, unchanged)
            if decision is Next.ROLLBACK:
                return await self._rollback(run, connector, target, change_error.code)
            return run.result(decision, change_error.code)

        if run.by_setting:
            stopped = await self._forced(run, connector, target, leaf)
            if stopped is not None:
                return stopped

        if not run.active:
            # B-2: nothing to measure over TLS; the device's own setting is the next best thing.
            verified = run.by_setting or await self._binding_written(run, connector, target, leaf)
            if creates:
                run.inventory = await self._read_again(connector, target)
            return run.result(Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED if verified else None)

        # Postcheck.
        fault = Fault.POSTCHECK_MISMATCH in push.faults

        async def after(check: _Check) -> None:
            plan = push.postcheck
            if check.before is Verdict.UNREACHABLE or wrong is not None:
                # M5 WP-3b (B-5): the address did not answer before the change either (a
                # captive portal that is not open): one try after the first wait, so the device
                # is not held for minutes of retries. Nor, when the setting decides, for an
                # address that is not this place's (WP-4t).
                plan = PostcheckPlan(first_wait=plan.first_wait, intervals=[])
            check.postcheck = await check_until_match(check.where, new, plan, deps.tools())

        def seen(check: _Check) -> Verdict:
            return Verdict.MISMATCH if fault else check.after

        await self._each(
            run,
            Step.POSTCHECK,
            run.active,
            after,
            lambda c: _judged(seen(c)),
        )
        confirmed = [c.postcheck for c in run.active if c.after is Verdict.MATCH and c.postcheck]
        if not all(chain_complete(record, _intermediates(material)) for record in confirmed):
            run.warn(CHAIN_INCOMPLETE)
        decision = after_push_servers([(c.before, seen(c)) for c in run.active])
        code: str | None = None
        if run.by_setting and decision not in _CHECK_PASSED:
            # T-2, T-4, U-4: the setting read back holds the new certificate; the SSL Check is
            # only reported.
            run.warn(SHARED_CHECK_FAILED if run.shared else FORCED_CHECK_FAILED)
            decision, code = Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED
        if decision is Next.ROLLBACK:
            return await self._rollback(run, connector, target, None)
        silent = [c for c in run.active if c.before is c.after is Verdict.UNREACHABLE]
        if confirmed and silent:
            run.warn(CONFIRM_SERVER_UNREACHABLE)
        if creates:
            run.inventory = await self._read_again(connector, target)
        if not run.by_setting:
            await self._read_current(run, connector, target)
        return run.result(decision, code)

    async def _read_current(self, run: _Run, connector: Connector, target: TargetInfo) -> None:
        """T-14: what the service uses at the end, for the record. Neither a step nor part of
        the outcome."""
        run.current = None
        with contextlib.suppress(ConnectorError):
            run.current = await connector.read_binding(target, run.job.push.service)

    async def _forced(
        self, run: _Run, connector: Connector, target: TargetInfo, leaf: x509.Certificate
    ) -> ResultMessage | None:
        """M5 WP-4t (T-15): after a forced push, or one to a shared place (WP-4u), the
        certificate values read back from the device decide. ``None`` when the service uses the
        new certificate; otherwise the job's result: rolled back when it uses another one,
        unconfirmed when the device does not tell."""
        started = self._deps.clock()
        try:
            run.current = await connector.read_binding(target, run.job.push.service)
        except ConnectorError as error:
            run.record(Step.VERIFY_BINDING, started, False, error.code, error.detail)
            return run.result(Outcome.UNCONFIRMED, error.code)
        uploaded = None if run.uploaded is None else run.uploaded.object_name
        same = uses(run.current, leaf)
        if same and run.current.object_name == uploaded:
            run.record(Step.VERIFY_BINDING, started, True)
            return None
        if same is None and run.current.object_name == uploaded:
            run.record(Step.VERIFY_BINDING, started, False, BINDING_UNPROVEN)
            return run.result(Outcome.UNCONFIRMED, BINDING_UNPROVEN)
        run.record(Step.VERIFY_BINDING, started, False, BINDING_NOT_NEW)
        return await self._rollback_by_setting(run, connector, target, BINDING_NOT_NEW)

    async def _rollback_by_setting(
        self, run: _Run, connector: Connector, target: TargetInfo, code: str
    ) -> ResultMessage:
        """Roll back a push the setting decides. Its SSL Check does not count, so the setting
        read back tells whether the previous certificate is in use again (WP-4t, T-2, T-15)."""
        await self._put_back(run, connector, target)
        started = self._deps.clock()
        try:
            run.current = await connector.read_binding(target, run.job.push.service)
        except ConnectorError as error:
            run.current = None
            run.record(Step.VERIFY_BINDING, started, False, error.code, error.detail)
            return run.result(Outcome.ROLLBACK_FAILED, code)
        back = run.current == run.previous
        run.record(Step.VERIFY_BINDING, started, back, None if back else BINDING_NOT_RESTORED)
        return run.result(Outcome.ROLLED_BACK if back else Outcome.ROLLBACK_FAILED, code)

    @staticmethod
    async def _read_again(connector: Connector, target: TargetInfo) -> InventoryRecord | None:
        """M5 WP-4p: a push or removal that made or deleted a place changed which servers the
        device's other places have, so the console's last read is out of date. The job's outcome
        does not depend on it."""
        reader = inventory_of(connector)
        if reader is None:
            return None
        with contextlib.suppress(ConnectorError):
            return _inventory_record(await reader.inventory(target))
        return None

    async def _each(
        self,
        run: _Run,
        step: Step,
        checks: Sequence[_Check],
        make: Callable[[_Check], Awaitable[None]],
        judged: Callable[[_Check], tuple[bool, str | None]],
    ) -> None:
        """Make the check on every address at the same time, then record a step for each."""
        clock = self._deps.clock

        async def timed(check: _Check) -> tuple[datetime, datetime]:
            started = clock()
            await make(check)
            return started, clock()

        times = await asyncio.gather(*(timed(check) for check in checks))
        for check, (started, finished) in zip(checks, times, strict=True):
            ok, code = judged(check)
            run.record(step, started, ok, code, check.detail, finished)

    def _names_not_covered(self, run: _Run, material: CertMaterial) -> bool:
        """M5 WP-4k (K-5): an address without a domain of the new certificate, which the device
        picks by name: the push could never be confirmed there."""
        leaf = x509.load_pem_x509_certificate(material.leaf_pem.encode())
        wrong = [c for c in run.checks if not named_for(leaf, c.where.host)]
        for check in wrong:
            said = " · ".join(s for s in (check.server, check.address) if s)[:DETAIL_MAX]
            run.record(Step.PRECHECK, self._deps.clock(), False, CONFIRM_NAME_NOT_COVERED, said)
        return bool(wrong)

    @staticmethod
    async def _read_places(
        run: _Run, connector: Connector, target: TargetInfo
    ) -> DeviceInventory | None:
        """What the device offers, when that tells whose the SSL Check addresses are and how many
        servers use the place. ``None`` without an answer: the check after the push decides."""
        previous = run.previous
        if (
            previous is None
            or previous.fingerprint is not None
            or previous.details.get(SERVES_DETAIL) != SERVES_LISTED
            or (reader := inventory_of(connector)) is None
        ):
            return None
        with contextlib.suppress(ConnectorError):
            return await reader.inventory(target)
        return None

    @staticmethod
    def _is_shared(run: _Run, target: TargetInfo, found: DeviceInventory | None) -> bool:
        """M5 WP-4u: several servers use the place. By the device's list; without it, by the
        servers the job names."""
        if found is not None:
            options = found.scopes.get(run.job.push.service, ())
            place = find_option(options, target.scope, target.adds_entry)
            if place is not None:
                return len(place.used_by) > 1
        return sum(c.server is not None for c in run.checks) > 1

    def _check_places(
        self, run: _Run, target: TargetInfo, material: CertMaterial, found: DeviceInventory | None
    ) -> str | None:
        """M5 WP-4e: the code to stop with when an SSL Check address is not the place this push
        changes, else ``None``. ``found``: ``_read_places``. With an address per server (WP-4m)
        each must be its own server's; a server that left the place is not checked any further.
        For a certificate added beside others also when one of them already has the address's
        domain (WP-4k); for a server that refuses clients without SNI when the address has no
        domain (WP-4r)."""
        service = run.job.push.service
        previous = run.previous
        if previous is None:
            return None
        serves = previous.details.get(SERVES_DETAIL)
        if serves == SERVES_ELSEWHERE:
            return None
        checks = [
            c
            for c in run.checks
            if c.precheck is not None
            and not (
                service == MANAGEMENT_SERVICE
                and is_management(c.where, c.precheck.attempts[-1], target.address, target.port)
            )
        ]
        if not checks:
            return None
        if previous.fingerprint is None and serves != SERVES_LISTED:
            return None  # The device does not tell what it uses now.
        started = self._deps.clock()
        first: str | None = None
        for check in checks:
            if check.precheck is None:
                continue
            attempt = check.precheck.attempts[-1]
            listed: str | None = None
            keys = public_keys(check.leaves)
            adds = target.adds_entry
            own_key: str | None = None
            unnamed = False
            if previous.fingerprint is not None:
                judged = judge_certificate(attempt, previous.fingerprint, material.fingerprint)
            else:
                if found is not None and check.server is not None:
                    check.gone = is_gone(found, service, target.scope, check.server, adds)
                if check.gone:
                    run.warn(CONFIRM_SERVER_GONE)
                    run.record(Step.PRECHECK, started, True, CONFIRM_SERVER_GONE, check.detail)
                    continue
                place = (
                    None
                    if found is None
                    else place_of(found, service, target.scope, check.server, adds)
                )
                if place is None:
                    run.warn(CONFIRM_NOT_COMPARED)
                    judged = AddressVerdict.OK
                else:
                    new_key = public_key_pin(
                        x509.load_pem_x509_certificate(material.leaf_pem.encode())
                    )
                    judged = judge_place(check.where, attempt, keys, place, new_key)
                    listed = place.listed() or None
                    own_key = place.own_key
                    unnamed = name_missing(check.where, attempt, place)
            if judged is AddressVerdict.ELSEWHERE:
                run.warn(CONFIRM_OTHER_ADDRESS)
            code = {
                AddressVerdict.WRONG_ADDRESS: CONFIRM_WRONG_ADDRESS,
                AddressVerdict.WRONG_CERTIFICATE: CONFIRM_WRONG_CERTIFICATE,
            }.get(judged)
            # With an entry there whose certificate is not known, nothing can be told.
            told = previous.object_name is None or own_key is not None
            taken = adds is not None and name_taken(check.where, check.leaves, keys, own_key)
            if code is None and told and taken:
                code, listed = CONFIRM_NAME_TAKEN, check.where.host
            if code is None and unnamed:
                code, listed = CONFIRM_NEEDS_NAME, check.address
            if code is not None:
                about = listed
                if listed is not None and code == CONFIRM_WRONG_ADDRESS:
                    # The entered address beside the right one (M5 WP-4m2).
                    about = f"{check.address} ≠ {listed}"
                said = " · ".join(s for s in (check.server, about) if s)[:DETAIL_MAX]
                run.record(Step.PRECHECK, started, False, code, said or None)
                first = first or code
        return first

    async def _change(
        self, run: _Run, connector: Connector, target: TargetInfo, material: CertMaterial
    ) -> tuple[Step, ConnectorError] | None:
        service = run.job.push.service
        clock = self._deps.clock
        started = clock()
        run.touched = True
        try:
            run.uploaded = await connector.upload(target, service, material)
        except ConnectorError as error:
            run.record(Step.UPLOAD, started, False, error.code, error.detail)
            return Step.UPLOAD, error
        run.record(Step.UPLOAD, started, True, detail=run.uploaded.object_name)
        started = clock()
        try:
            await connector.bind(target, service, run.uploaded)
        except ConnectorError as error:
            run.record(Step.BIND, started, False, error.code, error.detail)
            return Step.BIND, error
        run.record(Step.BIND, started, True)
        started = clock()
        try:
            await connector.commit(target)
        except ConnectorError as error:
            run.record(Step.COMMIT, started, False, error.code, error.detail)
            return Step.COMMIT, error
        run.record(Step.COMMIT, started, True)
        return None

    async def _binding_written(
        self, run: _Run, connector: Connector, target: TargetInfo, leaf: x509.Certificate
    ) -> bool:
        """B-2: read the setting back after a push without an SSL Check address. It must name
        the uploaded object and, when the device tells its values, the new certificate's."""
        started = self._deps.clock()
        try:
            now = await connector.read_binding(target, run.job.push.service)
        except ConnectorError as error:
            run.record(Step.VERIFY_BINDING, started, False, error.code, error.detail)
            return False
        run.current = now
        uploaded = None if run.uploaded is None else run.uploaded.object_name
        written = now.object_name == uploaded and uses(now, leaf) is not False
        run.record(Step.VERIFY_BINDING, started, written, None if written else BINDING_NOT_NEW)
        if not written:
            run.warnings.append(BINDING_NOT_NEW)
        return written

    async def _binding_unchanged(self, run: _Run, connector: Connector, target: TargetInfo) -> bool:
        started = self._deps.clock()
        try:
            now = await connector.read_binding(target, run.job.push.service)
        except ConnectorError as error:
            run.record(Step.VERIFY_BINDING, started, False, error.code, error.detail)
            return False
        unchanged = now == run.previous
        run.record(
            Step.VERIFY_BINDING, started, unchanged, None if unchanged else "binding_changed"
        )
        run.current = now
        return unchanged

    async def _rollback(
        self,
        run: _Run,
        connector: Connector,
        target: TargetInfo,
        code: str | None,
    ) -> ResultMessage:
        push = run.job.push
        # One that did not answer before the push has nothing to compare with.
        checks = [c for c in run.active if c.before is not Verdict.UNREACHABLE]
        if run.previous is None or not checks:
            # Unreachable: decision only rolls back after a precheck that saw the service.
            return run.result(Outcome.UNCONFIRMED, code)
        await self._put_back(run, connector, target)

        async def back(check: _Check) -> None:
            check.rollback_check = await check_until_match(
                check.where, _leaves(check.precheck), push.postcheck, self._deps.tools()
            )

        def verdict(check: _Check) -> Verdict:
            record = check.rollback_check
            return Verdict.UNREACHABLE if record is None else record.verdict

        await self._each(run, Step.ROLLBACK_CHECK, checks, back, lambda c: _judged(verdict(c)))
        # Every server has to present its old certificate again.
        failed = next((v for v in map(verdict, checks) if v is not Verdict.MATCH), None)
        await self._read_current(run, connector, target)
        return run.result(after_rollback(failed or Verdict.MATCH), code)

    async def _put_back(self, run: _Run, connector: Connector, target: TargetInfo) -> None:
        """Bind what the service used before the push again, as one step."""
        push = run.job.push
        started = self._deps.clock()
        if Fault.SKIP_ROLLBACK in push.faults:
            run.record(Step.ROLLBACK, started, False, FAULT_SKIP_ROLLBACK)
        elif run.reupload:
            await self._reupload(run, connector, target, started)
        elif run.previous is not None:
            try:
                await connector.rollback(target, push.service, run.previous)
                run.record(Step.ROLLBACK, started, True)
            except ConnectorError as error:
                run.record(Step.ROLLBACK, started, False, error.code, error.detail)

    async def _reupload(
        self, run: _Run, connector: Connector, target: TargetInfo, started: datetime
    ) -> None:
        """Roll back a device that keeps one certificate: upload and bind the console's copy
        of the previous one (M4-Q15). Without a copy (accepted by the person) nothing is done
        and the rollback check reports what the device serves."""
        if run.rollback_with is None:
            run.record(Step.ROLLBACK, started, False, ROLLBACK_UNAVAILABLE)
            return
        service = run.job.push.service
        try:
            obj = await connector.upload(target, service, run.rollback_with)
            await connector.bind(target, service, obj)
            await connector.commit(target)
        except ConnectorError as error:
            run.record(Step.ROLLBACK, started, False, error.code, error.detail)
            return
        run.record(Step.ROLLBACK, started, True, detail=obj.object_name)

    # --- addresses --------------------------------------------------------------------------

    async def _management_address(self, host: str, port: int, ip: str | None) -> IPAddress:
        """The registered address, or every address the host resolves to, must be allowed."""
        policy = self._deps.policy
        if ip is not None:
            addresses: list[IPAddress] = [ipaddress.ip_address(ip)]
        else:
            try:
                addresses = [ipaddress.ip_address(host)]
            except ValueError:
                try:
                    addresses = await self._deps.resolver(host, port)
                except Exception:
                    raise ConnectorError(DEVICE_UNREACHABLE) from None
        if not addresses:
            raise ConnectorError(DEVICE_UNREACHABLE)
        if not all(policy.allows(a) for a in addresses):
            raise _Rejected(ADDRESS_NOT_ALLOWED)
        return normalize(addresses[0])

    async def _with_current_pin(
        self, spec: TargetSpec, target: TargetInfo
    ) -> tuple[TargetInfo, PinRecord | None]:
        """M5 WP-4t (T-8, decided 2026-12-31): a pinned target whose management API presents a
        certificate that is not pinned is trusted for this job, and the certificate is reported
        for the console to pin. Asked for once, before the Connector sends the credential, so a
        change during the job still stops it (T-12). The connection without a pin carries
        nothing: a TLS handshake through ``app.probe``."""
        if not spec.auto_pin or not target.tls_pins:
            return target, None
        where = Target(host=target.host, port=target.port, ip=ipaddress.ip_address(target.address))
        attempt, leaves = await check_with_leaves(where, (), self._deps.tools())
        # The first certificate sent is the one the Connectors compare.
        presented = next(
            (a.chain[0] for a in attempt.addresses if a.result == OK and a.chain), None
        )
        if presented is None or presented in target.tls_pins:
            return target, None  # Not reachable: the Connector says so.
        pinned = replace(target, tls_pins=(*target.tls_pins, presented))
        return pinned, _pin_record(presented, leaves.get(presented))

    async def _check_confirm_addresses(self, check: _Check) -> None:
        """Refuse before touching the device if the confirmation address is not allowed (the
        probe would skip such an address, and a push then could never be confirmed)."""
        confirm = check.where
        if confirm.ip is not None:
            addresses: list[IPAddress] = [confirm.ip]
        elif confirm.host_ip is not None:
            addresses = [confirm.host_ip]
        else:
            try:
                addresses = await self._deps.resolver(confirm.host, confirm.port)
            except Exception:
                return  # Not resolvable now: the precheck reports it unreachable.
        if not all(self._deps.policy.allows(a) for a in addresses):
            raise _Rejected(ADDRESS_NOT_ALLOWED, check.detail)


def _leaves(record: CheckRecord | None) -> set[str]:
    """The certificates the record's last attempt saw."""
    seen = () if record is None else record.attempts[-1].addresses
    return {a.leaf for a in seen if a.result == OK and a.leaf is not None}


def _judged(verdict: Verdict) -> tuple[bool, str | None]:
    """A step's ok and code for a check that should match."""
    ok = verdict is Verdict.MATCH
    return ok, None if ok else verdict.value


def _cert_material(material: Material) -> CertMaterial:
    return CertMaterial(
        leaf_pem=material.leaf_pem,
        chain_pem=tuple(material.chain_pem),
        key=material.key,
        fingerprint=material.fingerprint,
        short_name=material.short_name,
        not_after=material.not_after,
    )


_FINGERPRINT_RE = re.compile(r"^[0-9a-f]{64}$")


def _target_info(spec: TargetSpec, address: IPAddress) -> TargetInfo:
    return TargetInfo(
        kind=spec.kind,
        host=spec.host,
        port=spec.port,
        address=str(address),
        params=dict(spec.params),
        credential=spec.credential,
        tls_pins=tuple(spec.tls_pins),
        scope=dict(spec.scope),
        adds_entry=spec.adds_entry,
        shared_store=spec.shared_store,
    )


def _binding_record(binding: DeviceBinding | None) -> BindingRecord | None:
    if binding is None:
        return None
    return BindingRecord(
        service=binding.service,
        object_name=binding.object_name,
        fingerprint=binding.fingerprint,
        details=dict(binding.details),
    )


def _pin_record(sha256: str, cert: x509.Certificate | None) -> PinRecord:
    """The certificate the agent trusted, with the names a person recognises it by."""
    if cert is None:
        return PinRecord(fingerprint=sha256)
    try:
        subject, issuer = cert.subject.rfc4514_string(), cert.issuer.rfc4514_string()
    except ValueError:
        return PinRecord(fingerprint=sha256)
    return PinRecord(
        fingerprint=sha256,
        subject=subject[:1024],
        issuer=issuer[:1024],
        not_after=cert.not_valid_after_utc,
    )


def _in_use(obj: InventoryObject) -> bool:
    """Something on the device uses the object (or the device reports references)."""
    return bool(obj.used_by) or obj.references not in (None, 0)


def _inventory_record(found: DeviceInventory) -> InventoryRecord:
    """The protocol's copy of what the Connector read. An option or object the protocol does
    not accept (a name too long, say) is left out and the record marked truncated."""
    truncated = found.truncated
    scopes: dict[str, list[ScopeOptionRecord]] = {}
    for service, options in found.scopes.items():
        kept: list[ScopeOptionRecord] = []
        for option in options:
            if len(kept) >= INVENTORY_MAX:
                truncated = True
                break
            try:
                kept.append(
                    ScopeOptionRecord(
                        scope=dict(option.scope),
                        details=dict(option.details),
                        used_by=list(option.used_by[:USED_BY_MAX]),
                        unsupported=option.unsupported,
                    )
                )
            except ValidationError:
                truncated = True
        scopes[service] = kept
    objects: list[InventoryObjectRecord] = []
    for obj in found.objects:
        if len(objects) >= INVENTORY_MAX:
            truncated = True
            break
        try:
            objects.append(
                InventoryObjectRecord(
                    name=obj.name,
                    managed=obj.managed,
                    references=obj.references,
                    used_by=list(obj.used_by[:USED_BY_MAX]),
                )
            )
        except ValidationError:
            truncated = True
    return InventoryRecord(scopes=scopes, objects=objects, truncated=truncated)


def _with_default_pin(target: TargetInfo, current: DeviceBinding) -> TargetInfo:
    """The target for the cleanup after a removal (R-d): the management API now presents the
    factory default certificate. Trust it only when the device reported its fingerprint over
    the pinned connection before the change (``DEFAULT_FINGERPRINT_DETAIL``), never a
    certificate the agent merely saw."""
    pin = current.details.get(DEFAULT_FINGERPRINT_DETAIL)
    if not isinstance(pin, str) or not _FINGERPRINT_RE.fullmatch(pin) or pin in target.tls_pins:
        return target
    return replace(target, tls_pins=(*target.tls_pins, pin))


def _devices(records: Sequence[BindingRecord]) -> list[DeviceBinding]:
    return [
        DeviceBinding(
            service=r.service,
            object_name=r.object_name,
            fingerprint=r.fingerprint,
            details=dict(r.details),
        )
        for r in records
    ]


def _same_object(current: DeviceBinding, keep: DeviceBinding) -> bool:
    """The service uses ``keep``: same object name, or the same certificate when the device
    names no objects. Never while only one of the two is of the binding's own place: one that
    does not exist (``REPLACED_DETAIL``) may show the same object (M5 WP-4p)."""
    if (REPLACED_DETAIL in current.details) != (REPLACED_DETAIL in keep.details):
        return False
    if current.object_name is not None and keep.object_name is not None:
        return current.object_name == keep.object_name
    return current.fingerprint is not None and current.fingerprint == keep.fingerprint


def _intermediates(material: CertMaterial) -> set[str]:
    """Fingerprints of the version's chain that a server must send (no self-signed root)."""
    out: set[str] = set()
    for text in material.chain_pem:
        cert = x509.load_pem_x509_certificate(text.encode("ascii"))
        if not is_self_signed(cert):
            out.add(fingerprint(cert))
    return out


__all__ = ["Agent", "AgentDeps", "PostcheckPlan"]
