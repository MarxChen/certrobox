"""The crx-agent: runs a push job (02 section 2.1) and reports the result (M4 WP-1).

Precheck (TLS + read back the binding) -> Upload -> Bind -> Commit / reload -> Postcheck ->
decision (``app.agent.decision``) -> if needed Rollback -> check the old certificate is back.

``Agent.handle`` is the protocol boundary: JSON in, JSON out. It never puts a secret, a
device's response text or an exception message in the result; unexpected errors are logged by
type only. The secrets in the job are wiped when it ends.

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

import contextlib
import ipaddress
import logging
import re
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime

from cryptography import x509
from pydantic import ValidationError

from app.agent.address_guard import (
    AddressVerdict,
    is_management,
    judge_certificate,
    judge_place,
    place_of,
)
from app.agent.confirm import (
    CheckTools,
    chain_complete,
    check_once,
    check_until_gone,
    check_until_match,
    check_with_keys,
)
from app.agent.decision import Next, after_error, after_push, after_rollback
from app.agent.policy import AgentPolicy, IPAddress, Resolver, normalize
from app.agent.protocol import (
    PROTOCOL_VERSION,
    AnyJob,
    BindingRecord,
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
    PostcheckPlan,
    RemoveJobMessage,
    ResultMessage,
    ScopeOptionRecord,
    Step,
    StepRecord,
    TargetSpec,
    Verdict,
)
from app.certs.parse import fingerprint, public_key_pin
from app.checker.certs import is_self_signed
from app.connectors.base import (
    DEFAULT_FINGERPRINT_DETAIL,
    DETAIL_MAX,
    DEVICE_INVALID_PARAMS,
    DEVICE_UNREACHABLE,
    INVENTORY_MAX,
    MANAGEMENT_SERVICE,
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
# M5 WP-4e: refused before any change, the SSL Check address is not the place being changed
# (K-12: neither one of its addresses nor presenting its certificate; K-1: another certificate).
CONFIRM_WRONG_ADDRESS = "confirm_wrong_address"
CONFIRM_WRONG_CERTIFICATE = "confirm_wrong_certificate"
# Warnings: the address presents the right certificate but is not one the device names (K-11);
# the device could not be asked, so nothing was compared.
CONFIRM_OTHER_ADDRESS = "confirm_other_address"
CONFIRM_NOT_COMPARED = "confirm_not_compared"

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
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class _Run:
    """The state of one job while it runs."""

    job: JobMessage
    deps: AgentDeps
    started_at: datetime
    steps: list[StepRecord] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    precheck: CheckRecord | None = None
    previous: DeviceBinding | None = None
    uploaded: UploadedObject | None = None
    postcheck: CheckRecord | None = None
    rollback_check: CheckRecord | None = None
    # Set before the first call that may change the device (the upload).
    touched: bool = False
    # The previous object cannot be bound again: roll back by re-uploading this copy (None:
    # no rollback possible, accepted by the person).
    reupload: bool = False
    rollback_with: CertMaterial | None = None

    def record(
        self,
        step: Step,
        started: datetime,
        ok: bool,
        code: str | None = None,
        detail: str | None = None,
    ) -> None:
        self.steps.append(
            StepRecord(
                step=step,
                started_at=started,
                finished_at=self.deps.clock(),
                ok=ok,
                code=code,
                detail=detail,
            )
        )

    def result(self, outcome: Outcome, code: str | None = None) -> ResultMessage:
        def binding(b: DeviceBinding | None) -> BindingRecord | None:
            if b is None:
                return None
            return BindingRecord(
                service=b.service,
                object_name=b.object_name,
                fingerprint=b.fingerprint,
                details=dict(b.details),
            )

        return ResultMessage(
            job_id=self.job.job_id,
            outcome=outcome,
            code=code,
            started_at=self.started_at,
            finished_at=self.deps.clock(),
            precheck=self.precheck,
            previous=binding(self.previous),
            uploaded=None
            if self.uploaded is None
            else BindingRecord(
                service=self.job.push.service,
                object_name=self.uploaded.object_name,
                fingerprint=self.job.push.material.fingerprint,
                details=dict(self.uploaded.details),
            ),
            postcheck=self.postcheck,
            rollback_check=self.rollback_check,
            steps=self.steps,
            warnings=self.warnings,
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
        for a person to look at (R-c). A cleanup failure is only a warning."""
        deps = self._deps
        remove = job.remove
        started_at = deps.clock()
        steps: list[StepRecord] = []
        warnings: list[str] = []
        current: DeviceBinding | None = None
        precheck: CheckRecord | None = None
        postcheck: CheckRecord | None = None
        deleted: list[str] = []
        inventory: InventoryRecord | None = None
        touched = False
        absent = set(remove.fingerprints)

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
                precheck=precheck,
                previous=None
                if current is None
                else BindingRecord(
                    service=current.service,
                    object_name=current.object_name,
                    fingerprint=current.fingerprint,
                    details=dict(current.details),
                ),
                postcheck=postcheck,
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
                confirm = None if remove.confirm is None else parse_target(remove.confirm)
                if confirm is not None:
                    await self._check_confirm_addresses(confirm)
            except ConnectorError as error:
                record(Step.POLICY, started, False, error.code)
                return result(Outcome.FAILED_UNCHANGED, error.code)
            except _Rejected as rejected:
                record(Step.POLICY, started, False, rejected.code)
                return result(Outcome.REJECTED, rejected.code)
            record(Step.POLICY, started, True)
            if deps.clock() >= job.deadline:
                return result(Outcome.FAILED_UNCHANGED, JOB_DEADLINE)
            target = _target_info(remove.target, address)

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

            served: set[str] = set()
            if confirm is not None:
                started = deps.clock()
                attempt = await check_once(confirm, (), deps.tools(), absent=absent)
                precheck = CheckRecord(
                    expected=[], verdict=attempt.verdict, attempts=[attempt], absent=sorted(absent)
                )
                served = {
                    a.leaf for a in attempt.addresses if a.result == OK and a.leaf is not None
                }
                record(Step.PRECHECK, started, bool(served))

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

            if restores and (reader := inventory_of(connector)) is not None:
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

            verified: str | None = None
            if restores and confirm is None:
                # As a push without an SSL Check address (WP-3b B-2): read the setting back.
                started = deps.clock()
                try:
                    again = await connector.read_binding(target, remove.service)
                except ConnectorError as error:
                    record(Step.VERIFY_BINDING, started, False, error.code)
                else:
                    if _same_object(again, default):
                        verified = BINDING_VERIFIED
                    record(Step.VERIFY_BINDING, started, verified is not None)

            if confirm is not None:
                started = deps.clock()
                postcheck = await check_until_gone(confirm, absent, remove.postcheck, deps.tools())
                if postcheck.verdict is not Verdict.MATCH:
                    code = (
                        REMOVE_STILL_SERVED
                        if postcheck.verdict is Verdict.MISMATCH
                        else REMOVE_NOT_CONFIRMED
                    )
                    record(Step.POSTCHECK, started, False, code)
                    return result(Outcome.UNCONFIRMED, code)
                record(Step.POSTCHECK, started, True)

            started = deps.clock()
            try:
                deleted = list(
                    await connector.cleanup(
                        _with_default_pin(target, current),
                        remove.service,
                        [default, *_devices(remove.also_keep)],
                    )
                )
                record(Step.CLEANUP, started, True)
            except ConnectorError as error:
                # The certificate is off the service; leftover objects are only untidy.
                record(Step.CLEANUP, started, False, error.code)
                warnings.append(CLEANUP_FAILED)
            if confirm is not None:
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
                previous=None
                if current is None
                else BindingRecord(
                    service=current.service,
                    object_name=current.object_name,
                    fingerprint=current.fingerprint,
                    details=dict(current.details),
                ),
                steps=steps,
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
            target = TargetInfo(
                kind=cleanup.target.kind,
                host=cleanup.target.host,
                port=cleanup.target.port,
                address=str(address),
                params=dict(cleanup.target.params),
                credential=cleanup.target.credential,
                tls_pins=tuple(cleanup.target.tls_pins),
                scope=dict(cleanup.target.scope),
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
                steps=steps,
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
                found = await reader.inventory(_target_info(spec, address))
            except ConnectorError as error:
                record(Step.INVENTORY, started, False, error.code)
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
        try:
            address = await self._management_address(
                push.target.host, push.target.port, push.target.ip
            )
            confirm = None if push.confirm is None else parse_target(push.confirm)
            if confirm is not None:
                await self._check_confirm_addresses(confirm)
        except ConnectorError as error:
            run.record(Step.POLICY, started, False, error.code)
            return run.result(Outcome.FAILED_UNCHANGED, error.code)
        except _Rejected as rejected:
            run.record(Step.POLICY, started, False, rejected.code)
            raise
        run.record(Step.POLICY, started, True)

        target = TargetInfo(
            kind=push.target.kind,
            host=push.target.host,
            port=push.target.port,
            address=str(address),
            params=dict(push.target.params),
            credential=push.target.credential,
            tls_pins=tuple(push.target.tls_pins),
            scope=dict(push.target.scope),
        )
        material = _cert_material(push.material)
        new = {material.fingerprint}

        # Precheck: TLS, then the binding.
        pre: Verdict | None = None
        leaf_keys: dict[str, str] = {}
        if confirm is not None:
            started = deps.clock()
            attempt, leaf_keys = await check_with_keys(confirm, new, deps.tools())
            run.precheck = CheckRecord(
                expected=sorted(new), verdict=attempt.verdict, attempts=[attempt]
            )
            pre = attempt.verdict
            run.record(Step.PRECHECK, started, True, None if pre is Verdict.MISMATCH else pre.value)
            if pre is Verdict.MATCH:
                return run.result(Outcome.ALREADY_CURRENT)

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
        run.record(Step.READ_BINDING, started, True)

        if confirm is not None:
            wrong = await self._check_place(run, connector, target, confirm, leaf_keys, material)
            if wrong is not None:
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
            decision = after_error(pre, unchanged)
            if decision is Next.ROLLBACK:
                return await self._rollback(run, connector, target, confirm, change_error.code)
            return run.result(decision, change_error.code)

        if confirm is None:
            # B-2: nothing to measure over TLS; the device's own setting is the next best thing.
            verified = await self._binding_written(run, connector, target, material)
            return run.result(Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED if verified else None)

        # Postcheck.
        post: Verdict | None = None
        if confirm is not None:
            started = deps.clock()
            plan = push.postcheck
            if pre is Verdict.UNREACHABLE:
                # M5 WP-3b (B-5): the address did not answer before the change either (a
                # captive portal that is not open): one try after the first wait, so the device
                # is not held for minutes of retries.
                plan = PostcheckPlan(first_wait=plan.first_wait, intervals=[])
            run.postcheck = await check_until_match(confirm, new, plan, deps.tools())
            post = run.postcheck.verdict
            if post is Verdict.MATCH and not chain_complete(
                run.postcheck, _intermediates(material)
            ):
                run.warnings.append(CHAIN_INCOMPLETE)
            if Fault.POSTCHECK_MISMATCH in push.faults:
                post = Verdict.MISMATCH
            run.record(
                Step.POSTCHECK,
                started,
                post is Verdict.MATCH,
                None if post is Verdict.MATCH else post.value,
            )
        decision = after_push(pre, post)
        if decision is Next.ROLLBACK:
            return await self._rollback(run, connector, target, confirm, None)
        return run.result(decision)

    async def _check_place(
        self,
        run: _Run,
        connector: Connector,
        target: TargetInfo,
        confirm: Target,
        leaf_keys: Mapping[str, str],
        material: CertMaterial,
    ) -> str | None:
        """M5 WP-4e: the code to stop with when the SSL Check address is not the place this push
        changes, else ``None``. Only reads."""
        service = run.job.push.service
        previous = run.previous
        if previous is None or run.precheck is None:
            return None
        attempt = run.precheck.attempts[-1]
        serves = previous.details.get(SERVES_DETAIL)
        if serves == SERVES_ELSEWHERE or (
            service == MANAGEMENT_SERVICE
            and is_management(confirm, attempt, target.address, target.port)
        ):
            return None
        started = self._deps.clock()
        listed: str | None = None
        if previous.fingerprint is not None:
            judged = judge_certificate(attempt, previous.fingerprint, material.fingerprint)
        elif serves != SERVES_LISTED or (reader := inventory_of(connector)) is None:
            return None  # The device does not tell what it uses now.
        else:
            try:
                place = place_of(await reader.inventory(target), service, target.scope)
            except ConnectorError:
                # As before this check: the one after the push decides.
                place = None
            if place is None:
                run.warnings.append(CONFIRM_NOT_COMPARED)
                return None
            new_key = public_key_pin(x509.load_pem_x509_certificate(material.leaf_pem.encode()))
            judged = judge_place(confirm, attempt, leaf_keys, place, new_key)
            listed = place.listed()[:DETAIL_MAX] or None
        if judged is AddressVerdict.ELSEWHERE:
            run.warnings.append(CONFIRM_OTHER_ADDRESS)
        code = {
            AddressVerdict.WRONG_ADDRESS: CONFIRM_WRONG_ADDRESS,
            AddressVerdict.WRONG_CERTIFICATE: CONFIRM_WRONG_CERTIFICATE,
        }.get(judged)
        if code is not None:
            run.record(Step.PRECHECK, started, False, code, listed)
        return code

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
        self, run: _Run, connector: Connector, target: TargetInfo, material: CertMaterial
    ) -> bool:
        """B-2: read the setting back after a push without an SSL Check address. It must name
        the uploaded object and, when the device reports a fingerprint, the new certificate's."""
        started = self._deps.clock()
        try:
            now = await connector.read_binding(target, run.job.push.service)
        except ConnectorError as error:
            run.record(Step.VERIFY_BINDING, started, False, error.code, error.detail)
            return False
        uploaded = None if run.uploaded is None else run.uploaded.object_name
        written = now.object_name == uploaded and now.fingerprint in (None, material.fingerprint)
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
        return unchanged

    async def _rollback(
        self,
        run: _Run,
        connector: Connector,
        target: TargetInfo,
        confirm: Target | None,
        code: str | None,
    ) -> ResultMessage:
        push = run.job.push
        if run.previous is None or run.precheck is None or confirm is None:
            # Unreachable: decision only rolls back after a precheck that saw the service.
            return run.result(Outcome.UNCONFIRMED, code)
        started = self._deps.clock()
        if Fault.SKIP_ROLLBACK in push.faults:
            run.record(Step.ROLLBACK, started, False, FAULT_SKIP_ROLLBACK)
        elif run.reupload:
            await self._reupload(run, connector, target, started)
        else:
            try:
                await connector.rollback(target, push.service, run.previous)
                run.record(Step.ROLLBACK, started, True)
            except ConnectorError as error:
                run.record(Step.ROLLBACK, started, False, error.code, error.detail)
        old = {a.leaf for a in run.precheck.attempts[-1].addresses if a.leaf is not None}
        started = self._deps.clock()
        run.rollback_check = await check_until_match(
            confirm, old, push.postcheck, self._deps.tools()
        )
        ok = run.rollback_check.verdict is Verdict.MATCH
        run.record(
            Step.ROLLBACK_CHECK, started, ok, None if ok else run.rollback_check.verdict.value
        )
        return run.result(after_rollback(run.rollback_check.verdict), code)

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

    async def _check_confirm_addresses(self, confirm: Target) -> None:
        """Refuse before touching the device if the confirmation address is not allowed (the
        probe would skip such an address, and a push then could never be confirmed)."""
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
            raise _Rejected(ADDRESS_NOT_ALLOWED)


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
    names no objects."""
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
