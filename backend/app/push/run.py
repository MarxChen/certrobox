"""The worker's ``push_run`` job (M4 WP-2b): one push, cleanup or remove (WP-7) job, start to
end.

The queue carries only the job's id and the request's trace id (M4-Q02). The worker:

1. locks the row and marks it running (anything but a queued job is skipped);
2. reads the target, binding and version, checks again that the job may run, and decrypts the
   device credential (``app.vault.target_credentials``) and, for a push, the private key
   (``open_cert_key(..., KeyUse.PUSH)``);
3. hands the job message to the crx-agent over the channel (mode A: ``LocalChannel``, in this
   process, never through Valkey); the secrets are wiped when the agent is done;
4. stores the outcome, the agent's result (no secrets) and its steps; on success updates the
   binding's current version and measured fingerprint; on ``rollback_failed`` locks the target
   (G-16); schedules the one automatic retry (W2-d); writes ``push.complete`` /
   ``cleanup.complete`` to the audit log (system actor, success or failure). A remove job that
   took the certificate off the device deletes the binding (``binding.delete``, system actor)
   and unpins its fingerprints from the management API (WP-7).

Fault injection (W1-e / W2-g) can only be passed by a caller of ``run_push`` itself (lab
tests); the queued payload has no field for it, and the agent refuses faults unless
``CRX_AGENT_FAULT_INJECTION`` is on.
"""

import logging
import re
import uuid
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import ColumnElement, and_, delete, or_, select
from sqlalchemy.dialects.postgresql import distinct_on
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.agent.channel import Channel
from app.agent.policy import AgentPolicy
from app.agent.protocol import (
    ALSO_KEEP_MAX,
    AnyJob,
    BindingRecord,
    CheckRecord,
    CleanupJobMessage,
    CleanupPayload,
    Fault,
    InventoryRecord,
    JobMessage,
    JobType,
    Material,
    Outcome,
    PostcheckPlan,
    PushPayload,
    RemoveJobMessage,
    RemovePayload,
    ResultMessage,
    ServerCheck,
    ServerConfirm,
    TargetSpec,
)
from app.agent.runner import BINDING_VERIFIED, Agent, AgentDeps
from app.agent.secrets import Secret
from app.audit.log import SYSTEM_ACTOR, AuditEntry, append
from app.connectors.base import (
    DEVICE_API_ERROR,
    DEVICE_TIMEOUT,
    DEVICE_UNREACHABLE,
    EMPTY_DETAIL,
    PUBLIC_KEY_DETAIL,
    REPLACED_DETAIL,
    SERIAL_DETAIL,
    SHA1_DETAIL,
    ConnectorRegistry,
)
from app.connectors.devices import DeviceDefinition, DeviceRegistry, default_connectors
from app.core.config import Settings
from app.egress.aia import address_blocked
from app.egress.guard import Resolver, system_resolver
from app.models import (
    AuditResult,
    Binding,
    BindingCheck,
    Certificate,
    CertVersion,
    PushJob,
    PushJobStep,
    PushJobType,
    PushStatus,
    Target,
    TargetInventory,
)
from app.models.push import CODE_MAX, DETAIL_MAX
from app.models.target import CHECK_RESULT_MAX, PINS_MAX
from app.push import auto_pin, pin_info
from app.push import service as svc
from app.push.check_address import CHECK_OK, check_address, server_checks
from app.services.system_settings import load_settings
from app.vault import Vault, VaultError
from app.vault.cert_keys import CertKeyRef, KeyUse, open_cert_key
from app.vault.target_credentials import TargetCredentialRef, open_target_credential

logger = logging.getLogger(__name__)

# The agent's deadline for starting to change the device (W2: 15 minutes).
JOB_DEADLINE = timedelta(minutes=15)
# arq stops the job after this (deadline plus room for the rollback and its check).
JOB_TIMEOUT_SECONDS = 20 * 60
AUDIT_PUSH = "push.complete"
AUDIT_CLEANUP = "cleanup.complete"
AUDIT_BINDING_DELETE = "binding.delete"
OBJECT_TYPE = "push_job"
TRACE_ID_MAX = 64
AGENT_CONNECT_TIMEOUT = 10.0

# Console-side codes (the agent's and the Connectors' codes come in the result).
TARGET_GONE = "target_not_found"
BINDING_GONE = "binding_not_found"
BINDING_CHANGED = "binding_changed"
VAULT_UNAVAILABLE = "vault_unavailable"
NOTHING_TO_KEEP = "cleanup_nothing_to_keep"
CHANNEL_ERROR = "agent_channel_error"

# Outcomes after which the service presents the version pushed.
SUCCESSFUL = frozenset(
    {Outcome.SUCCESS, Outcome.SUCCESS_UNVERIFIED_BEFORE, Outcome.ALREADY_CURRENT}
)
# After these the device has the version pushed. ``partly_confirmed`` (M5 WP-4m) is not a
# success: a person has to look at the servers without it.
IN_PLACE = SUCCESSFUL | {Outcome.PARTLY_CONFIRMED}
# Remove jobs after which the certificate is off the service and the binding is deleted (R-b):
# confirmed gone, or taken off a service with no SSL Check address to confirm it.
REMOVED = frozenset({Outcome.SUCCESS, Outcome.WRITTEN_UNCONFIRMED})
# W2-d: failed without changing the device, for a reason that may pass. Wrong credentials,
# refusals and policy rejections are not retried.
RETRY_CODES = frozenset({DEVICE_UNREACHABLE, DEVICE_TIMEOUT, DEVICE_API_ERROR})
# M4-Q16: the management API may present the old or the new certificate after these.
PINS_BOTH = frozenset(
    {
        Outcome.ROLLBACK_FAILED,
        Outcome.FAILED_NOT_ROLLED_BACK,
        Outcome.UNCONFIRMED,
        Outcome.WRITTEN_UNCONFIRMED,
    }
)

# C-1 (M5 WP-3c): push outcomes after which the device may use the object the push uploaded.
WROTE = frozenset(
    {
        Outcome.SUCCESS,
        Outcome.SUCCESS_UNVERIFIED_BEFORE,
        Outcome.PARTLY_CONFIRMED,
        Outcome.WRITTEN_UNCONFIRMED,
        Outcome.UNCONFIRMED,
        Outcome.ROLLBACK_FAILED,
        Outcome.FAILED_NOT_ROLLED_BACK,
    }
)
# The other bindings whose objects a cleanup keeps (``ALSO_KEEP_MAX`` / 4).
OTHER_BINDINGS_MAX = ALSO_KEEP_MAX // 4

_SHORT_NAME_BAD = re.compile(r"[^A-Za-z0-9._-]+")


class PushRequest(BaseModel):
    """What goes over the queue: the job's id and the request's trace id, nothing else."""

    model_config = ConfigDict(extra="forbid")

    id: uuid.UUID
    trace_id: str | None = Field(default=None, max_length=TRACE_ID_MAX)


def _now() -> datetime:
    return datetime.now(UTC)


@dataclass(frozen=True)
class PushDeps:
    sessionmaker: async_sessionmaker[AsyncSession]
    vault: Vault | None
    settings: Settings
    devices: DeviceRegistry
    channel: Channel
    clock: Callable[[], datetime] = field(default=_now)
    # Reading a management certificate for pinning (app.push.pins): None means the built-in
    # agent's policy from ``.env``; tests pass their own.
    policy: AgentPolicy | None = None
    resolver: Resolver = system_resolver


def agent_policy(settings: Settings) -> AgentPolicy:
    """The built-in agent's policy from ``.env`` (M4-Q11, W2-f, W2-g).

    No device network configured means no device at all: every address is blocked."""
    networks = settings.agent_device_networks

    def blocked(ip: Any) -> bool:
        return not networks or address_blocked(ip, settings)

    return AgentPolicy(
        blocked=blocked,
        device_networks=networks,
        job_types=frozenset(
            {
                JobType.PUSH.value,
                JobType.CLEANUP.value,
                JobType.REMOVE.value,
                JobType.DISCOVER.value,
            }
        ),
        fault_injection=settings.agent_fault_injection,
    )


def local_agent(settings: Settings, connectors: ConnectorRegistry | None = None) -> Agent:
    """Mode A: the crx-agent inside the worker, with this build's Connectors."""
    return Agent(
        AgentDeps(
            connectors=connectors or default_connectors(),
            policy=agent_policy(settings),
            resolver=system_resolver,
            connect_timeout=AGENT_CONNECT_TIMEOUT,
        )
    )


def short_name(certificate_name: str) -> str:
    """The certificate's short name for device object names (``<short name>-<yyyymmdd>``)."""
    name = certificate_name.strip().replace("*", "star")
    name = _SHORT_NAME_BAD.sub("-", name).strip("-._")
    return (name or "cert")[:48]


class _Refused(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass
class _Secrets:
    """Plaintext copies to wipe once the message is built (``Secret`` keeps its own)."""

    buffers: list[bytearray] = field(default_factory=list)

    def keep(self, data: bytes | bytearray) -> bytearray:
        # A bytearray from the vault is wiped in place; ``bytes`` cannot be, so it is copied
        # and the copy is the one passed on.
        buffer = data if isinstance(data, bytearray) else bytearray(data)
        self.buffers.append(buffer)
        return buffer

    def wipe(self) -> None:
        for buffer in self.buffers:
            buffer[:] = bytes(len(buffer))


def open_credential(vault: Vault, target: Target, secrets: _Secrets) -> bytearray:
    """The target's decrypted credential, kept in ``secrets`` to be wiped once the message is
    built. Raises VaultError. The one reviewed opener of target credentials (push and remove
    messages here, the inventory read in ``app.push.inventory``)."""
    if target.credential_enc is None:
        raise VaultError("no credential")
    return secrets.keep(
        open_target_credential(
            vault,
            TargetCredentialRef(tenant_id=target.tenant_id, target_id=target.id),
            target.credential_enc,
        )
    )


# --- building the message -------------------------------------------------------------------


def kept_push() -> ColumnElement[bool]:
    """Pushes whose objects a delayed cleanup keeps (M4-Q09) and that start its wait: the
    successful ones, those confirmed on some of the servers (M5 WP-4m) and, since M5 WP-3c
    (C-2), a push without an SSL Check address whose setting the agent read back
    (``binding_verified``, WP-3b). Not "written, unconfirmed" without that: what the device
    uses is not known."""
    return or_(
        PushJob.outcome.in_(
            [
                Outcome.SUCCESS.value,
                Outcome.SUCCESS_UNVERIFIED_BEFORE.value,
                Outcome.PARTLY_CONFIRMED.value,
            ]
        ),
        and_(
            PushJob.outcome == Outcome.WRITTEN_UNCONFIRMED.value,
            PushJob.code == BINDING_VERIFIED,
        ),
    )


async def _last_success(db: AsyncSession, binding_id: uuid.UUID) -> PushJob | None:
    return await db.scalar(
        select(PushJob)
        .where(
            PushJob.binding_id == binding_id,
            PushJob.job_type == PushJobType.PUSH,
            kept_push(),
        )
        .order_by(PushJob.finished_at.desc())
        .limit(1)
    )


def _keep(job: PushJob | None) -> list[BindingRecord]:
    """The objects a cleanup keeps: the last successful push's new and previous ones."""
    if job is None or job.result is None:
        return []
    result = ResultMessage.model_validate(job.result)
    return [r for r in (result.uploaded, result.previous) if r is not None]


async def others_keep(db: AsyncSession, binding: Binding) -> list[BindingRecord]:
    """C-1 (M5 WP-3c): what the target's other bindings keep, so that a cleanup or removal of
    ``binding`` deletes none of it (the Connectors delete every marked object nobody uses, and
    a target has several bindings since M5). For each other binding: the objects of its last
    push that ``kept_push`` counts, and of its last push after which the device may use the
    object uploaded (``WROTE``). At most ``OTHER_BINDINGS_MAX`` bindings, oldest first."""
    others = (
        select(Binding.id)
        .where(
            Binding.tenant_id == binding.tenant_id,
            Binding.target_id == binding.target_id,
            Binding.id != binding.id,
        )
        .order_by(Binding.created_at, Binding.id)
        .limit(OTHER_BINDINGS_MAX)
        .scalar_subquery()
    )
    records: list[BindingRecord] = []
    seen: set[tuple[str, str | None, str | None]] = set()
    for condition in (kept_push(), PushJob.outcome.in_([o.value for o in WROTE])):
        jobs = await db.scalars(
            select(PushJob)
            .ext(distinct_on(PushJob.binding_id))
            .where(
                PushJob.tenant_id == binding.tenant_id,
                PushJob.binding_id.in_(others),
                PushJob.job_type == PushJobType.PUSH,
                PushJob.result.is_not(None),
                condition,
            )
            .order_by(PushJob.binding_id, PushJob.finished_at.desc().nulls_last())
        )
        for job in jobs:
            for record in _keep(job):
                key = (record.service, record.object_name, record.fingerprint)
                if key not in seen:
                    seen.add(key)
                    records.append(record)
    return records[:ALSO_KEEP_MAX]


async def _message(
    db: AsyncSession, deps: PushDeps, job: PushJob, faults: Sequence[Fault], secrets: _Secrets
) -> AnyJob:
    target = await db.get(Target, job.target_id)
    if target is None:
        raise _Refused(TARGET_GONE)
    binding = await db.get(Binding, job.binding_id)
    if binding is None or binding.target_id != target.id:
        raise _Refused(BINDING_GONE)
    version = await db.scalar(
        select(CertVersion).where(
            CertVersion.id == job.version_id, CertVersion.certificate_id == job.certificate_id
        )
    )
    now = deps.clock()
    try:
        await svc.check_startable(
            db,
            deps.devices,
            target,
            binding,
            version if job.job_type is PushJobType.PUSH else None,
            now,
            job_type=job.job_type,
        )
    except svc.PushRefused as refused:
        if refused.code != svc.IN_PROGRESS:
            raise _Refused(refused.code) from None
        # The active job is this one.
    if version is None or binding.certificate_id != job.certificate_id:
        # The binding now names another certificate.
        raise _Refused(BINDING_CHANGED)
    definition = deps.devices.get(target.kind)
    if definition is None or target.credential_enc is None:  # checked above
        raise _Refused(svc.KIND_UNKNOWN)
    if deps.vault is None:
        raise _Refused(VAULT_UNAVAILABLE)
    try:
        credential = open_credential(deps.vault, target, secrets)
    except VaultError:
        raise _Refused(VAULT_UNAVAILABLE) from None
    pins = list(target.tls_pins)
    if (
        job.job_type is PushJobType.PUSH
        and definition.management_service == binding.service
        and version.fingerprint_sha256 not in pins
    ):
        # M4-Q16: the management API presents the new certificate once it is bound.
        pins.append(version.fingerprint_sha256)
    spec = TargetSpec(
        kind=target.kind,
        host=target.host,
        port=target.port,
        ip=None if target.ip is None else str(target.ip),
        params=dict(target.params),
        credential=Secret(credential),
        tls_pins=pins,
        auto_pin=auto_pin.allowed(target),
        scope=dict(binding.scope),
        adds_entry=binding.adds_entry,
        shared_store=binding.shared_store,
    )
    deadline = now + JOB_DEADLINE
    if job.job_type is PushJobType.CLEANUP:
        keep = _keep(await _last_success(db, binding.id))
        if not keep:
            spec.credential.wipe()
            raise _Refused(NOTHING_TO_KEEP)
        return CleanupJobMessage(
            job_id=job.id,
            trace_id=job.trace_id,
            issued_at=now,
            deadline=deadline,
            cleanup=CleanupPayload(
                target=spec,
                service=binding.service,
                keep=[k.model_copy() for k in keep],
                also_keep=await others_keep(db, binding),
            ),
        )
    # M5 WP-4m: an address per server instead of the binding's own.
    confirms = [
        ServerConfirm(server=row.server, address=row.confirm)
        for row in (await server_checks(db, [binding.id])).get(binding.id, [])
        if row.confirm
    ]
    confirm = None if confirms else check_address(binding, target, definition)
    if job.job_type is PushJobType.REMOVE:
        factory = definition.factory_objects.get(binding.service)
        objects: list[str] = []
        default: BindingRecord | None
        if factory is not None:
            default = BindingRecord(service=binding.service, object_name=factory)
        else:
            # No factory object (M5 WP-2b, W2b-b): delete the binding's objects when nothing on
            # the device uses them, for some services after what was there before (WP-4c).
            objects = await binding_objects(db, binding.id)
            default = await setting_before(db, definition, binding, objects)
        return RemoveJobMessage(
            job_id=job.id,
            trace_id=job.trace_id,
            issued_at=now,
            deadline=deadline,
            remove=RemovePayload(
                target=spec,
                service=binding.service,
                confirm=confirm,
                confirms=confirms,
                fingerprints=await certificate_fingerprints(db, job.tenant_id, job.certificate_id),
                default=default,
                objects=objects,
                also_keep=await others_keep(db, binding),
                postcheck=_postcheck(definition),
            ),
        )
    material = await _material(db, deps.vault, version, secrets, spec)
    spare = None
    if definition.rollback_by_reupload:
        previous = await _rollback_version(db, target, binding, version)
        if previous is not None:
            spare = await _material(db, deps.vault, previous, secrets, spec)
    return JobMessage(
        job_id=job.id,
        trace_id=job.trace_id,
        issued_at=now,
        deadline=deadline,
        push=PushPayload(
            target=spec,
            service=binding.service,
            # WP-4c: empty on the management service = the target's own address.
            confirm=confirm,
            confirms=confirms,
            material=material,
            postcheck=_postcheck(definition),
            faults=list(faults),
            rollback_material=spare,
            accept_no_rollback=job.accept_no_rollback,
            force=job.force,
            entry_objects=[]
            if binding.adds_entry is None
            else await binding_objects(db, binding.id),
        ),
    )


async def certificate_fingerprints(
    db: AsyncSession, tenant_id: uuid.UUID, certificate_id: uuid.UUID
) -> list[str]:
    """Every version's fingerprint of a certificate (a removal takes them all off, WP-7)."""
    rows = await db.scalars(
        select(CertVersion.fingerprint_sha256)
        .where(CertVersion.tenant_id == tenant_id, CertVersion.certificate_id == certificate_id)
        .order_by(CertVersion.created_at.desc())
        .limit(100)
    )
    return sorted(set(rows))


async def binding_objects(db: AsyncSession, binding_id: uuid.UUID) -> list[str]:
    """The device objects pushes of this binding uploaded (M5 WP-2b): what a removal without
    a factory object deletes when nothing uses it. Newest first, at most 100."""
    results = await db.scalars(
        select(PushJob.result)
        .where(
            PushJob.binding_id == binding_id,
            PushJob.job_type == PushJobType.PUSH,
            PushJob.result.is_not(None),
        )
        .order_by(PushJob.created_at.desc())
        .limit(500)
    )
    names: list[str] = []
    for raw in results:
        uploaded = raw.get("uploaded") if isinstance(raw, dict) else None
        name = uploaded.get("object_name") if isinstance(uploaded, dict) else None
        if isinstance(name, str) and name and name not in names:
            names.append(name)
    return names[:100]


async def setting_before(
    db: AsyncSession, definition: DeviceDefinition, binding: Binding, objects: Sequence[str]
) -> BindingRecord | None:
    """What the binding's place on the device used before the console's certificates (M5 WP-4c
    T-5): the ``previous`` of the newest push that found none of ``objects`` (the names the
    binding's pushes uploaded) there. None when no push tells, or when the kind does not put it
    back (``remove_restores``). A record without an object for a binding whose push added its
    place (``Binding.adds_entry``, WP-4k): there was nothing, so the removal deletes it. One with
    ``EMPTY_DETAIL`` (WP-4n): the setting named no certificate, so the removal empties it.

    A push that created the place itself (``REPLACED_DETAIL``) tells it whatever it found: what
    was used before may have had the same object (M5 WP-4p)."""
    if binding.service not in definition.remove_restores or not objects:
        return None
    adds = binding.adds_entry is not None
    results = await db.scalars(
        select(PushJob.result)
        .where(
            PushJob.tenant_id == binding.tenant_id,
            PushJob.binding_id == binding.id,
            PushJob.job_type == PushJobType.PUSH,
            PushJob.result.is_not(None),
        )
        .order_by(PushJob.created_at.desc())
        .limit(500)
    )
    for raw in results:
        previous = raw.get("previous") if isinstance(raw, dict) else None
        if not isinstance(previous, dict):
            continue
        record = BindingRecord.model_validate(previous)
        name, replaced = record.object_name, record.details.get(REPLACED_DETAIL)
        if adds:
            if not name:
                details = {} if replaced is None else {REPLACED_DETAIL: replaced}
                return BindingRecord(service=binding.service, details=details)
        elif (name or EMPTY_DETAIL in record.details) and (
            name not in objects or replaced is not None
        ):
            return record
    return BindingRecord(service=binding.service) if adds else None


async def store_inventory(
    db: AsyncSession,
    target: Target,
    inventory: InventoryRecord,
    now: datetime,
    read_by: uuid.UUID | None,
) -> None:
    """Keep ``inventory`` as the target's last read (W2b-c), replacing any earlier one."""
    row = await db.get(TargetInventory, target.id, with_for_update=True)
    data = inventory.model_dump(mode="json")
    if row is None:
        db.add(
            TargetInventory(
                target_id=target.id,
                tenant_id=target.tenant_id,
                data=data,
                read_at=now,
                read_by=read_by,
            )
        )
    else:
        row.data, row.read_at, row.read_by = data, now, read_by
    await db.flush()


async def _rollback_version(
    db: AsyncSession, target: Target, binding: Binding, pushing: CertVersion
) -> CertVersion | None:
    """M4-Q15: the version the service is believed to present now, to roll back to on a
    device that keeps one certificate. Found by the fingerprint last measured on the binding,
    among the tenant's versions whose certificate this Site may use (W2-b); the binding's own
    certificate first. The agent uses it only if the device reports exactly that certificate
    before the push."""
    observed = binding.observed_fingerprint
    if observed is None or observed == pushing.fingerprint_sha256:
        return None
    candidates = await db.scalars(
        select(CertVersion)
        .where(
            CertVersion.tenant_id == target.tenant_id,
            CertVersion.fingerprint_sha256 == observed,
        )
        .order_by(
            (CertVersion.certificate_id == binding.certificate_id).desc(),
            CertVersion.created_at.desc(),
        )
        .limit(5)
    )
    for candidate in list(candidates):
        if await svc.certificate_fits_site(db, candidate.certificate_id, target.site_id):
            return candidate
    return None


async def _material(
    db: AsyncSession, vault: Vault, version: CertVersion, secrets: _Secrets, spec: TargetSpec
) -> Material:
    name = await db.scalar(select(Certificate.name).where(Certificate.id == version.certificate_id))
    try:
        key = secrets.keep(
            open_cert_key(
                vault,
                CertKeyRef(tenant_id=version.tenant_id, version_id=version.id),
                version.private_key_enc,
                KeyUse.PUSH,
            )
        )
    except VaultError:
        spec.credential.wipe()
        raise _Refused(VAULT_UNAVAILABLE) from None

    def pem(der: bytes) -> str:
        return (
            x509.load_der_x509_certificate(der)
            .public_bytes(serialization.Encoding.PEM)
            .decode("ascii")
        )

    return Material(
        leaf_pem=pem(version.leaf_der),
        chain_pem=[pem(der) for der in version.chain_der],
        key=Secret(key),
        fingerprint=version.fingerprint_sha256,
        short_name=short_name(name or "cert"),
        not_after=version.not_after,
    )


def _postcheck(definition: DeviceDefinition) -> PostcheckPlan:
    return PostcheckPlan(
        first_wait=definition.postcheck_first_wait,
        intervals=list(definition.postcheck_intervals),
    )


# --- storing the result ---------------------------------------------------------------------


def _leaf(record: CheckRecord | None) -> str | None:
    if record is None or not record.attempts:
        return None
    return next((a.leaf for a in record.attempts[-1].addresses if a.leaf is not None), None)


def device_values(record: BindingRecord) -> dict[str, str | None]:
    """The certificate a service uses, as the device told (WP-4t, T-14): its object, and the
    values this kind of device reports. The names must not hold a word the audit masks, such as
    "key" (``app.audit.log``)."""
    values: dict[str, str | None] = {"object": record.object_name}
    told = {
        "sha256": record.fingerprint,
        "serial": record.details.get(SERIAL_DETAIL),
        "sha1": record.details.get(SHA1_DETAIL),
        "spki_sha256": record.details.get(PUBLIC_KEY_DETAIL),
    }
    return values | {name: value for name, value in told.items() if value is not None}


async def finish_job(
    db: AsyncSession,
    job: PushJob,
    *,
    now: datetime,
    outcome: Outcome,
    code: str | None,
    result: ResultMessage | None,
    trace_id: str | None,
    devices: DeviceRegistry,
    pins_sent: Sequence[str] = (),
) -> None:
    """Close ``job`` (locked by the caller): outcome, steps, binding, pins, lock, retry,
    audit. ``pins_sent``: the management certificates the agent was told to trust. The caller
    commits."""
    job.status = PushStatus.DONE
    job.outcome = outcome
    job.code = None if code is None else code[:CODE_MAX]
    job.finished_at = now
    if result is not None:
        job.result = result.model_dump(mode="json")
        job.pre_fingerprint = _leaf(result.precheck)
        job.post_fingerprint = _leaf(result.rollback_check) or _leaf(result.postcheck)
        for seq, step in enumerate(result.steps, start=1):
            db.add(
                PushJobStep(
                    job_id=job.id,
                    seq=seq,
                    step=step.step.value,
                    started_at=step.started_at,
                    finished_at=step.finished_at,
                    ok=step.ok,
                    code=None if step.code is None else step.code[:CODE_MAX],
                    detail=None if step.detail is None else step.detail[:DETAIL_MAX],
                )
            )
    target = await db.get(Target, job.target_id, with_for_update=True)
    binding = await db.get(Binding, job.binding_id, with_for_update=True)
    if binding is not None and binding.target_id != job.target_id:
        binding = None
    if result is not None and result.repinned is not None and target is not None:
        # WP-4t (T-8), before what the job itself did to the pins below.
        await auto_pin.apply(
            db,
            target,
            result.repinned,
            pins_sent,
            now=now,
            trace_id=trace_id or job.trace_id,
            trigger=job.job_type.value,
            job_id=job.id,
        )
    pins_change: dict[str, list[str]] | None = None
    if job.job_type is PushJobType.PUSH:
        await _update_binding(binding, job, outcome, now)
        pins_change = await _update_pins(db, devices, target, job, outcome)
        if outcome is Outcome.ROLLBACK_FAILED and target is not None:
            target.locked_at = now
            target.lock_code = Outcome.ROLLBACK_FAILED.value
            target.lock_job_id = job.id
        if outcome is Outcome.FAILED_UNCHANGED and code in RETRY_CODES and job.attempt == 1:
            minutes = (await load_settings(db)).push_retry_minutes
            job.next_retry_at = now + timedelta(minutes=minutes)
    removed = job.job_type is PushJobType.REMOVE and outcome in REMOVED
    if result is not None and result.inventory is not None and target is not None:
        # W2b-b: what a removal read before deleting (who still uses the certificate). WP-4p:
        # what a push or removal read after it changed which places the device has.
        await store_inventory(db, target, result.inventory, now, None)
    if job.job_type is PushJobType.REMOVE:
        pins_change = await _unpin_removed(db, devices, target, job, outcome)
        if removed and binding is not None:
            await _delete_removed_binding(db, binding, job, trace_id)
        elif binding is not None and binding.certificate_id == job.certificate_id:
            _observe(binding, job.post_fingerprint, now)
    if (
        result is not None
        and result.servers
        and not removed
        and binding is not None
        and binding.certificate_id == job.certificate_id
    ):
        await _observe_servers(db, binding, result.servers, now)
    succeeded = (
        outcome in SUCCESSFUL
        if job.job_type is PushJobType.PUSH
        else removed or outcome is Outcome.SUCCESS
    )
    details: dict[str, Any] = {
        "outcome": outcome.value,
        "target": job.target_name,
        "target_id": str(job.target_id),
        "service": job.service,
        "scope": job.scope,
        "binding_id": str(job.binding_id),
        "certificate_id": str(job.certificate_id),
        "version_id": str(job.version_id),
        "trigger": job.trigger.value,
        "attempt": job.attempt,
        "pre_fingerprint": job.pre_fingerprint,
        "post_fingerprint": job.post_fingerprint,
    }
    if job.job_type is PushJobType.REMOVE:
        details["job_type"] = job.job_type.value
        details["binding_deleted"] = removed
    if result is not None:
        if result.warnings:
            details["warnings"] = list(result.warnings)
        if result.faults:
            details["faults"] = [f.value for f in result.faults]
        if result.deleted:
            details["deleted"] = list(result.deleted)
        if result.servers:
            # M5 WP-4m: what each server's last check said.
            details["servers"] = [
                {"server": s.server, "result": "gone" if s.gone else _verdict(s)}
                for s in result.servers
            ]
    if job.next_retry_at is not None:
        details["next_retry_at"] = job.next_retry_at.isoformat()
    if outcome is Outcome.ROLLBACK_FAILED:
        details["target_locked"] = True
    if job.accept_no_rollback:
        details["accept_no_rollback"] = True
    if job.force:
        details["force"] = True
    if result is not None and job.job_type is not PushJobType.CLEANUP:
        # WP-4t (T-14): what the device itself said the service uses.
        if result.previous is not None:
            details["device_before"] = device_values(result.previous)
        if result.current is not None:
            details["device_after"] = device_values(result.current)
    if pins_change is not None:
        details["tls_pins"] = pins_change
    await append(
        db,
        AuditEntry(
            action=AUDIT_CLEANUP if job.job_type is PushJobType.CLEANUP else AUDIT_PUSH,
            result=AuditResult.SUCCESS if succeeded else AuditResult.FAILURE,
            actor_label=SYSTEM_ACTOR,
            trace_id=trace_id or job.trace_id,
            tenant_id=job.tenant_id,
            site_id=job.site_id,
            object_type=OBJECT_TYPE,
            object_id=str(job.id),
            reason=None if succeeded else (job.code or outcome.value),
            details=details,
        ),
    )


async def _update_pins(
    db: AsyncSession,
    devices: DeviceRegistry,
    target: Target | None,
    job: PushJob,
    outcome: Outcome,
) -> dict[str, list[str]] | None:
    """M4-Q16: after a push to the management service, pin what the API now presents.

    Success: the new certificate only. Rolled back, refused or failed without a change: the
    old pins stay. Outcomes after which the device may present either (rollback failed, not
    rolled back, unconfirmed): both, so a person can still reach it. Returns the change for
    the audit record, or None."""
    if target is None or target.id != job.target_id:
        return None
    definition = devices.get(job.target_kind)
    if definition is None or definition.management_service != job.service:
        return None
    version = (
        await db.execute(
            select(
                CertVersion.fingerprint_sha256,
                CertVersion.subject_dn,
                CertVersion.issuer_dn,
                CertVersion.not_after,
            ).where(CertVersion.id == job.version_id, CertVersion.tenant_id == job.tenant_id)
        )
    ).first()
    if version is None:
        return None
    new = version.fingerprint_sha256
    old = list(target.tls_pins)
    if outcome in SUCCESSFUL:
        pins = [new]
        # The device at this address presented a pinned certificate, now it has ours (WP-4t).
        target.tls_pins_hold = False
    elif outcome in PINS_BOTH and new not in old:
        # The newest pins are kept when the list is full.
        pins = [*old, new][-PINS_MAX:]
    else:
        return None
    # What the pins are (M5 WP-2c): the pushed version's names, from the job's own tenant.
    info = pin_info.kept(target.tls_pin_info, pins)
    if new in pins:
        info[new] = pin_info.entry(
            version.subject_dn, version.issuer_dn, version.not_after, pin_info.SOURCE_PUSH
        )
    if info != target.tls_pin_info:
        target.tls_pin_info = info
    if pins == old:
        return None
    target.tls_pins = pins
    return {"old": old, "new": pins}


async def _update_binding(
    binding: Binding | None, job: PushJob, outcome: Outcome, now: datetime
) -> None:
    if binding is None or binding.certificate_id != job.certificate_id:
        return
    measured: str | None = None
    if outcome in IN_PLACE:
        binding.current_version_id = job.version_id
        measured = job.post_fingerprint or job.pre_fingerprint
    elif outcome is Outcome.WRITTEN_UNCONFIRMED:
        # Written and reloaded: nothing to measure (no SSL Check address), or a forced push whose
        # SSL Check saw another certificate (WP-4t).
        binding.current_version_id = job.version_id
        measured = job.post_fingerprint
    elif job.post_fingerprint is not None:
        measured = job.post_fingerprint
    _observe(binding, measured, now)


def _observe(binding: Binding | BindingCheck, measured: str | None, now: datetime) -> None:
    if measured is not None:
        binding.observed_fingerprint = measured
        binding.observed_at = now
        # The job measured it: also the binding's last SSL Check (WP-4c).
        binding.check_result = CHECK_OK
        binding.checked_at = now


def _last_check(check: ServerCheck) -> CheckRecord | None:
    return check.rollback_check or check.postcheck or check.precheck


def _verdict(check: ServerCheck) -> str | None:
    record = _last_check(check)
    return None if record is None else record.verdict.value


async def _observe_servers(
    db: AsyncSession, binding: Binding, checks: Sequence[ServerCheck], now: datetime
) -> None:
    """What the job last saw at each server's address (M5 WP-4m). A server that did not answer
    is stored too: its previous state would say it presents what it did before the push."""
    rows = {r.server: r for r in (await server_checks(db, [binding.id])).get(binding.id, [])}
    for check in checks:
        row = rows.get(check.server)
        record = _last_check(check)
        if row is None or check.gone or record is None or row.confirm != check.address:
            continue
        measured = _leaf(record)
        _observe(row, measured, now)
        if measured is None:
            last = record.attempts[-1]
            failed = next((a.result for a in last.addresses if a.result != CHECK_OK), None)
            code = failed or last.error or "probe_no_certificate"
            row.check_result, row.checked_at = code[:CHECK_RESULT_MAX], now


async def _unpin_removed(
    db: AsyncSession,
    devices: DeviceRegistry,
    target: Target | None,
    job: PushJob,
    outcome: Outcome,
) -> dict[str, list[str]] | None:
    """WP-7 (R-d): after the certificate came off the management service, its fingerprints are
    no longer pinned: the agent reported the device's own certificate, pinned by now. When it
    could not see that one, the old pin stays, so the target still counts as pinned and its next
    job finds the new certificate (M5 WP-4t T-8, in place of W4-d)."""
    if outcome is not Outcome.SUCCESS or target is None or target.id != job.target_id:
        return None
    definition = devices.get(job.target_kind)
    if definition is None or definition.management_service != job.service:
        return None
    gone = set(await certificate_fingerprints(db, job.tenant_id, job.certificate_id))
    old = list(target.tls_pins)
    pins = [pin for pin in old if pin not in gone]
    if pins == old or (not pins and auto_pin.allowed(target)):
        return None
    target.tls_pins = pins
    target.tls_pin_info = pin_info.kept(target.tls_pin_info, pins)
    return {"old": old, "new": pins}


async def _delete_removed_binding(
    db: AsyncSession, binding: Binding, job: PushJob, trace_id: str | None
) -> None:
    """R-b: the binding is deleted once its certificate is off the device; R-f: audited as
    ``binding.delete`` with ``remove_from_device`` (system actor, same transaction)."""
    await append(
        db,
        AuditEntry(
            action=AUDIT_BINDING_DELETE,
            result=AuditResult.SUCCESS,
            actor_label=SYSTEM_ACTOR,
            trace_id=trace_id or job.trace_id,
            tenant_id=job.tenant_id,
            site_id=job.site_id,
            object_type="binding",
            object_id=str(binding.id),
            details={
                "target": job.target_name,
                "service": binding.service,
                "scope": binding.scope,
                "certificate_id": str(binding.certificate_id),
                "remove_from_device": True,
                "job_id": str(job.id),
            },
        ),
    )
    await db.delete(binding)


# --- the job --------------------------------------------------------------------------------


async def run_push(
    deps: PushDeps, payload: dict[str, Any], *, faults: Sequence[Fault] = ()
) -> dict[str, Any]:
    """Job entry point. Never raises for the push's own failures: they are stored in the job
    (and audited)."""
    try:
        req = PushRequest.model_validate(payload)
    except ValueError:
        logger.warning("push job with an invalid payload ignored")
        return {"status": "invalid"}

    secrets = _Secrets()
    message: AnyJob | None = None
    async with deps.sessionmaker() as db:
        job = await db.get(PushJob, req.id, with_for_update=True)
        if job is None or job.status is not PushStatus.QUEUED:
            return {"status": "skipped"}
        job.status = PushStatus.RUNNING
        job.started_at = deps.clock()
        # Pushes and removals change what a service uses; a cleanup never does.
        changes_device = job.job_type is not PushJobType.CLEANUP
        try:
            message = await _message(db, deps, job, faults, secrets)
        except _Refused as refused:
            await finish_job(
                db,
                job,
                now=deps.clock(),
                outcome=Outcome.REJECTED,
                code=refused.code,
                result=None,
                trace_id=req.trace_id,
                devices=deps.devices,
            )
            await db.commit()
            return {"status": "done", "outcome": Outcome.REJECTED.value}
        finally:
            secrets.wipe()
        await db.commit()

    result: ResultMessage | None = None
    try:
        result = await deps.channel.submit(message)
    except Exception as exc:
        logger.error("push job %s: channel failed: %s", req.id, type(exc).__name__)
    finally:
        message.wipe()

    if result is not None:
        outcome, code = result.outcome, result.code
    else:
        # The agent may have changed the device: a person has to look (cleanup never changes
        # what a service uses).
        outcome = Outcome.UNCONFIRMED if changes_device else Outcome.FAILED_UNCHANGED
        code = CHANNEL_ERROR
    async with deps.sessionmaker() as db:
        job = await db.get(PushJob, req.id, with_for_update=True)
        if job is None:
            return {"status": "skipped"}
        if job.status is not PushStatus.RUNNING:
            # Marked lost by the sweep meanwhile: keep that record, store the real outcome too.
            logger.warning("push job %s finished after it was marked lost", req.id)
            await db.execute(delete(PushJobStep).where(PushJobStep.job_id == job.id))
        await finish_job(
            db,
            job,
            now=deps.clock(),
            outcome=outcome,
            code=code,
            result=result,
            trace_id=req.trace_id,
            devices=deps.devices,
            pins_sent=auto_pin.pins_of(message),
        )
        await db.commit()
    return {"status": "done", "outcome": outcome.value}
