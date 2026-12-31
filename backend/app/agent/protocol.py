"""Work protocol v1 between the console and a crx-agent (M4 WP-1).

The console sends a ``JobMessage``; the agent answers with a ``ResultMessage``. Both are JSON,
whatever carries them: in mode A the local channel inside the worker (``app.agent.channel``),
from M5 a WebSocket with HTTPS polling as fallback. Nothing here depends on sharing memory or a
machine with the console.

- Unknown fields are refused (``extra="forbid"``), and so are unknown versions and job types.
- Validation errors never contain the input (``hide_input_in_errors``): it may hold a secret.
- Job types: ``push`` (``JobMessage``), ``cleanup`` (``CleanupJobMessage``, delayed cleanup
  of old objects, M4-Q09, added in WP-2b) and ``remove`` (``RemoveJobMessage``, take the
  certificate off a service when its binding is deleted, WP-7; in M5 WP-2b also "delete the
  certificate when nothing uses it" for services with no factory object) and ``discover``
  (``DiscoverJobMessage``, read the device's scope options and certificate objects, M5 WP-2b).
  M5 may add others, for example inspections run by a customer's agent (M4-Q04); an agent
  refuses a type it does not know or its policy does not allow.
- The result carries no secret: fingerprints, object names, step codes and short public
  details only.
"""

import ipaddress
import uuid
from collections.abc import Sequence
from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal, Self

from pydantic import (
    AwareDatetime,
    BaseModel,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)

from app.agent.secrets import Secret
from app.connectors.base import EMPTY_DETAIL
from app.probe.target import TargetError, parse_target

PROTOCOL_VERSION: Literal[1] = 1

ParamValue = str | int | bool
ScopeKey = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,31}$")]
ScopeValue = Annotated[str, Field(max_length=64)] | int | bool
Fingerprint = Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
ShortText = Annotated[str, Field(max_length=200)]
# Default wait before the first check after a push, then between checks (W1-f): six checks
# over about 2 minutes 20 seconds.
DEFAULT_FIRST_WAIT = 5.0
DEFAULT_INTERVALS = (5.0, 10.0, 20.0, 40.0, 60.0)


class _Message(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True, hide_input_in_errors=True)


class JobType(StrEnum):
    PUSH = "push"
    CLEANUP = "cleanup"
    # Take the certificate off a service: bind the device's factory default again (WP-7).
    REMOVE = "remove"
    # Read what the device offers for bindings with a scope (M5 WP-2b): read-only.
    DISCOVER = "discover"


class Fault(StrEnum):
    """Fault injection (W1-e), honoured only when the agent's policy allows it.

    ``postcheck_mismatch``: treat the check after the push as "not the new certificate", so the
    rollback really runs and its check proves the old certificate is back.
    ``skip_rollback``: do not call the Connector's rollback, so the "rollback failed" path
    (alert and lock) is exercised on a real device.
    """

    POSTCHECK_MISMATCH = "postcheck_mismatch"
    SKIP_ROLLBACK = "skip_rollback"


class TargetSpec(_Message):
    kind: Annotated[str, Field(pattern=r"^[a-z0-9_-]{1,32}$")]
    # Management host name or address.
    host: Annotated[str, Field(min_length=1, max_length=253)]
    port: Annotated[int, Field(ge=1, le=65535)]
    # Registered management address; when set, the agent connects to it and nothing else.
    ip: str | None = None
    params: Annotated[dict[str, ParamValue], Field(max_length=32)] = Field(default_factory=dict)
    credential: Secret
    # Leaf fingerprints the management API may present (v5 pinning, M4-Q16). During a push to
    # the management service the console adds the new certificate's fingerprint (WP-5a).
    tls_pins: Annotated[list[Fingerprint], Field(max_length=11)] = Field(default_factory=list)
    # M5 WP-4t (T-8, decided 2026-12-31): when the management API presents a certificate that is
    # not pinned, trust it for this job, before the credential is sent, and report it
    # (``ResultMessage.repinned``). Never without a pin (T-9). Messages without it still parse.
    auto_pin: bool = False
    # The binding's scope (M5 WP-1, W1-a): which of several same services of the device the job
    # is for, for example a FortiGate VDOM. Public values; empty when the service has none.
    # Added in M5 WP-1: messages without it still parse.
    scope: Annotated[dict[str, ScopeValue], Field(max_length=8)] = Field(default_factory=dict)
    # M5 WP-4k: the push adds the entry the scope names, and a rollback or removal deletes it
    # (``TargetInfo.adds_entry``: the scope's key that numbers the entries). Messages without it
    # still parse.
    adds_entry: ScopeKey | None = None
    # M5 WP-4p: keep the certificate where the whole device can use it
    # (``TargetInfo.shared_store``). Messages without it still parse.
    shared_store: bool = False

    @model_validator(mode="after")
    def _adds_entry(self) -> Self:
        if self.adds_entry is not None and self.adds_entry not in self.scope:
            raise ValueError("adds_entry must be a key of the scope")
        return self

    @field_validator("ip")
    @classmethod
    def _ip(cls, value: str | None) -> str | None:
        return None if value is None else str(ipaddress.ip_address(value))


class Material(_Message):
    leaf_pem: Annotated[str, Field(max_length=64 * 1024)]
    chain_pem: Annotated[list[Annotated[str, Field(max_length=64 * 1024)]], Field(max_length=10)]
    # PKCS#8 DER.
    key: Secret
    fingerprint: Fingerprint
    short_name: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$")]
    not_after: AwareDatetime


class PostcheckPlan(_Message):
    first_wait: Annotated[float, Field(ge=0, le=600)] = DEFAULT_FIRST_WAIT
    intervals: Annotated[list[Annotated[float, Field(ge=0, le=600)]], Field(max_length=20)] = Field(
        default_factory=lambda: list(DEFAULT_INTERVALS)
    )

    @property
    def attempts(self) -> int:
        return 1 + len(self.intervals)


class ServerConfirm(_Message):
    """The confirmation address of one user of the binding's scope (FortiADC: one of the virtual
    servers that share the certificate), named as the device's read names it in ``used_by``."""

    server: Annotated[str, Field(min_length=1, max_length=200)]
    address: str

    @field_validator("address")
    @classmethod
    def _address(cls, value: str) -> str:
        try:
            parse_target(value)
        except TargetError:
            raise ValueError("invalid confirmation address") from None
        return value


# Same limit as ``app.connectors.base.USED_BY_MAX``.
SERVERS_MAX = 100
ServerConfirms = Annotated[list[ServerConfirm], Field(max_length=SERVERS_MAX)]


def _one_kind_of_confirm(confirm: str | None, servers: Sequence[ServerConfirm]) -> None:
    if confirm is not None and servers:
        raise ValueError("either one confirmation address or one per server")
    if len({s.server for s in servers}) != len(servers):
        raise ValueError("a server is named twice")


class PushPayload(_Message):
    target: TargetSpec
    service: Annotated[str, Field(pattern=r"^[a-z0-9_-]{1,32}$")]
    # Confirmation address (``host:port``, ``host@ip:port`` ...); Linux targets may have none.
    confirm: str | None = None
    # M5 WP-4m, instead of ``confirm``: each user of the scope has its own address, and the
    # result has a ``ServerCheck`` for each. Messages without it still parse.
    confirms: ServerConfirms = Field(default_factory=list)
    material: Material
    postcheck: PostcheckPlan = Field(default_factory=PostcheckPlan)
    faults: Annotated[list[Fault], Field(max_length=2)] = Field(default_factory=list)
    # Devices that cannot bind an older object again (Proxmox VE, M4-Q15): the version the
    # service is believed to use now, re-uploaded to roll back. Used only when the device
    # reports exactly this certificate before the push.
    rollback_material: Material | None = None
    # Push even when no rollback would be possible (the person ticked it; audited).
    accept_no_rollback: bool = False
    # M5 WP-4t: the SSL Check is made and reported, but neither stops nor rolls back the push; the
    # certificate values read back from the device decide (T-1..T-7, T-15). Not for the management
    # service. Messages without it still parse.
    force: bool = False
    # M5 WP-4k (K-3), with ``target.adds_entry``: the names of the objects earlier pushes of the
    # binding uploaded. An entry there that uses anything else is not the binding's.
    entry_objects: Annotated[list[ShortText], Field(max_length=100)] = Field(default_factory=list)

    @field_validator("confirm")
    @classmethod
    def _confirm(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                parse_target(value)
            except TargetError:
                raise ValueError("invalid confirmation address") from None
        return value

    @model_validator(mode="after")
    def _confirms(self) -> Self:
        _one_kind_of_confirm(self.confirm, self.confirms)
        return self


class Envelope(BaseModel):
    """What the agent reads first, to answer even a message it cannot accept."""

    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)

    protocol_version: int
    job_id: uuid.UUID
    job_type: str


class JobMessage(_Message):
    protocol_version: Literal[1] = PROTOCOL_VERSION
    job_id: uuid.UUID
    trace_id: Annotated[str, Field(max_length=64)] | None = None
    job_type: Literal[JobType.PUSH] = JobType.PUSH
    issued_at: AwareDatetime
    deadline: AwareDatetime
    push: PushPayload

    def wipe(self) -> None:
        """Overwrite the secrets this message holds (the job is over)."""
        self.push.target.credential.wipe()
        self.push.material.key.wipe()
        if self.push.rollback_material is not None:
            self.push.rollback_material.key.wipe()


# --- result ---------------------------------------------------------------------------------


class Outcome(StrEnum):
    """02 section 2.2, plus the cases WP-1 added (W1-a) and the Linux case of M4-Q01."""

    ALREADY_CURRENT = "already_current"
    SUCCESS = "success"
    # Not reachable before the push, the new certificate after it.
    SUCCESS_UNVERIFIED_BEFORE = "success_unverified_before"
    # Several servers share the certificate (M5 WP-4m): confirmed on some, not on others. The
    # new certificate stays and a person looks at the others (decided 2026-12-26).
    PARTLY_CONFIRMED = "partly_confirmed"
    ROLLED_BACK = "rolled_back"
    ROLLBACK_FAILED = "rollback_failed"
    # Not reachable before or after: no rollback, needs a person.
    UNCONFIRMED = "unconfirmed"
    # Upload or bind failed and the binding read back unchanged.
    FAILED_UNCHANGED = "failed_unchanged"
    # Not reachable before, the old certificate after: no rollback (W1-a 1).
    FAILED_NOT_ROLLED_BACK = "failed_not_rolled_back"
    # No confirmation address (Linux): written and reloaded, not checked.
    WRITTEN_UNCONFIRMED = "written_unconfirmed"
    # Refused by the agent before touching the device.
    REJECTED = "rejected"


class Step(StrEnum):
    POLICY = "policy"
    PRECHECK = "precheck"
    READ_BINDING = "read_binding"
    UPLOAD = "upload"
    BIND = "bind"
    COMMIT = "commit"
    VERIFY_BINDING = "verify_binding"
    POSTCHECK = "postcheck"
    ROLLBACK = "rollback"
    ROLLBACK_CHECK = "rollback_check"
    CLEANUP = "cleanup"
    # Remove jobs: bind the factory default object (WP-7).
    REMOVE = "remove"
    # Discover jobs, and remove jobs that delete an unused certificate (M5 WP-2b).
    INVENTORY = "inventory"


class Verdict(StrEnum):
    MATCH = "match"
    MISMATCH = "mismatch"
    UNREACHABLE = "unreachable"


class StepRecord(_Message):
    step: Step
    started_at: datetime
    finished_at: datetime
    ok: bool
    code: str | None = None
    detail: ShortText | None = None


class AddressCheck(_Message):
    ip: str
    # The probe's result code (``ok``, ``egress_unreachable``, ``probe_handshake_failed`` ...).
    result: str
    leaf: Fingerprint | None = None
    # Every certificate sent, in the order sent.
    chain: list[Fingerprint] = Field(default_factory=list)


class CheckAttempt(_Message):
    at: datetime
    verdict: Verdict
    addresses: list[AddressCheck] = Field(default_factory=list)
    error: str | None = None


class CheckRecord(_Message):
    # The fingerprints that count as a match (new version, or the old ones after a rollback).
    expected: list[Fingerprint]
    verdict: Verdict
    # Remove jobs (WP-7): the fingerprints that must no longer be served; a match is then
    # "answered, and none of these" (``expected`` is empty).
    absent: list[Fingerprint] = Field(default_factory=list)
    attempts: list[CheckAttempt]


class ServerCheck(_Message):
    """What the checks of one ``ServerConfirm`` saw (M5 WP-4m)."""

    server: ShortText
    address: str
    precheck: CheckRecord | None = None
    postcheck: CheckRecord | None = None
    rollback_check: CheckRecord | None = None
    # The server no longer uses the binding's scope: only its precheck was made.
    gone: bool = False


class BindingRecord(_Message):
    service: str
    object_name: ShortText | None = None
    fingerprint: Fingerprint | None = None
    details: dict[str, ShortText] = Field(default_factory=dict)


class PinRecord(_Message):
    """A management certificate the agent trusted by itself (``TargetSpec.auto_pin``). Public
    information; the names are missing when the certificate could not be parsed."""

    fingerprint: Fingerprint
    subject: Annotated[str, Field(max_length=1024)] | None = None
    issuer: Annotated[str, Field(max_length=1024)] | None = None
    not_after: datetime | None = None


# M5 WP-3c: at most 4 objects for each of 100 other bindings of the target.
ALSO_KEEP_MAX = 400

ServiceName = Annotated[str, Field(pattern=r"^[a-z0-9_-]{1,32}$")]
# Same limits as ``app.connectors.base.INVENTORY_MAX`` / ``USED_BY_MAX`` / ``SEGMENTS_MAX``.
INVENTORY_MAX = 500
USED_BY_MAX = 100
DetailText = Annotated[str, Field(max_length=8000)]


class ScopeOptionRecord(_Message):
    """One scope a binding may take, as the device reported it (M5 WP-2b)."""

    scope: Annotated[dict[ScopeKey, ScopeValue], Field(min_length=1, max_length=8)]
    details: Annotated[dict[ScopeKey, DetailText], Field(max_length=8)] = Field(
        default_factory=dict
    )
    used_by: Annotated[list[ShortText], Field(max_length=USED_BY_MAX)] = Field(default_factory=list)
    unsupported: Annotated[str, Field(pattern=r"^[a-z0-9_]{1,32}$")] | None = None


class InventoryObjectRecord(_Message):
    name: Annotated[str, Field(min_length=1, max_length=200)]
    managed: bool
    references: Annotated[int, Field(ge=0)] | None = None
    used_by: Annotated[list[ShortText], Field(max_length=USED_BY_MAX)] = Field(default_factory=list)


class InventoryRecord(_Message):
    """What the device offers (``Connector.inventory``): public names only."""

    scopes: Annotated[
        dict[ServiceName, Annotated[list[ScopeOptionRecord], Field(max_length=INVENTORY_MAX)]],
        Field(max_length=16),
    ] = Field(default_factory=dict)
    objects: Annotated[list[InventoryObjectRecord], Field(max_length=INVENTORY_MAX)] = Field(
        default_factory=list
    )
    truncated: bool = False


class ResultMessage(_Message):
    protocol_version: Literal[1] = PROTOCOL_VERSION
    job_id: uuid.UUID
    outcome: Outcome
    # Why (rejected, failed, rollback failed ...): a fixed code, never a device's text.
    code: str | None = None
    started_at: datetime
    finished_at: datetime
    precheck: CheckRecord | None = None
    # What the service used before the push (rollback target).
    previous: BindingRecord | None = None
    # The object this push uploaded (cleanup needs it).
    uploaded: BindingRecord | None = None
    # Push jobs (M5 WP-4t, T-14): what the service uses after the push or its rollback, read from
    # the device. None when nothing was changed or the read failed.
    current: BindingRecord | None = None
    # The management certificate this job trusted by itself; the console pins it (T-8).
    repinned: PinRecord | None = None
    postcheck: CheckRecord | None = None
    rollback_check: CheckRecord | None = None
    # M5 WP-4m, jobs with ``confirms``: each server's checks. The three records above then hold
    # the last attempt on all of them together.
    servers: Annotated[list[ServerCheck], Field(max_length=SERVERS_MAX)] = Field(
        default_factory=list
    )
    steps: list[StepRecord] = Field(default_factory=list)
    # For example ``chain_incomplete`` (W1-c).
    warnings: list[str] = Field(default_factory=list)
    faults: list[Fault] = Field(default_factory=list)
    # Cleanup jobs: the names of the objects deleted.
    deleted: Annotated[list[ShortText], Field(max_length=100)] = Field(default_factory=list)
    # Discover jobs, and remove jobs that delete an unused certificate (M5 WP-2b): what the
    # device reported (before anything was deleted).
    inventory: InventoryRecord | None = None


# --- cleanup (M4-Q09, WP-2b) ------------------------------------------------------------------


class CleanupPayload(_Message):
    """Delete the service's old objects, keeping ``keep`` (the current and the previous
    version's objects). The agent first checks that the service still uses one of them."""

    target: TargetSpec
    service: Annotated[str, Field(pattern=r"^[a-z0-9_-]{1,32}$")]
    keep: Annotated[list[BindingRecord], Field(min_length=1, max_length=4)]
    # M5 WP-3c (C-1): the objects the target's other bindings keep (their current and previous
    # ones). Never deleted; not part of the "service still uses one of them" check.
    also_keep: Annotated[list[BindingRecord], Field(max_length=ALSO_KEEP_MAX)] = Field(
        default_factory=list
    )


class CleanupJobMessage(_Message):
    protocol_version: Literal[1] = PROTOCOL_VERSION
    job_id: uuid.UUID
    trace_id: Annotated[str, Field(max_length=64)] | None = None
    job_type: Literal[JobType.CLEANUP] = JobType.CLEANUP
    issued_at: AwareDatetime
    deadline: AwareDatetime
    cleanup: CleanupPayload

    def wipe(self) -> None:
        self.cleanup.target.credential.wipe()


# --- remove (WP-7, approved with AUTH-WP-7 on 2026-12-09) -----------------------------------


class RemovePayload(_Message):
    """Take the certificate off ``service``: bind ``default`` (the device's factory default
    object for the service) through the Connector's ``rollback``, check that the service no
    longer serves any of ``fingerprints``, then let the Connector delete its old objects
    (``cleanup`` keeping ``default``).

    The agent refuses when the device shows a certificate that is not one of
    ``fingerprints`` (someone else's): it only removes what the console pushed.

    Without ``default`` (services with no factory object, M5 WP-2b, W2b-b): nothing is bound.
    The agent checks that the service no longer uses the certificate and that nothing on the
    device uses ``objects`` (the binding's objects, read with ``Connector.inventory``), then
    lets the Connector delete its unused objects (``cleanup`` keeping nothing). Refused before
    any change when either is not so.

    With both ``default`` and ``objects`` (M5 WP-4c): ``default`` is what the service used
    before the console's push. It is bound again only while the service uses one of
    ``objects``; when someone gave the service another certificate since, the job goes on as
    without ``default``. A ``default`` without a name (M5 WP-4k, ``target.adds_entry``): there
    was nothing before, so the Connector's ``rollback`` deletes the entry the push added; with
    ``EMPTY_DETAIL`` (M5 WP-4n) the setting was there without a certificate, so ``rollback``
    empties it."""

    target: TargetSpec
    service: Annotated[str, Field(pattern=r"^[a-z0-9_-]{1,32}$")]
    confirm: str | None = None
    # As ``PushPayload.confirms`` (M5 WP-4m).
    confirms: ServerConfirms = Field(default_factory=list)
    # Every version of the binding's certificate.
    fingerprints: Annotated[list[Fingerprint], Field(min_length=1, max_length=100)]
    default: BindingRecord | None = None
    # Services with no factory object: the names of the objects pushes of this binding uploaded.
    objects: Annotated[list[ShortText], Field(max_length=100)] = Field(default_factory=list)
    # M5 WP-3c (C-1): the objects the target's other bindings keep. Never deleted; with no
    # ``default``, they are not this binding's to delete even when it uploaded them too.
    also_keep: Annotated[list[BindingRecord], Field(max_length=ALSO_KEEP_MAX)] = Field(
        default_factory=list
    )
    postcheck: PostcheckPlan = Field(default_factory=PostcheckPlan)

    @field_validator("confirm")
    @classmethod
    def _confirm(cls, value: str | None) -> str | None:
        if value is not None:
            try:
                parse_target(value)
            except TargetError:
                raise ValueError("invalid confirmation address") from None
        return value

    @model_validator(mode="after")
    def _default(self) -> Self:
        if self.default is None or self.default.object_name:
            return self
        nothing = self.target.adds_entry is not None or EMPTY_DETAIL in self.default.details
        if not nothing or not self.objects:
            raise ValueError("the default object needs a name")
        return self

    @model_validator(mode="after")
    def _confirms(self) -> Self:
        _one_kind_of_confirm(self.confirm, self.confirms)
        return self


class RemoveJobMessage(_Message):
    protocol_version: Literal[1] = PROTOCOL_VERSION
    job_id: uuid.UUID
    trace_id: Annotated[str, Field(max_length=64)] | None = None
    job_type: Literal[JobType.REMOVE] = JobType.REMOVE
    issued_at: AwareDatetime
    deadline: AwareDatetime
    remove: RemovePayload

    def wipe(self) -> None:
        self.remove.target.credential.wipe()


# --- discover (M5 WP-2b, approved 2026-12-18) -----------------------------------------------


class DiscoverPayload(_Message):
    """Read what the device offers for bindings with a scope (``Connector.inventory``).
    Read-only: nothing on the device changes."""

    target: TargetSpec


class DiscoverJobMessage(_Message):
    protocol_version: Literal[1] = PROTOCOL_VERSION
    job_id: uuid.UUID
    trace_id: Annotated[str, Field(max_length=64)] | None = None
    job_type: Literal[JobType.DISCOVER] = JobType.DISCOVER
    issued_at: AwareDatetime
    deadline: AwareDatetime
    discover: DiscoverPayload

    def wipe(self) -> None:
        self.discover.target.credential.wipe()


AnyJob = JobMessage | CleanupJobMessage | RemoveJobMessage | DiscoverJobMessage
