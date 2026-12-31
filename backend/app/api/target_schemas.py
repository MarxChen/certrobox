"""Request / response models for push targets and bindings (M4 WP-2a).

Credentials are write-only: no response model has a field that could carry one.
"""

import uuid
from datetime import datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, BeforeValidator, ConfigDict, Field, StringConstraints

from app.agent.protocol import SERVERS_MAX
from app.models.target import (
    CONFIRM_MAX,
    HOST_MAX,
    KIND_MAX,
    NAME_MAX,
    PINS_MAX,
    SERVER_MAX,
    SERVICE_MAX,
)

TargetName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=NAME_MAX)
]
Kind = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{1,32}$", max_length=KIND_MAX)]
Service = Annotated[str, StringConstraints(pattern=r"^[a-z0-9_-]{1,32}$", max_length=SERVICE_MAX)]
Host = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=HOST_MAX)]
Port = Annotated[int, Field(ge=1, le=65535)]
# Address text is parsed by the route (app.probe.target rules).
Address = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=64)]
Confirm = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=CONFIRM_MAX)
]
Params = Annotated[dict[str, Any], Field(max_length=32)]


class ServerConfirmIn(BaseModel):
    """The SSL Check address of one server that presents the binding's certificate (M5 WP-4m);
    None: this one is not checked."""

    model_config = ConfigDict(extra="forbid")

    # As the target's last read names it in ``used_by``.
    server: Annotated[str, Field(min_length=1, max_length=SERVER_MAX)]
    confirm: Confirm | None = None


ServerConfirms = Annotated[list[ServerConfirmIn], Field(max_length=SERVERS_MAX)]


class TargetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    site_id: uuid.UUID
    name: TargetName
    kind: Kind
    host: Host
    # Omitted: the kind's default management port.
    port: Port | None = None
    ip: Address | None = None
    params: Params = Field(default_factory=dict)


class TargetUpdate(BaseModel):
    """Absent fields stay. ``ip: null`` removes the registered address. ``params`` replaces
    all parameters. The kind cannot change (its parameters and credential differ)."""

    model_config = ConfigDict(extra="forbid")

    site_id: uuid.UUID | None = None
    name: TargetName | None = None
    host: Host | None = None
    port: Port | None = None
    ip: Address | None = None
    params: Params | None = None


class CredentialIn(BaseModel):
    """The device credential, in the format of the target's kind. Never returned or logged."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    credential: Annotated[dict[str, Any], Field(max_length=16)]


def _fingerprint(value: Any) -> Any:
    # Accept the forms people copy: upper case, colon separated.
    if isinstance(value, str):
        return value.strip().replace(":", "").lower()
    return value


Fingerprint = Annotated[
    str, BeforeValidator(_fingerprint), StringConstraints(pattern=r"^[0-9a-f]{64}$")
]


class PinsIn(BaseModel):
    """The management certificate fingerprints to pin (SHA-256 of the leaf, M4-Q16). An empty
    list removes every pin: the target can then not be reached until pins are set again."""

    model_config = ConfigDict(extra="forbid")

    pins: Annotated[list[Fingerprint], Field(max_length=PINS_MAX)]


class PinInfoOut(BaseModel):
    """What one pinned certificate is (M5 WP-2c). ``source`` says where the text came from:
    ``fetch`` (read from the device), ``push`` (the version a push pinned), ``auto`` (a job
    found and pinned it by itself, WP-4t), ``library`` (found in the tenant's certificate
    library), or null when unknown (added by hand, not read again)."""

    fingerprint: str
    subject: str | None
    issuer: str | None
    not_after: datetime | None
    # The certificate list's rule for the target's tenant (expired / urgent / soon / valid);
    # null without an expiry date.
    expiry_status: Literal["expired", "urgent", "soon", "valid"] | None
    source: Literal["fetch", "push", "auto", "library"] | None


class TargetOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    site_id: uuid.UUID
    name: str
    kind: str
    host: str
    port: int
    ip: str | None
    params: dict[str, Any]
    credential_set: bool
    credential_set_at: datetime | None
    # Not secret (WP-4c): e.g. {"token_id": "crx@pve!certrobox"}; empty for credentials set
    # before WP-4c until they are entered again.
    credential_public: dict[str, Any]
    tls_pins: list[str]
    # One entry per pin, in the order of tls_pins (M5 WP-2c).
    tls_pin_info: list[PinInfoOut]
    # M5 WP-4t: when a job last pinned a new management certificate by itself, until a person
    # sets the pins; and that no job may, because the management address changed since.
    tls_pins_auto_at: datetime | None = None
    tls_pins_hold: bool = False
    ssh_host_key_set: bool
    locked_at: datetime | None
    lock_code: str | None
    lock_job_id: uuid.UUID | None
    binding_count: int
    created_at: datetime
    updated_at: datetime


class BindingCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    service: Service
    # Validated against the kind's ``scopes`` for this service (M5 WP-1); fixed once created.
    scope: Annotated[dict[str, Any], Field(max_length=8)] = Field(default_factory=dict)
    # M5 WP-4k: the push adds the scope's entry beside those on the device (FortiADC: another
    # certificate of the group, picked by SNI) instead of replacing one. The number of the entry
    # must be free in the last read, and every address needs a domain of the certificate.
    adds_entry: bool = False
    # M5 WP-4p: keep the certificate where the whole device can use it (FortiADC: ``global``)
    # instead of in the scope's own place. Only for the services in ``shared_places``, and not
    # for a scope that is in the shared place itself.
    shared_store: bool = False
    certificate_id: uuid.UUID
    confirm: Confirm | None = None
    # Instead of ``confirm``, for services checked per server (M5 WP-4m).
    confirms: ServerConfirms = []


class BindingUpdate(BaseModel):
    """Absent fields stay; ``confirm: null`` removes the confirmation address. ``confirms`` is
    the whole list of addresses per server (M5 WP-4m) and takes the place of ``confirm``; a
    server with the same address as before keeps its last check. Changing the certificate clears
    the current version (it was a version of the old certificate). The service, its scope,
    ``adds_entry`` and ``shared_store`` cannot change (W1-c, K-9, O-9): delete the binding and
    create another."""

    model_config = ConfigDict(extra="forbid")

    certificate_id: uuid.UUID | None = None
    confirm: Confirm | None = None
    confirms: ServerConfirms | None = None


class ScopeUsage(BaseModel):
    """Where a scope is in use on the device, as the target's last device read
    (``target_inventory``, M5 WP-2b) reported it; for example the server policies using an SNI
    configuration. Stored data, not a live answer: ``read_at`` says when it was read. An empty
    ``used_by`` means unused, or that the device does not tell for this service.

    FortiADC (M5 WP-4l), one entry per virtual server in ``used_by``, null where the read does
    not tell, empty when it tells for none: ``addresses`` where it listens (``<ip>:<ports>``),
    ``client_sni`` whether its client SSL profile requires clients to send SNI, ``profiles``
    that profile (WP-4m). ``is_default`` (WP-4k): of a group's several certificates, the one for
    clients that ask for none of their domains. ``certificates`` (WP-4q): how many the group has
    on the device, whether or not each has a binding; 1 for a place that holds one."""

    used_by: list[str]
    read_at: datetime
    addresses: list[str | None] = []
    client_sni: list[bool | None] = []
    profiles: list[str | None] = []
    is_default: bool = False
    certificates: int = 1


class ServerCheckOut(BaseModel):
    """The SSL Check of one server of a binding (M5 WP-4m): the fields of ``BindingOut``."""

    server: str
    confirm: str | None
    check_state: str
    check_result: str | None
    checked_at: datetime | None
    observed_fingerprint: str | None
    observed_at: datetime | None


class BindingOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID
    target_id: uuid.UUID
    target_name: str
    target_kind: str
    site_id: uuid.UUID
    service: str
    scope: dict[str, Any]
    # M5 WP-4k: the binding's push added (or will add) the scope's entry.
    adds_entry: bool
    # M5 WP-4p: the certificate is kept where the whole device can use it.
    shared_store: bool = False
    certificate_id: uuid.UUID
    certificate_name: str
    # The SSL Check address as entered (None = empty) and as used (WP-4c: an empty one on the
    # management service is the target's own address; None = not set).
    confirm: str | None
    check_address: str | None
    check_state: str
    check_result: str | None
    checked_at: datetime | None
    # Services checked per server (M5 WP-4m): every server with a check of its own, without
    # those the last read no longer lists. ``check_state`` is then the worst of them,
    # ``check_result`` that one's, and ``checked_at`` the oldest (None: one was never checked).
    checks: list[ServerCheckOut] = []
    current_version_id: uuid.UUID | None
    observed_fingerprint: str | None
    observed_at: datetime | None
    agent_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
    # None: no device read yet, or the read has no option for this scope (M5 WP-2e, WP-4j).
    usage: ScopeUsage | None = None


class DeviceKindOut(BaseModel):
    """A registered kind of device, for the target form (WP-4)."""

    kind: str
    default_port: int
    services: list[str]
    params: dict[str, Any]
    credential: dict[str, Any]
    # The service whose certificate the management API presents (pins follow it, M4-Q16).
    management_service: str | None = None
    # Services whose certificate can be taken off the device (factory default registered,
    # WP-7, or deleted when nothing uses it, M5 WP-2b): deleting their binding offers "also
    # remove from the device".
    removable_services: list[str] = []
    # Of those, the services removed by deleting the certificate only when nothing on the
    # device uses it (M5 WP-2b, W2b-b).
    remove_when_unused: list[str] = []
    # JSON Schema of each service's scope (M5 WP-1); services not listed take none.
    scopes: dict[str, dict[str, Any]] = {}
    # Services whose bindings have an SSL Check address per server (M5 WP-4m).
    checks_per_server: list[str] = []
    # Services whose bindings may add an entry (M5 WP-4k), with the scope field that numbers them.
    adds_entry: dict[str, str] = {}
    # Services whose bindings may keep their certificate in a place the whole device can use
    # (M5 WP-4p): the scope field that names places and the value of the shared one.
    shared_places: dict[str, tuple[str, str]] = {}
    # Services whose certificate no client of the device sees: no SSL Check address (M5 WP-4n).
    unseen: list[str] = []
    # The device's scope options can be read from it (M5 WP-2b, W2b-a).
    inventory: bool = False


class KnownCertificateOut(BaseModel):
    """A certificate on the device that is in the certificate library (M5 WP-4j):
    ``object_name`` is its name on the device. ``version_no`` is None when the read does not tell
    which version it is."""

    model_config = ConfigDict(from_attributes=True)

    object_name: str
    certificate_id: uuid.UUID
    certificate_name: str
    version_no: int | None


class InventoryOut(BaseModel):
    """The target's last read of what it offers (M5 WP-2b): ``inventory`` is
    ``app.agent.protocol.InventoryRecord`` as JSON, None when never read."""

    supported: bool
    read_at: datetime | None = None
    inventory: dict[str, Any] | None = None
    # Only those a binding of this target could have and the caller can read.
    certificates: list[KnownCertificateOut] = []


class RemovalObjectOut(BaseModel):
    name: str
    # Found in the last read.
    present: bool
    references: int | None = None
    used_by: list[str] = []


class RemovalCheckOut(BaseModel):
    """Whether deleting the binding can also remove its certificate from the device, as far
    as the last read tells (M5 WP-2b, W2b-b). The removal job checks again on the device.

    ``mode``: ``factory`` (bind the factory object again, WP-7), ``unused`` (delete the
    certificate when nothing uses it), ``restore`` (the place still uses it: bind what was
    there before the push again, then delete it; M5 WP-4c), ``take_back`` (delete the entry the
    binding's push added, then the certificate; the other entries stay; M5 WP-4k. With
    ``restore_group`` the push created the group for it: the group goes too, WP-4p) or
    ``unsupported``. For ``unused``: ``removable`` is None until the device has been read."""

    mode: str
    read_at: datetime | None = None
    removable: bool | None = None
    # Why not removable: ``still_bound`` (the policy / SNI entry still uses it),
    # ``still_used`` (something else on the device uses one of its objects),
    # ``previous_gone`` (what was there before the push is not on the device any more) or
    # ``group_shared`` (the certificate group the push created has certificates by now that the
    # group before it does not).
    reason: str | None = None
    # What the removal binds again if the place still uses the certificate: the certificate
    # and, when the push created the group (FortiADC), the group it replaced. Told whatever the
    # last read says, because the removal decides on the device.
    restore_object: str | None = None
    restore_group: str | None = None
    # The setting named no certificate before the push: the removal empties it (M5 WP-4n).
    restore_empty: bool = False
    scope_found: bool | None = None
    objects: list[RemovalObjectOut] = []
