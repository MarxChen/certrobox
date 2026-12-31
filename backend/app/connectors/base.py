"""The Connector interface (M4-Q01, approved 2026-12-08).

One Connector per kind of device. It talks to the device and reads back what the device has
bound; the crx-agent (``app.agent``) runs the push and does the TLS checks before and after it
with ``app.probe`` (D2), so there is no ``postcheck()`` here.

Rules for every Connector:

- Connect only to ``TargetInfo.address``: the agent resolved the management host and checked
  every address against its policy (registered address, allowed networks, platform guard).
- Raise ``ConnectorError`` with one of ``ERROR_CODES``. Never put the device's response text,
  credentials or key material in the error, a log line or a returned value: ``detail`` is a
  short message the Connector writes itself.
- Upload never overwrites an existing object: new objects are named
  ``CertMaterial.object_name()`` (``<short name>-<yyyymmdd of expiry>``).
- ``rollback()`` binds the previous object again and commits / reloads; the agent then checks
  over TLS that the old certificate is back.

M5 WP-2b (approved 2026-12-18) adds one optional method, ``inventory()`` (below the interface):
read-only, for picking a binding's scope from a list and for removing a certificate only when
nothing on the device uses it.
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import ClassVar, Protocol, cast

from app.agent.secrets import Secret

DEVICE_UNREACHABLE = "device_unreachable"
DEVICE_TIMEOUT = "device_timeout"
DEVICE_AUTH_FAILED = "device_auth_failed"
# Pinned management certificate or SSH host key does not match.
DEVICE_TRUST_FAILED = "device_trust_failed"
DEVICE_API_ERROR = "device_api_error"
# The device refused the request (bad certificate, missing permission for this call, ...).
DEVICE_REJECTED = "device_rejected"
# The service is not available on this device (for example no SSL VPN configured).
DEVICE_UNSUPPORTED = "device_unsupported"
# The target's parameters are not valid for this kind of device.
DEVICE_INVALID_PARAMS = "device_invalid_params"

ERROR_CODES = frozenset(
    {
        DEVICE_UNREACHABLE,
        DEVICE_TIMEOUT,
        DEVICE_AUTH_FAILED,
        DEVICE_TRUST_FAILED,
        DEVICE_API_ERROR,
        DEVICE_REJECTED,
        DEVICE_UNSUPPORTED,
        DEVICE_INVALID_PARAMS,
    }
)
DETAIL_MAX = 200

ParamValue = str | int | bool


class ConnectorError(Exception):
    def __init__(self, code: str, detail: str | None = None) -> None:
        if code not in ERROR_CODES:
            raise ValueError(f"unknown connector error code: {code}")
        super().__init__(code)
        self.code = code
        self.detail = None if detail is None else detail[:DETAIL_MAX]


@dataclass(frozen=True)
class TargetInfo:
    """The device, as the agent hands it to a Connector."""

    kind: str
    host: str
    port: int
    # The checked address to connect to (an IP literal).
    address: str
    params: Mapping[str, ParamValue]
    credential: Secret
    # Leaf fingerprints (SHA-256, lowercase hex) the management API may present. A Connector
    # that talks to a TLS API refuses any other certificate before sending the credential
    # (``device_trust_failed``). Empty: nothing pinned, so nothing is trusted.
    tls_pins: tuple[str, ...] = ()
    # The binding's scope (M5-Q01/Q02, approved 2026-12-15): where on the device the service
    # lives when one device has several of it, for example a FortiGate VDOM or a FortiWeb server
    # policy. Validated against the device definition's ``scopes``; empty for services without.
    scope: Mapping[str, ParamValue] = field(default_factory=dict)
    # Set when the scope names an entry of a list that the binding's push adds instead of
    # changing one that is there: the scope's key that tells the entries apart (FortiADC: another
    # member of a certificate group, for SNI; M5 WP-4k, approved 2026-12-29). ``read_binding``
    # then reports no object while the entry is missing, ``bind`` adds it, and ``rollback`` to
    # such a binding deletes it again. An entry that is not ours is never changed.
    adds_entry: str | None = None
    # Keep the binding's certificate where the whole device can use it, instead of in the place
    # its scope names (``DeviceDefinition.shared_places``; FortiADC: ``global`` instead of the
    # VDOM; M5 WP-4p, approved 2026-12-30).
    shared_store: bool = False


@dataclass(frozen=True)
class CertMaterial:
    leaf_pem: str
    # Intermediates (and a root, if the version has one), issuer of the leaf first.
    chain_pem: tuple[str, ...]
    # PKCS#8 DER.
    key: Secret
    fingerprint: str
    short_name: str
    not_after: datetime

    def object_name(self) -> str:
        return f"{self.short_name}-{self.not_after:%Y%m%d}"


# ``DeviceBinding.details[ROLLBACK_DETAIL] == ROLLBACK_REUPLOAD``: ``rollback`` cannot bind this
# object again (the device keeps one certificate and overwrites it, Proxmox VE). The agent then
# rolls back by uploading and binding the console's copy of it (``rollback_material``), and
# refuses the push when it has none, unless the person accepted that (M4-Q15, WP-5a).
ROLLBACK_DETAIL = "rollback"
ROLLBACK_REUPLOAD = "reupload"

# ``DeviceBinding.details[DEFAULT_FINGERPRINT_DETAIL]``: SHA-256 (lowercase hex) of the factory
# default certificate of a management service, as the device reports it over the pinned
# connection. Taking a certificate off that service (WP-7) binds the default, so the management
# API then presents it: the agent trusts this one certificate, besides the job's pins, for the
# ``cleanup`` that follows (R-d, M4 closing plan approved 2026-12-10). Never any other.
DEFAULT_FINGERPRINT_DETAIL = "default_fingerprint"

# FortiADC (M5 WP-4b S-8, WP-4p O-5): the certificate group a client SSL profile used when the
# binding was read, so that ``rollback`` points the profile at it again. In
# ``ScopeOption.details`` when a push there would create the group. While it is there, the
# binding's place does not exist yet: whatever is served comes from somewhere else.
REPLACED_DETAIL = "replaced_group"

# ``DeviceBinding.details[EMPTY_DETAIL] == "1"``, with no ``object_name``: the service's setting is
# there and names no certificate (FortiADC real server SSL profile; M5 WP-4n N-2). ``rollback`` to
# such a binding empties the setting again; without it a missing name only means "not told".
EMPTY_DETAIL = "empty"

# Where the certificate of a scope is served, for the SSL Check address (M5 WP-4e). All in
# ``ScopeOption.details``, left out when the device does not tell.
# One segment per name in ``used_by``, in its order, separated by ``;``: ``<ip>:<ports>`` with
# the ports as the device writes them (``443``, ``80-90 100``), an IPv6 address in brackets;
# empty for a server whose address cannot be read. ``ADDRESSES_CUT`` last: the rest did not fit.
ADDRESSES_DETAIL = "addresses"
ADDRESSES_CUT = "..."
# FortiADC (M5 WP-4j): the client SSL profile of each virtual server, written like
# ``ADDRESSES_DETAIL``; only when a group is used through several profiles.
SERVER_PROFILES_DETAIL = "server_profiles"
# FortiADC (M5 WP-4l): whether each virtual server's client SSL profile requires clients to send
# SNI, written like ``ADDRESSES_DETAIL``: ``enable`` or ``disable``, empty when not told.
CLIENT_SNI_DETAIL = "client_sni"
# SHA-256 of the public key of the certificate in use, base64 (devices without its SHA-256).
PUBLIC_KEY_DETAIL = "public_key"
# Its serial number (hex without leading zeros) and SHA-1 (lowercase hex), in
# ``DeviceBinding.details`` with ``PUBLIC_KEY_DETAIL``: they identify the certificate on devices
# that do not tell its SHA-256 (M5 WP-4t, T-14, T-15). FortiADC tells all three, FortiWeb 7.6
# only the serial number.
SERIAL_DETAIL = "serial"
SHA1_DETAIL = "sha1"
# Set ("1") when that certificate is one every device of the kind has (FortiADC's ``Factory``):
# presenting it does not tell which device or place answered (M5 WP-4h).
FACTORY_KEY_DETAIL = "factory_key"
# ``DeviceBinding.details``: how the agent compares the SSL Check address before a push. Without
# it, with ``DeviceBinding.fingerprint`` when there is one. ``SERVES_LISTED``: with the details
# above, from ``inventory()``. ``SERVES_ELSEWHERE``: not at all, the address may rightly present
# another certificate (FortiWeb SNI: a domain not served by its entry yet).
SERVES_DETAIL = "serves"
SERVES_LISTED = "listed"
SERVES_ELSEWHERE = "elsewhere"
# The service every kind of device calls its own management interface.
MANAGEMENT_SERVICE = "management"


@dataclass(frozen=True)
class DeviceBinding:
    """What a service uses now, as read back from the device. Public information only."""

    service: str
    object_name: str | None = None
    # SHA-256 of the bound certificate, when the device tells.
    fingerprint: str | None = None
    # Connector-specific, public (for example file hashes or a backup path).
    details: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class UploadedObject:
    object_name: str
    details: Mapping[str, str] = field(default_factory=dict)


class Connector(Protocol):
    kind: ClassVar[str]

    async def services(self, target: TargetInfo) -> list[str]:
        """The services this device offers for binding (for example ``management``)."""
        ...

    async def read_binding(self, target: TargetInfo, service: str) -> DeviceBinding:
        """Precheck: what ``service`` uses now. Rollback needs it."""
        ...

    async def upload(
        self, target: TargetInfo, service: str, material: CertMaterial
    ) -> UploadedObject:
        """Import the intermediates (if the device needs them), the certificate and key."""
        ...

    async def bind(self, target: TargetInfo, service: str, obj: UploadedObject) -> None: ...

    async def commit(self, target: TargetInfo) -> None:
        """Commit or reload where the device needs it; nothing otherwise."""
        ...

    async def rollback(self, target: TargetInfo, service: str, previous: DeviceBinding) -> None:
        """Bind ``previous`` again, then commit / reload."""
        ...

    async def cleanup(
        self, target: TargetInfo, service: str, keep: Sequence[DeviceBinding]
    ) -> list[str]:
        """Delayed cleanup: delete objects older than ``keep``; return the names deleted."""
        ...


# --- reading what the device offers (M5 WP-2b, approved 2026-12-18, W2b-a) -----------------
#
# An optional method beside the interface above: Connectors without it keep manual entry of a
# binding's scope, and their services cannot have a certificate removed by "delete it when
# nothing uses it" (W2b-b). Like everything a Connector returns, the values are public names
# from the device's configuration, never response text, credentials or key material.

# At most this many options per service, and objects, are returned; the rest is cut and
# ``DeviceInventory.truncated`` set.
INVENTORY_MAX = 500
# Names listed in ``used_by``, at most (M5 WP-4u: 20 before).
USED_BY_MAX = 100
# How long a detail with one segment per name in ``used_by`` may be (``ADDRESSES_DETAIL``).
SEGMENTS_MAX = 8000


@dataclass(frozen=True)
class ScopeOption:
    """One scope a binding of ``service`` may take, for example one FortiWeb server policy."""

    scope: Mapping[str, ParamValue]
    # Short public facts shown beside the option, for example the certificate it uses now.
    details: Mapping[str, str] = field(default_factory=dict)
    # Where this option is in use (for example the server policies that use an SNI
    # configuration); empty when unused or when the device does not tell.
    used_by: tuple[str, ...] = ()
    # Why a binding here would be refused (multiple certificates, no HTTPS ...); None if not.
    unsupported: str | None = None


@dataclass(frozen=True)
class InventoryObject:
    """One certificate object in the store the services with scopes use."""

    name: str
    # Imported by CertRoboX (carries its marker).
    managed: bool
    # The device's reference count, when it tells.
    references: int | None = None
    # The policies, SNI entries ... using it, as far as the Connector can tell.
    used_by: tuple[str, ...] = ()


@dataclass(frozen=True)
class DeviceInventory:
    scopes: Mapping[str, Sequence[ScopeOption]] = field(default_factory=dict)
    objects: Sequence[InventoryObject] = ()
    truncated: bool = False


class HasScope(Protocol):
    @property
    def scope(self) -> Mapping[str, ParamValue]: ...


def find_option[T: HasScope](
    options: Sequence[T], scope: Mapping[str, ParamValue], adds_entry: str | None = None
) -> T | None:
    """The option for ``scope``. While an entry the push adds is not on the device
    (``TargetInfo.adds_entry``): another entry of its list, which tells where the new one will
    be used, but not which certificate it has. ``option.scope`` tells the two apart."""

    def rest(of: Mapping[str, ParamValue]) -> dict[str, ParamValue]:
        return {key: value for key, value in of.items() if key != adds_entry}

    exact = next((o for o in options if dict(o.scope) == dict(scope)), None)
    if exact is not None or adds_entry is None:
        return exact
    return next((o for o in options if rest(o.scope) == rest(scope)), None)


class SupportsInventory(Protocol):
    async def inventory(self, target: TargetInfo) -> DeviceInventory:
        """What the device offers for bindings with a scope, and its certificate objects with
        their references. Read-only."""
        ...


def inventory_of(connector: Connector) -> SupportsInventory | None:
    """The Connector's optional ``inventory`` method, if it has one."""
    method = getattr(connector, "inventory", None)
    return cast(SupportsInventory, connector) if callable(method) else None


class ConnectorRegistry:
    """Connectors by kind. The agent only runs jobs for kinds registered here."""

    def __init__(self, connectors: Sequence[Connector] = ()) -> None:
        self._by_kind: dict[str, Connector] = {}
        for connector in connectors:
            self.register(connector)

    def register(self, connector: Connector) -> None:
        if connector.kind in self._by_kind:
            raise ValueError(f"connector already registered: {connector.kind}")
        self._by_kind[connector.kind] = connector

    def get(self, kind: str) -> Connector | None:
        return self._by_kind.get(kind)

    def kinds(self) -> frozenset[str]:
        return frozenset(self._by_kind)
