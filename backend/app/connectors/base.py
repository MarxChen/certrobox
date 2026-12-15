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
"""

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from typing import ClassVar, Protocol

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
