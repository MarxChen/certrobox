"""Device definitions (W2-a, approved with AUTH-WP-2 on 2026-12-08).

What the console needs to know about a kind of device before any push: the parameters a
target of that kind takes, the format of its credential, the default management port, the
services a binding may name and the postcheck timing. It lives beside the Connector registry
instead of in the Connector interface, which stays as approved (M4-Q01).

The API only accepts kinds registered here, so adding a device never needs a migration.
Registered: ``proxmox`` (M4 WP-5b), ``fortigate`` (M4 WP-6), ``fortiweb`` (M5 WP-2),
``fortiadc`` (M5 WP-4).

Like the rest of ``app.connectors``, this module depends on neither the API nor the database
(D3).
"""

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any

from pydantic import BaseModel, SecretStr, ValidationError

from app.agent.protocol import DEFAULT_FIRST_WAIT, DEFAULT_INTERVALS
from app.connectors.base import ConnectorRegistry

KIND_PATTERN = r"^[a-z0-9_-]{1,32}$"
SERVICE_PATTERN = r"^[a-z0-9_-]{1,32}$"
# Same limit as the agent protocol's ``TargetSpec.params``.
PARAMS_MAX = 32
# A binding's scope (M5 WP-1, W1-e): a few short public values. Same limits as the agent
# protocol's ``TargetSpec.scope``.
SCOPE_MAX = 8
SCOPE_VALUE_MAX = 64


class NoParams(BaseModel):
    model_config = {"extra": "forbid", "hide_input_in_errors": True}


@dataclass(frozen=True)
class DeviceDefinition:
    """One kind of device. ``params`` and ``credential`` are pydantic models that forbid extra
    fields and hide inputs in their errors; credential fields that are secret use
    ``SecretStr``."""

    kind: str
    default_port: int
    services: tuple[str, ...]
    credential: type[BaseModel]
    params: type[BaseModel] = NoParams
    postcheck_first_wait: float = DEFAULT_FIRST_WAIT
    postcheck_intervals: tuple[float, ...] = field(default=DEFAULT_INTERVALS)
    # The service whose certificate the management API itself presents (Proxmox VE:
    # "management"). Pushing to it changes the pinned fingerprint (M4-Q16, WP-5a): the job
    # also accepts the new one, and the pins follow the outcome.
    management_service: str | None = None
    # The device keeps one certificate and cannot bind an older one again (M4-Q15): the
    # console attaches its copy of the certificate in use, to roll back by re-uploading it.
    rollback_by_reupload: bool = False
    # The object each service uses out of the box (Proxmox VE management: the node's own
    # ``pve-ssl.pem``). Taking a certificate off a service binds it again through the
    # Connector's ``rollback`` (WP-7, R-a); services not listed here cannot be removed from.
    factory_objects: Mapping[str, str] = field(default_factory=dict)
    # Services one device can have several of, by the scope that tells them apart (M5-Q01,
    # approved 2026-12-15): a pydantic model per service, for example a FortiGate VDOM or a
    # FortiWeb server policy. A binding's scope is fixed when it is created. Services not
    # listed here take no scope; the management service never has one (one set of pins).
    scopes: Mapping[str, type[BaseModel]] = field(default_factory=dict)
    # The Connector has the optional ``inventory()`` (M5 WP-2b, W2b-a): the console can have
    # the agent read the device's scope options and certificate objects.
    inventory: bool = False
    # Services with no factory object whose certificate is removed by deleting it from the
    # device, only when nothing there uses it any more (W2b-b): the binding is never changed.
    # Needs ``inventory``.
    remove_when_unused: tuple[str, ...] = ()
    # Those of them whose removal first binds again what the service used before the console's
    # push (the push's ``previous``) through the Connector's ``rollback``, when the service
    # still uses the certificate (M5 WP-4c T-5, approved 2026-12-26).
    remove_restores: tuple[str, ...] = ()
    # Services whose certificate several servers of the device present, each on its own address
    # (M5 WP-4m, approved 2026-12-26): a binding has an SSL Check address for each name in its
    # scope's ``used_by`` instead of one. Needs ``inventory``.
    checks_per_server: tuple[str, ...] = ()
    # Services whose scope names one entry of a list by a number, by that key of the scope: a
    # binding may also add an entry with a free number instead of changing one that is there
    # (FortiADC: another member of a certificate group, for SNI; M5 WP-4k, approved 2026-12-29;
    # ``TargetInfo.adds_entry``). The removal deletes the entry again: ``remove_restores``.
    adds_entry: Mapping[str, str] = field(default_factory=dict)
    # Services whose certificate may be kept in a place the whole device can use instead of the
    # one the scope names (``TargetInfo.shared_store``; M5 WP-4p, approved 2026-12-30): the key of
    # the scope that names places, and the shared one's name. A binding there has no choice.
    shared_places: Mapping[str, tuple[str, str]] = field(default_factory=dict)
    # Services whose certificate no client connecting to the device ever sees (FortiADC: the one
    # it shows a back end that asks for a client certificate; M5 WP-4n, approved 2026-12-31). An
    # SSL Check would compare some other certificate and undo a push that worked, so their
    # bindings have no address: what a push did is read back from the device.
    unseen: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not set(self.unseen) <= set(self.services) - {self.management_service}:
            raise ValueError(f"{self.kind}: unseen names an unknown or the management service")
        if set(self.unseen) & set(self.checks_per_server):
            raise ValueError(f"{self.kind}: an unseen service has no checks per server")
        for service, (key, _) in self.shared_places.items():
            model = self.scopes.get(service)
            if model is None or key not in model.model_fields:
                raise ValueError(f"{self.kind}: shared_places of {service} needs scope key {key}")
        for service, key in self.adds_entry.items():
            model = self.scopes.get(service)
            if model is None or key not in model.model_fields:
                raise ValueError(f"{self.kind}: adds_entry of {service} needs the scope key {key}")
            if service not in self.remove_restores:
                raise ValueError(f"{self.kind}: adds_entry needs remove_restores")
        if self.checks_per_server and not self.inventory:
            raise ValueError(f"{self.kind}: checks_per_server needs inventory")
        if not set(self.checks_per_server) <= set(self.scopes):
            raise ValueError(f"{self.kind}: checks_per_server needs a scope")
        if not set(self.remove_restores) <= set(self.remove_when_unused):
            raise ValueError(f"{self.kind}: remove_restores needs remove_when_unused")
        for service in self.remove_when_unused:
            if service not in self.services or service in self.factory_objects:
                raise ValueError(f"{self.kind}: remove_when_unused names {service}")
        if self.remove_when_unused and not self.inventory:
            raise ValueError(f"{self.kind}: remove_when_unused needs inventory")
        for service, model in self.scopes.items():
            if service not in self.services:
                raise ValueError(f"{self.kind}: scope for unknown service {service}")
            if service == self.management_service:
                raise ValueError(f"{self.kind}: the management service cannot have a scope")
            _check_scope_model(self.kind, service, model)


def _check_scope_model(kind: str, service: str, model: type[BaseModel]) -> None:
    """Scopes are public values: shown, audited and stored in clear (W1-e)."""
    config = model.model_config
    if config.get("extra") != "forbid" or not config.get("hide_input_in_errors"):
        raise ValueError(f"{kind}/{service}: scope model must forbid extra fields and hide inputs")
    fields = model.model_fields
    if not fields or len(fields) > SCOPE_MAX:
        raise ValueError(f"{kind}/{service}: scope needs 1 to {SCOPE_MAX} fields")
    for name, info in fields.items():
        if info.annotation not in (str, int, bool):
            raise ValueError(f"{kind}/{service}: scope field {name} must be str, int or bool")


class DefinitionError(ValueError):
    """Parameters or a credential do not match the kind's format.

    ``fields`` lists the offending field paths, never the submitted values.
    """

    def __init__(self, fields: Sequence[str]) -> None:
        super().__init__("invalid")
        self.fields = list(fields)


def _fields(exc: ValidationError) -> list[str]:
    return sorted({".".join(str(p) for p in error["loc"]) or "(root)" for error in exc.errors()})


def validate_params(definition: DeviceDefinition, data: dict[str, Any]) -> dict[str, Any]:
    """The parameters as stored and handed to the agent (JSON values, defaults filled)."""
    try:
        model = definition.params.model_validate(data)
    except ValidationError as exc:
        raise DefinitionError(_fields(exc)) from None
    values = model.model_dump(mode="json", exclude_none=True)
    if len(values) > PARAMS_MAX or not all(
        isinstance(v, str | int | bool) for v in values.values()
    ):
        raise DefinitionError(sorted(values))
    return values


def validate_scope(
    definition: DeviceDefinition, service: str, data: dict[str, Any]
) -> dict[str, Any]:
    """The binding's scope as stored and handed to the agent (JSON values, defaults filled).
    A service without a scope model accepts only an empty scope."""
    model = definition.scopes.get(service)
    if model is None:
        if data:
            raise DefinitionError(sorted(str(k) for k in data))
        return {}
    try:
        values = model.model_validate(data).model_dump(mode="json")
    except ValidationError as exc:
        raise DefinitionError(_fields(exc)) from None
    too_long = sorted(
        name for name, v in values.items() if isinstance(v, str) and len(v) > SCOPE_VALUE_MAX
    )
    if too_long:
        raise DefinitionError(too_long)
    return values


def credential_bytes(definition: DeviceDefinition, data: dict[str, Any]) -> bytearray:
    """The credential as the bytes sealed in the vault and handed to the Connector: JSON of
    the validated fields, secret values revealed. The caller wipes the result after use."""
    try:
        model = definition.credential.model_validate(data)
    except ValidationError as exc:
        raise DefinitionError(_fields(exc)) from None
    plain = {
        name: value.get_secret_value() if isinstance(value, SecretStr) else value
        for name, value in model
        if value is not None
    }
    return bytearray(json.dumps(plain, separators=(",", ":")).encode())


def credential_public(definition: DeviceDefinition, data: dict[str, Any]) -> dict[str, Any]:
    """The credential's fields that are not secret (not ``SecretStr``, e.g. the Proxmox VE token
    ID), kept in clear to show and prefill (WP-4c). Secret fields never appear here."""
    try:
        model = definition.credential.model_validate(data)
    except ValidationError as exc:
        raise DefinitionError(_fields(exc)) from None
    return {
        name: value
        for name, value in model
        if value is not None and not isinstance(value, SecretStr)
    }


class DeviceRegistry:
    """Device definitions by kind."""

    def __init__(self, definitions: Sequence[DeviceDefinition] = ()) -> None:
        self._by_kind: dict[str, DeviceDefinition] = {}
        for definition in definitions:
            self.register(definition)

    def register(self, definition: DeviceDefinition) -> None:
        if definition.kind in self._by_kind:
            raise ValueError(f"device already registered: {definition.kind}")
        self._by_kind[definition.kind] = definition

    def get(self, kind: str) -> DeviceDefinition | None:
        return self._by_kind.get(kind)

    def kinds(self) -> frozenset[str]:
        return frozenset(self._by_kind)


def default_devices() -> DeviceRegistry:
    """The devices this build supports (Proxmox VE from M4 WP-5b, FortiGate from WP-6,
    FortiWeb from M5 WP-2, FortiADC from M5 WP-4)."""
    from app.connectors import fortiadc, fortigate, fortiweb, proxmox

    return DeviceRegistry(
        [proxmox.DEFINITION, fortigate.DEFINITION, fortiweb.DEFINITION, fortiadc.DEFINITION]
    )


def default_connectors() -> ConnectorRegistry:
    """The Connectors of the built-in agent, one per kind in ``default_devices``."""
    from app.connectors import fortiadc, fortigate, fortiweb, proxmox

    return ConnectorRegistry(
        [
            proxmox.ProxmoxConnector(),
            fortigate.FortiGateConnector(),
            fortiweb.FortiWebConnector(),
            fortiadc.FortiADCConnector(),
        ]
    )
