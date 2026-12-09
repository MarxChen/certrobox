"""Device definitions (W2-a, approved with AUTH-WP-2 on 2026-12-08).

What the console needs to know about a kind of device before any push: the parameters a
target of that kind takes, the format of its credential, the default management port, the
services a binding may name and the postcheck timing. It lives beside the Connector registry
instead of in the Connector interface, which stays as approved (M4-Q01).

The API only accepts kinds registered here, so adding a device never needs a migration.
Registered: ``proxmox`` (M4 WP-5b), ``fortigate`` (M4 WP-6).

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
    """The devices this build supports (Proxmox VE from M4 WP-5b, FortiGate from WP-6)."""
    from app.connectors import fortigate, proxmox

    return DeviceRegistry([proxmox.DEFINITION, fortigate.DEFINITION])


def default_connectors() -> ConnectorRegistry:
    """The Connectors of the built-in agent, one per kind in ``default_devices``."""
    from app.connectors import fortigate, proxmox

    return ConnectorRegistry([proxmox.ProxmoxConnector(), fortigate.FortiGateConnector()])
