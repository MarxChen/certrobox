"""Device definitions (M4 W2-a): parameter and credential formats, the registry."""

import json

import pytest
from pydantic import BaseModel, ConfigDict, Field, SecretStr

from app.agent.protocol import DEFAULT_FIRST_WAIT, DEFAULT_INTERVALS
from app.connectors.devices import (
    DefinitionError,
    DeviceDefinition,
    DeviceRegistry,
    credential_bytes,
    default_devices,
    validate_params,
)


class Params(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    node: str = Field(pattern=r"^[a-z0-9-]{1,63}$")
    port_offset: int = 0
    verify: bool = True
    comment: str | None = None


class Credential(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    username: str = Field(min_length=1)
    password: SecretStr = Field(min_length=1)


DEVICE = DeviceDefinition(
    kind="example",
    default_port=8006,
    services=("management",),
    credential=Credential,
    params=Params,
)


def test_params_validated_and_defaults_filled() -> None:
    assert validate_params(DEVICE, {"node": "pve1"}) == {
        "node": "pve1",
        "port_offset": 0,
        "verify": True,
    }
    for bad, fields in (
        ({}, ["node"]),
        ({"node": "Bad Node"}, ["node"]),
        ({"node": "pve1", "extra": 1}, ["extra"]),
    ):
        with pytest.raises(DefinitionError) as info:
            validate_params(DEVICE, bad)
        assert info.value.fields == fields
        assert "Bad Node" not in str(info.value)


def test_credential_bytes_reveal_secret_fields() -> None:
    data = credential_bytes(DEVICE, {"username": "crx", "password": "pretend-password"})
    assert isinstance(data, bytearray)
    assert json.loads(data) == {"username": "crx", "password": "pretend-password"}
    with pytest.raises(DefinitionError) as info:
        credential_bytes(DEVICE, {"username": "crx", "password": "", "token": "pretend-token"})
    assert info.value.fields == ["password", "token"]
    assert "pretend" not in repr(info.value) + str(info.value.fields)


def test_defaults_and_registry() -> None:
    assert DEVICE.postcheck_first_wait == DEFAULT_FIRST_WAIT
    assert DEVICE.postcheck_intervals == DEFAULT_INTERVALS
    assert (
        validate_params(
            DeviceDefinition(
                kind="bare", default_port=22, services=("file",), credential=Credential
            ),
            {},
        )
        == {}
    )
    registry = DeviceRegistry([DEVICE])
    assert registry.get("example") is DEVICE
    assert registry.get("other") is None
    assert registry.kinds() == {"example"}
    with pytest.raises(ValueError, match="already registered"):
        registry.register(DEVICE)
    # This build's devices: Proxmox VE from M4 WP-5b, FortiGate from WP-6, FortiWeb from M5 WP-2,
    # FortiADC from M5 WP-4.
    assert default_devices().kinds() == {"proxmox", "fortigate", "fortiweb", "fortiadc"}
