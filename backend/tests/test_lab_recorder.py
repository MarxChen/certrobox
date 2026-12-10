"""The lab-run recorder (M4 closing plan FX-a): answers only, never requests or the token."""

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.serialization import (
    Encoding,
    NoEncryption,
    PrivateFormat,
    load_der_private_key,
)

from app.agent.secrets import Secret
from app.connectors.base import CertMaterial, TargetInfo
from app.connectors.pinned_http import PinnedTransport
from app.connectors.proxmox import ProxmoxConnector
from tests.agent_fixtures import Versions
from tests.lab_recorder import ENV, recording
from tests.proxmox_fake import HOST, NODE, TOKEN_SECRET, FakePve, credential_json


async def test_records_answers_but_not_requests_or_token(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv(ENV, str(tmp_path / "rec"))
    m = Versions.make().material()
    material = CertMaterial(
        leaf_pem=m.leaf_pem,
        chain_pem=tuple(m.chain_pem),
        key=m.key,
        fingerprint=m.fingerprint,
        short_name=m.short_name,
        not_after=m.not_after,
    )
    key_pem = (
        load_der_private_key(m.key.reveal(), password=None)
        .private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        .decode("ascii")
    )
    fake = FakePve(tmp_path)
    original = PinnedTransport.handle_async_request
    async with fake.serve():
        target = TargetInfo(
            kind="proxmox",
            host=HOST,
            port=fake.port,
            address="127.0.0.1",
            params={"node": NODE},
            credential=Secret(credential_json()),
            tls_pins=(fake.serving.fingerprint, material.fingerprint),
        )
        c = ProxmoxConnector(reload_poll=0.0, reload_settle=0.0)
        with recording("proxmox", {HOST: "pve.lab.example"}):
            await c.read_binding(target, "management")
            await c.upload(target, "management", material)
    # Patched only inside the block.
    assert PinnedTransport.handle_async_request is original
    files = sorted((tmp_path / "rec" / "proxmox").glob("[0-9]*.json"))
    assert len(files) == 2
    entries = [json.loads(f.read_text()) for f in files]
    assert [(e["method"], e["status"]) for e in entries] == [("GET", 200), ("POST", 200)]
    assert entries[0]["path"] == f"/api2/json/nodes/{NODE}/certificates/info"
    text = "".join(f.read_text() for f in files)
    # The upload's form (with the key) and the Authorization header are not written.
    key_body = "".join(key_pem.splitlines()[1:-1])
    assert key_body[:40] not in text.replace("\\n", "")
    assert TOKEN_SECRET not in text
    replace = json.loads((tmp_path / "rec" / "proxmox" / "_replace.json").read_text())
    assert replace == {HOST: "pve.lab.example"}


def test_off_without_the_variable(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv(ENV, raising=False)
    original = PinnedTransport.handle_async_request
    with recording("proxmox", {}):
        assert PinnedTransport.handle_async_request is original
    assert list(tmp_path.iterdir()) == []
