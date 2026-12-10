"""The Proxmox VE Connector against answers recorded from PVE249, Proxmox VE 9.1 (M4 closing plan
FX-d). The lab run of 2026-12-11 (``tests/test_proxmox_lab.py`` with ``CRX_LAB_RECORD``) is
replayed step by step: the Connector must make the same requests in the same order and read the
real answers the same way (``certificates/info``, the upload answer, the reload task's UPID and
its status polls: ``running`` a few times, then ``stopped`` / ``OK``).

Labels (``tests/fixtures/proxmox/certs.json``): cert-1 the cluster CA; cert-2 the node's own
``pve-ssl.pem``; cert-3 / 4 / 5 / 7 the test certificates A / B / C / E.
"""

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.agent.secrets import Secret
from app.connectors.base import (
    ROLLBACK_DETAIL,
    ROLLBACK_REUPLOAD,
    CertMaterial,
    DeviceBinding,
    TargetInfo,
)
from app.connectors.proxmox import ProxmoxConnector
from tests.proxmox_fake import credential_json
from tests.replay_device import ReplayDevice, answers, material, stand_ins

DEVICE = "proxmox"
NODE = "pvelab"
NOT_AFTER = datetime(2026, 12, 17, tzinfo=UTC)
CERTS = stand_ins(DEVICE)

Replay = Callable[[int, int], AbstractAsyncContextManager[ReplayDevice]]


@pytest.fixture
def replay(tmp_path: Path) -> Replay:
    def start(first: int, last: int) -> AbstractAsyncContextManager[ReplayDevice]:
        return ReplayDevice(tmp_path, answers(DEVICE, first, last), CERTS).serve()

    return start


def target(device: ReplayDevice) -> TargetInfo:
    return TargetInfo(
        kind="proxmox",
        host="pve.lab.example",
        port=device.port,
        address="127.0.0.1",
        params={"node": NODE},
        credential=Secret(credential_json()),
        tls_pins=(device.pin,),
    )


def connector() -> ProxmoxConnector:
    return ProxmoxConnector(
        connect_timeout=2.0, timeout=5.0, reload_poll=0, reload_wait=10, reload_settle=0
    )


def push_material(label: str, short_name: str) -> CertMaterial:
    return material(CERTS[label], (), short_name, NOT_AFTER)


NODE_CERT = DeviceBinding(service="management", object_name="pve-ssl.pem")


async def test_read_binding_of_the_node_certificate(replay: Replay) -> None:
    async with replay(1, 1) as device:
        binding = await connector().read_binding(target(device), "management")
        device.assert_done()
    assert binding.object_name == "pve-ssl.pem"
    assert binding.fingerprint == CERTS["cert-2"].fingerprint
    assert binding.details == {}


async def test_push_waits_for_the_reload_task(replay: Replay) -> None:
    """Step 2: upload A, reload pveproxy, poll the task until it stops."""
    pve = connector()
    async with replay(3, 9) as device:
        t = target(device)
        before = await pve.read_binding(t, "management")
        uploaded = await pve.upload(t, "management", push_material("cert-3", "crx-lab-a"))
        await pve.bind(t, "management", uploaded)
        await pve.commit(t)
        device.assert_done()
    assert before.object_name == "pve-ssl.pem"
    assert uploaded.object_name == "pveproxy-ssl.pem"


async def test_rollback_by_uploading_the_previous_certificate_again(replay: Replay) -> None:
    """Step 3: the custom certificate A is overwritten by B; the rollback uploads A again."""
    pve = connector()
    a = push_material("cert-3", "crx-lab-a")
    async with replay(10, 20) as device:
        t = target(device)
        before = await pve.read_binding(t, "management")
        await pve.bind(
            t, "management", await pve.upload(t, "management", push_material("cert-4", "crx-lab-b"))
        )
        await pve.bind(t, "management", await pve.upload(t, "management", a))
        device.assert_done()
    assert before.object_name == "pveproxy-ssl.pem"
    assert before.fingerprint == a.fingerprint
    assert before.details == {ROLLBACK_DETAIL: ROLLBACK_REUPLOAD}


async def test_rollback_to_the_node_certificate(replay: Replay) -> None:
    """Step 6: the custom certificate is deleted (``restart=0``) and pveproxy reloaded."""
    pve = connector()
    async with replay(28, 34) as device:
        t = target(device)
        before = await pve.read_binding(t, "management")
        await pve.rollback(t, "management", NODE_CERT)
        device.assert_done()
    assert before.fingerprint == CERTS["cert-5"].fingerprint


async def test_remove_from_the_node(replay: Replay) -> None:
    """Step 7 (WP-7): back to ``pve-ssl.pem``; the cleanup has nothing to delete on PVE."""
    pve = connector()
    async with replay(57, 62) as device:
        t = target(device)
        current = await pve.read_binding(t, "management")
        await pve.rollback(t, "management", NODE_CERT)
        deleted = await pve.cleanup(t, "management", [NODE_CERT])
        device.assert_done()
    assert current.object_name == "pveproxy-ssl.pem"
    assert current.fingerprint == CERTS["cert-7"].fingerprint
    assert deleted == []
