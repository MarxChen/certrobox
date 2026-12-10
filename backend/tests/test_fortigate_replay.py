"""The FortiGate Connector against answers recorded from FG-VM, FortiOS 7.2.14 (M4 closing plan
FX-d). The lab run of 2026-12-11 (``tests/test_fortigate_lab.py`` with ``CRX_LAB_RECORD``) is
replayed step by step: the Connector must make the same requests in the same order and read the
real answers the same way (``cmdb`` lists with empty ``ca`` / ``certificate`` fields, PEM from
``monitor/system/certificate/download``, 404 for ``self-sign``).

Labels (``tests/fixtures/fortigate/certs.json``): cert-1 ``Fortinet_GUI_Server``; cert-10 the
run's test intermediate (``CA_Cert_3`` once imported); cert-9 / 11 / 13 the test certificates
A / B / E.
"""

from collections.abc import Callable
from contextlib import AbstractAsyncContextManager
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.agent.secrets import Secret
from app.connectors.base import DEFAULT_FINGERPRINT_DETAIL, DeviceBinding, TargetInfo
from app.connectors.fortigate import FACTORY_CERT, FortiGateConnector
from tests.fortigate_fake import credential_json
from tests.replay_device import ReplayDevice, answers, material, stand_ins

DEVICE = "fortigate"
NOT_AFTER = datetime(2026, 12, 17, tzinfo=UTC)
# Every test certificate of the run was issued by the run's intermediate (see the module doc).
CERTS = stand_ins(DEVICE, issuers={"cert-9": "cert-10", "cert-11": "cert-10", "cert-13": "cert-10"})

Replay = Callable[[int, int], AbstractAsyncContextManager[ReplayDevice]]


@pytest.fixture
def replay(tmp_path: Path) -> Replay:
    def start(first: int, last: int) -> AbstractAsyncContextManager[ReplayDevice]:
        return ReplayDevice(tmp_path, answers(DEVICE, first, last), CERTS).serve()

    return start


def target(device: ReplayDevice) -> TargetInfo:
    return TargetInfo(
        kind="fortigate",
        host="fortigate.lab.example",
        port=device.port,
        address="127.0.0.1",
        params={},
        credential=Secret(credential_json()),
        tls_pins=(device.pin,),
    )


def connector() -> FortiGateConnector:
    return FortiGateConnector(connect_timeout=2.0, timeout=5.0)


async def test_read_binding_of_the_built_in_self_sign(replay: Replay) -> None:
    """Step 1: ``self-sign`` cannot be downloaded (404); the factory certificate can."""
    async with replay(1, 3) as device:
        binding = await connector().read_binding(target(device), "management")
        device.assert_done()
    assert binding.object_name == "self-sign"
    assert binding.fingerprint is None
    assert binding.details == {DEFAULT_FINGERPRINT_DETAIL: CERTS["cert-1"].fingerprint}


async def test_push_imports_the_missing_intermediate(replay: Replay) -> None:
    """Step 2: none of the user CAs on the device is the intermediate: it is imported, then
    the PKCS#12, the marker comment and the binding."""
    a = material(CERTS["cert-9"], (CERTS["cert-10"],), "crx-lab-a", NOT_AFTER)
    fg = connector()
    async with replay(4, 21) as device:
        t = target(device)
        before = await fg.read_binding(t, "management")
        uploaded = await fg.upload(t, "management", a)
        await fg.bind(t, "management", uploaded)
        await fg.commit(t)
        device.assert_done()
    assert before.object_name == "self-sign"
    assert uploaded.object_name == "crx-lab-a-20261217"


async def test_push_with_the_intermediate_on_the_device_then_rollback(replay: Replay) -> None:
    """Step 3: the intermediate is found by downloading ``CA_Cert_3`` (not imported again);
    B is bound, then the rollback binds A again."""
    b = material(CERTS["cert-11"], (CERTS["cert-10"],), "crx-lab-b", NOT_AFTER)
    fg = connector()
    async with replay(22, 35) as device:
        t = target(device)
        before = await fg.read_binding(t, "management")
        uploaded = await fg.upload(t, "management", b)
        await fg.bind(t, "management", uploaded)
        await fg.rollback(t, "management", before)
        device.assert_done()
    assert before.object_name == "crx-lab-a-20261217"
    assert before.fingerprint == CERTS["cert-9"].fingerprint
    assert before.details == {DEFAULT_FINGERPRINT_DETAIL: CERTS["cert-1"].fingerprint}
    assert uploaded.object_name == "crx-lab-b-20261217"


async def test_remove_binds_the_factory_certificate_and_cleans_up(replay: Replay) -> None:
    """Step 6 (WP-7, R-d): ``Fortinet_GUI_Server`` bound, then every unused object carrying the
    CertRoboX marker deleted."""
    fg = connector()
    default = DeviceBinding(service="management", object_name=FACTORY_CERT)
    async with replay(62, 73) as device:
        t = target(device)
        current = await fg.read_binding(t, "management")
        await fg.rollback(t, "management", default)
        deleted = await fg.cleanup(t, "management", [default])
        after = await fg.read_binding(t, "management")
        device.assert_done()
    assert current.object_name == "crx-lab-e-20261217"
    assert current.fingerprint == CERTS["cert-13"].fingerprint
    assert current.details == {DEFAULT_FINGERPRINT_DETAIL: CERTS["cert-1"].fingerprint}
    assert deleted == [
        "crx-lab-a-20261217",
        "crx-lab-b-20261217",
        "crx-lab-c-20261217",
        "crx-lab-e-20261217",
    ]
    assert after.object_name == FACTORY_CERT
    assert after.fingerprint == CERTS["cert-1"].fingerprint


async def test_an_unrecorded_request_fails_the_replay(replay: Replay) -> None:
    with pytest.raises(AssertionError, match="requests not recorded"):
        async with replay(1, 1) as device:
            await connector().cleanup(target(device), "management", [])
