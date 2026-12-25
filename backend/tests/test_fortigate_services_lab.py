"""FortiGate SSL VPN and authentication certificates against the lab FortiGate (M5 WP-3). Changes
the certificate of the SSL VPN and of firewall authentication in one VDOM, ``root`` by default
(the lab FG-VM has no multiple VDOMs, W3-j): run only when asked, on crx-dev,

    uv run pytest -m lab tests/test_fortigate_services_lab.py -s

M5 WP-3d (V-2): on a FortiGate with multiple VDOMs, ``CRX_LAB_VDOM=<name>`` runs the same steps
in that VDOM (every call with ``?vdom=<name>``, certificates imported with ``scope=vdom``):

    CRX_LAB_VDOM=vd1 uv run pytest -m lab tests/test_fortigate_services_lab.py -s

Same inventory as ``tests/test_fortigate_lab.py`` (``lab/inventory.yaml``, first ``fortigate``
entry). These steps call the Connector directly (no agent, no TLS check of the service ports):
what they verify is the REST API of the two settings on a real FortiOS. The management
certificate is never changed.

Order (one module, shared state):

1. read the device: the VDOM list with the certificate the SSL VPN and authentication of the
   VDOM use now; note both (the VDOM must be listed);
2. SSL VPN: import F, bind it, read it back, bind the starting one again, clean up (F deleted);
3. authentication: the same with G; an authentication that used no certificate at the start is
   set back to none;
4. the same certificate H on both: the second upload reuses the first object (W3-c); both set
   back and H deleted.

When a step fails half way, set the starting certificates back by hand (console or GUI, "VPN →
SSL-VPN Settings" and "User & Authentication → Authentication Settings", in that VDOM); test
certificates carry the comment "Managed by CertRoboX" and the test CA stays in the CA store (of
that VDOM, for a VDOM other than ``root``).
"""

import os
import re
from typing import Any, ClassVar

import pytest

from app.connectors.base import (
    DEVICE_UNSUPPORTED,
    CertMaterial,
    ConnectorError,
    DeviceBinding,
    TargetInfo,
)
from app.connectors.devices import validate_scope
from app.connectors.fortigate import AUTH, DEFINITION, SSLVPN, FortiGateConnector
from tests import cert_fixtures as cf
from tests.test_fortigate_lab import _device, _material, _target

pytestmark = pytest.mark.lab


def _lab_vdom() -> str:
    """The VDOM the steps run in (``CRX_LAB_VDOM``, ``root`` by default)."""
    vdom = os.environ.get("CRX_LAB_VDOM", "").strip() or "root"
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,30}", vdom):
        pytest.fail("CRX_LAB_VDOM is not a VDOM name")
    return vdom


VDOM = _lab_vdom()


@pytest.fixture(scope="module")
def device() -> dict[str, Any]:
    return _device()


@pytest.fixture(scope="module")
def pki() -> cf.Hierarchy:
    return cf.hierarchy()


class State:
    start: ClassVar[dict[str, str | None]] = {}


def _cert(pki: cf.Hierarchy, device: dict[str, Any], label: str) -> CertMaterial:
    m = _material(pki, device, label)
    return CertMaterial(
        leaf_pem=m.leaf_pem,
        chain_pem=tuple(m.chain_pem),
        key=m.key,
        fingerprint=m.fingerprint,
        short_name=m.short_name,
        not_after=m.not_after,
    )


async def _in_vdom(device: dict[str, Any], service: str) -> TargetInfo:
    """The lab target with the service's scope in ``VDOM``."""
    target = await _target(device)
    return TargetInfo(
        kind=target.kind,
        host=target.host,
        port=target.port,
        address=target.address,
        params=target.params,
        credential=target.credential,
        tls_pins=target.tls_pins,
        scope=validate_scope(DEFINITION, service, {"vdom": VDOM}),
    )


async def _round(device: dict[str, Any], service: str, cert: CertMaterial) -> None:
    connector = FortiGateConnector()
    target = await _in_vdom(device, service)
    obj = await connector.upload(target, service, cert)
    await connector.bind(target, service, obj)
    assert (await connector.read_binding(target, service)).object_name == obj.object_name
    start = DeviceBinding(service=service, object_name=State.start[service])
    await connector.rollback(target, service, start)
    assert (await connector.read_binding(target, service)).object_name == State.start[service]
    deleted = await connector.cleanup(target, service, [start])
    print(f"\n{service}: deleted {deleted}")
    assert obj.object_name in deleted


async def test_1_read_the_device(device: dict[str, Any]) -> None:
    inventory = await FortiGateConnector().inventory(await _target(device))
    print(f"\nVDOM {VDOM}; inventory: {inventory}")
    for service in (SSLVPN, AUTH):
        found = [o for o in inventory.scopes[service] if o.scope == {"vdom": VDOM}]
        if not found:
            listed = sorted(str(o.scope.get("vdom")) for o in inventory.scopes[service])
            pytest.fail(f"VDOM {VDOM} not read from the device (listed: {listed})")
        option = found[0]
        State.start[service] = None if option.unsupported else option.details.get("certificate")
        print(f"{service}: unsupported={option.unsupported} start={State.start[service]}")


async def test_2_sslvpn(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    try:
        await FortiGateConnector().read_binding(await _in_vdom(device, SSLVPN), SSLVPN)
    except ConnectorError as error:
        if error.code == DEVICE_UNSUPPORTED:
            pytest.skip("this FortiGate has no SSL VPN")
        raise
    assert State.start[SSLVPN], "the SSL VPN uses no certificate at the start"
    await _round(device, SSLVPN, _cert(pki, device, "f"))


async def test_3_auth(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    await _round(device, AUTH, _cert(pki, device, "g"))


async def test_4_same_certificate_on_both(device: dict[str, Any], pki: cf.Hierarchy) -> None:
    if not State.start.get(SSLVPN):
        pytest.skip("no SSL VPN")
    connector = FortiGateConnector()
    h = _cert(pki, device, "h")
    vpn, auth = await _in_vdom(device, SSLVPN), await _in_vdom(device, AUTH)
    first = await connector.upload(vpn, SSLVPN, h)
    await connector.bind(vpn, SSLVPN, first)
    second = await connector.upload(auth, AUTH, h)
    assert second.object_name == first.object_name
    await connector.bind(auth, AUTH, second)
    for target, service in ((vpn, SSLVPN), (auth, AUTH)):
        await connector.rollback(
            target, service, DeviceBinding(service=service, object_name=State.start[service])
        )
    deleted = await connector.cleanup(
        auth, AUTH, [DeviceBinding(service=AUTH, object_name=State.start[AUTH])]
    )
    print(f"\ndeleted: {deleted}")
    assert first.object_name in deleted
