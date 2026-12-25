"""FortiGate SSL VPN and authentication certificates, per VDOM (M5 WP-3, AUTH-WP-3 2026-12-22),
against the in-process fake (``tests.fortigate_fake``).

W3-a services and the ``vdom`` scope; W3-b import into the VDOM; W3-c reuse of our own object;
W3-e removal back to ``Fortinet_Factory``; W3-f a FortiGate without SSL VPN; W3-g inventory;
W3-h cleanup keeps what the VDOM's services use. The four scenarios of
``.claude/rules/connectors.md`` run through the real agent for both services.
"""

import uuid
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from app.agent.protocol import (
    BindingRecord,
    Fault,
    JobMessage,
    Outcome,
    PostcheckPlan,
    PushPayload,
    RemoveJobMessage,
    RemovePayload,
    Step,
    TargetSpec,
)
from app.agent.runner import BINDING_VERIFIED
from app.agent.secrets import Secret
from app.connectors.base import (
    DEVICE_REJECTED,
    DEVICE_UNSUPPORTED,
    ConnectorError,
    DeviceBinding,
    TargetInfo,
)
from app.connectors.devices import DefinitionError, validate_scope
from app.connectors.fortigate import DEFINITION, MARKER, SSLVPN_UNAVAILABLE, object_name
from tests.agent_fixtures import Versions
from tests.fortigate_fake import (
    FACTORY_SERVICE,
    HOST,
    TOKEN,
    FakeFortiGate,
    credential_json,
)
from tests.test_fortigate_connector import agent, cert_material, connector, no_secrets

CUST = "cust"


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def fg(tmp_path: Path) -> AsyncIterator[FakeFortiGate]:
    """A FortiGate with two VDOMs: ``root`` and ``cust``."""
    fake = FakeFortiGate(tmp_path)
    fake.add_vdom(CUST)
    async with fake.serve():
        yield fake


def target(fg: FakeFortiGate, vdom: str | None = None) -> TargetInfo:
    return TargetInfo(
        kind="fortigate",
        host=HOST,
        port=fg.port,
        address="127.0.0.1",
        params={},
        credential=Secret(credential_json()),
        tls_pins=(fg.serving.fingerprint,),
        scope={} if vdom is None else {"vdom": vdom},
    )


def queries(fg: FakeFortiGate) -> list[str]:
    return [r[2] for r in fg.requests]


def job(
    versions: Versions,
    fg: FakeFortiGate,
    service: str,
    vdom: str = "root",
    *,
    faults: Sequence[Fault] = (),
    port: int | None = None,
) -> JobMessage:
    material = versions.material()
    now = datetime.now(UTC)
    return JobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-fortigate-service",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        push=PushPayload(
            # Not the management service: the pins stay as they are.
            target=TargetSpec(
                kind="fortigate",
                host=HOST,
                port=port or fg.port,
                ip="127.0.0.1",
                params={},
                credential=Secret(credential_json()),
                tls_pins=[fg.serving.fingerprint],
                scope={"vdom": vdom},
            ),
            service=service,
            confirm=fg.service_confirm(service, vdom),
            material=material,
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
            faults=list(faults),
        ),
    )


def remove_job(
    fg: FakeFortiGate, service: str, vdom: str, fingerprints: Sequence[str]
) -> RemoveJobMessage:
    now = datetime.now(UTC)
    return RemoveJobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-fortigate-service-remove",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=TargetSpec(
                kind="fortigate",
                host=HOST,
                port=fg.port,
                ip="127.0.0.1",
                params={},
                credential=Secret(credential_json()),
                tls_pins=[fg.serving.fingerprint],
                scope={"vdom": vdom},
            ),
            service=service,
            confirm=fg.service_confirm(service, vdom),
            fingerprints=list(fingerprints),
            default=BindingRecord(service=service, object_name=FACTORY_SERVICE),
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
        ),
    )


# --- the scope (W3-a) ---------------------------------------------------------------------------


def test_vdom_scope() -> None:
    for service in ("sslvpn", "auth"):
        # Empty means root, so one place never gets two bindings.
        assert validate_scope(DEFINITION, service, {}) == {"vdom": "root"}
        assert validate_scope(DEFINITION, service, {"vdom": " "}) == {"vdom": "root"}
        assert validate_scope(DEFINITION, service, {"vdom": CUST}) == {"vdom": CUST}
        for bad in ({"vdom": "a/b"}, {"vdom": "x" * 32}, {"vdom": CUST, "policy": "p"}):
            with pytest.raises(DefinitionError):
                validate_scope(DEFINITION, service, bad)
    # The management service is global: no scope.
    with pytest.raises(DefinitionError):
        validate_scope(DEFINITION, "management", {"vdom": "root"})


async def test_a_vdom_name_is_checked_before_anything_is_sent(fg: FakeFortiGate) -> None:
    with pytest.raises(ConnectorError) as exc:
        await connector().read_binding(target(fg, "a&vdom=x"), "sslvpn")
    assert exc.value.code == DEVICE_REJECTED
    assert fg.requests == []


# --- reading (W3-a, W3-f) -----------------------------------------------------------------------


async def test_read_binding_in_root_sends_the_calls_of_m4(
    fg: FakeFortiGate, versions: Versions
) -> None:
    c = connector()
    binding = await c.read_binding(target(fg, "root"), "sslvpn")
    assert (binding.object_name, binding.fingerprint) == (
        FACTORY_SERVICE,
        fg.local[FACTORY_SERVICE].fingerprint,
    )
    assert binding.details == {}
    # FortiOS leaves the authentication certificate unset by default.
    binding = await c.read_binding(target(fg), "auth")
    assert (binding.object_name, binding.fingerprint) == (None, None)
    assert all("vdom=" not in q for q in queries(fg))
    assert [r[1] for r in fg.requests] == [
        "/api/v2/cmdb/vpn.ssl/settings",
        "/api/v2/monitor/system/certificate/download",
        "/api/v2/cmdb/user/setting",
    ]


async def test_read_binding_in_a_vdom(fg: FakeFortiGate, versions: Versions) -> None:
    fg.add_local("cust-old", versions.old, versions.old_key, vdom=CUST)
    fg.vdoms[CUST].servercert = "cust-old"
    binding = await connector().read_binding(target(fg, CUST), "sslvpn")
    stored = fg.find("cust-old", CUST)
    assert stored is not None
    assert (binding.object_name, binding.fingerprint) == ("cust-old", stored.fingerprint)
    assert all(q.endswith("vdom=cust") for q in queries(fg))


async def test_no_ssl_vpn_on_this_fortigate(fg: FakeFortiGate) -> None:
    fg.vdoms["root"].sslvpn = False
    c = connector()
    with pytest.raises(ConnectorError) as exc:
        await c.read_binding(target(fg), "sslvpn")
    assert exc.value.code == DEVICE_UNSUPPORTED
    assert "sslvpn" in await c.services(target(fg))


# --- upload, bind, rollback (W3-b, W3-c) --------------------------------------------------------


async def test_upload_in_root_is_global(fg: FakeFortiGate, versions: Versions) -> None:
    c = connector()
    new = cert_material(versions.material())
    obj = await c.upload(target(fg, "root"), "sslvpn", new)
    assert obj.object_name in fg.local
    assert fg.local[obj.object_name].comments == MARKER
    (imported,) = fg.imported
    assert (imported["scope"], imported["vdom"]) == ("global", "root")
    assert fg.ca_imports == ["root"]
    assert all("vdom=" not in q for q in queries(fg))
    await c.bind(target(fg, "root"), "sslvpn", obj)
    assert fg.vdoms["root"].servercert == obj.object_name


async def test_upload_in_a_vdom_stays_in_that_vdom(fg: FakeFortiGate, versions: Versions) -> None:
    c = connector()
    new = cert_material(versions.material())
    t = target(fg, CUST)
    obj = await c.upload(t, "auth", new)
    # W3-b: imported into the VDOM, not global; every call names the VDOM.
    assert obj.object_name in fg.vdoms[CUST].local
    assert obj.object_name not in fg.local
    (imported,) = fg.imported
    assert (imported["scope"], imported["vdom"]) == ("vdom", CUST)
    assert fg.ca_imports == [CUST]
    assert all("vdom=cust" in q for q in queries(fg))
    await c.bind(t, "auth", obj)
    assert fg.vdoms[CUST].auth_cert == obj.object_name
    assert fg.vdoms["root"].auth_cert == ""
    # The other VDOM does not see it, so a push there imports its own copy.
    other = await c.upload(target(fg, "root"), "auth", new)
    assert other.object_name in fg.local
    assert len(fg.imported) == 2


async def test_the_same_certificate_on_two_services_is_imported_once(
    fg: FakeFortiGate, versions: Versions
) -> None:
    c = connector()
    new = cert_material(versions.material())
    management = target(fg)
    first = await c.upload(management, "management", new)
    second = await c.upload(target(fg, "root"), "sslvpn", new)
    third = await c.upload(target(fg, "root"), "auth", new)
    assert first == second == third
    assert len(fg.imported) == 1


async def test_bind_when_the_connection_drops(fg: FakeFortiGate, versions: Versions) -> None:
    c = connector()
    t = target(fg, CUST)
    obj = await c.upload(t, "sslvpn", cert_material(versions.material()))
    fg.drop_on_bind = True
    await c.bind(t, "sslvpn", obj)
    assert fg.vdoms[CUST].servercert == obj.object_name


async def test_rollback(fg: FakeFortiGate, versions: Versions) -> None:
    c = connector()
    t = target(fg, CUST)
    before = await c.read_binding(t, "sslvpn")
    obj = await c.upload(t, "sslvpn", cert_material(versions.material()))
    await c.bind(t, "sslvpn", obj)
    await c.rollback(t, "sslvpn", before)
    assert fg.vdoms[CUST].servercert == FACTORY_SERVICE
    # Authentication had no certificate: rolled back to none.
    before = await c.read_binding(t, "auth")
    await c.bind(t, "auth", obj)
    await c.rollback(t, "auth", before)
    assert fg.vdoms[CUST].auth_cert == ""
    # SSL VPN always names one; unknown is refused.
    with pytest.raises(ConnectorError) as exc:
        await c.rollback(t, "sslvpn", DeviceBinding(service="sslvpn"))
    assert exc.value.code == DEVICE_UNSUPPORTED


# --- cleanup (W3-h) -----------------------------------------------------------------------------


async def test_cleanup_keeps_what_the_vdoms_services_use(
    fg: FakeFortiGate, versions: Versions
) -> None:
    c = connector()
    t = target(fg, CUST)
    fg.add_local("old-a", versions.old, versions.old_key, MARKER, vdom=CUST)
    fg.add_local("old-auth", versions.old, versions.old_key, MARKER, vdom=CUST)
    fg.add_local("manual", versions.other, versions.other_key, vdom=CUST)
    fg.vdoms[CUST].auth_cert = "old-auth"
    obj = await c.upload(t, "sslvpn", cert_material(versions.material()))
    await c.bind(t, "sslvpn", obj)
    keep = [DeviceBinding(service="sslvpn", object_name=obj.object_name)]
    deleted = await c.cleanup(t, "sslvpn", keep)
    assert deleted == ["old-a"]
    assert set(fg.vdoms[CUST].local) == {"old-auth", "manual", obj.object_name}
    # The cleanup asked for both services of the VDOM before deleting.
    paths = [r[1] for r in fg.requests if r[0] == "GET"]
    assert "/api/v2/cmdb/user/setting" in paths


async def test_cleanup_without_ssl_vpn(fg: FakeFortiGate, versions: Versions) -> None:
    fg.vdoms["root"].sslvpn = False
    fg.add_local("old-a", versions.old, versions.old_key, MARKER)
    assert await connector().cleanup(target(fg), "auth", []) == ["old-a"]


# --- inventory (W3-g) ---------------------------------------------------------------------------


async def test_inventory_lists_the_vdoms(fg: FakeFortiGate) -> None:
    fg.vdoms[CUST].sslvpn = False
    fg.vdoms[CUST].auth_cert = FACTORY_SERVICE
    found = await connector().inventory(target(fg))
    sslvpn = {o.scope["vdom"]: o for o in found.scopes["sslvpn"]}
    auth = {o.scope["vdom"]: o for o in found.scopes["auth"]}
    assert set(sslvpn) == set(auth) == {"root", CUST}
    assert sslvpn["root"].details == {"certificate": FACTORY_SERVICE}
    assert sslvpn["root"].unsupported is None
    assert sslvpn[CUST].unsupported == SSLVPN_UNAVAILABLE
    assert auth["root"].details == {}
    assert auth[CUST].details == {"certificate": FACTORY_SERVICE}
    assert found.objects == ()
    assert not found.truncated


# --- through the agent: the four scenarios, both services ----------------------------------------


@pytest.mark.parametrize(("service", "vdom"), [("sslvpn", CUST), ("auth", "root")])
async def test_success(fg: FakeFortiGate, versions: Versions, service: str, vdom: str) -> None:
    result = await agent().run(job(versions, fg, service, vdom))
    assert result.outcome is Outcome.SUCCESS, result
    assert fg.presenting[(service, vdom)].fingerprint == versions.material().fingerprint
    assert fg.bound(service, vdom) == object_name(cert_material(versions.material()))
    # The management interface is untouched.
    assert fg.serving is fg.factory
    no_secrets(result)


@pytest.mark.parametrize(("service", "vdom"), [("sslvpn", CUST), ("auth", "root")])
async def test_rolled_back(fg: FakeFortiGate, versions: Versions, service: str, vdom: str) -> None:
    before = fg.bound(service, vdom)
    result = await agent().run(job(versions, fg, service, vdom, faults=[Fault.POSTCHECK_MISMATCH]))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert fg.bound(service, vdom) == before
    no_secrets(result)


@pytest.mark.parametrize(("service", "vdom"), [("sslvpn", CUST), ("auth", "root")])
async def test_rollback_failed(
    fg: FakeFortiGate, versions: Versions, service: str, vdom: str
) -> None:
    result = await agent().run(
        job(versions, fg, service, vdom, faults=[Fault.POSTCHECK_MISMATCH, Fault.SKIP_ROLLBACK])
    )
    assert result.outcome is Outcome.ROLLBACK_FAILED, result
    no_secrets(result)


@pytest.mark.parametrize(("service", "vdom"), [("sslvpn", CUST), ("auth", "root")])
async def test_unreachable_before_the_push(
    fg: FakeFortiGate, versions: Versions, service: str, vdom: str
) -> None:
    result = await agent().run(job(versions, fg, service, vdom, port=1))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert fg.requests == []


async def test_auth_without_an_address_is_confirmed_by_the_setting(
    fg: FakeFortiGate, versions: Versions
) -> None:
    """M5 WP-3b (B-2): the captive portal is closed, so no SSL Check address; the agent reads
    ``auth-cert`` back and downloads the bound certificate to compare its fingerprint."""
    push = job(versions, fg, "auth", "root")
    push = push.model_copy(update={"push": push.push.model_copy(update={"confirm": None})})
    result = await agent().run(push)
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED)
    assert [s.step for s in result.steps][-1] is Step.VERIFY_BINDING
    no_secrets(result)


async def test_no_ssl_vpn_fails_unchanged(fg: FakeFortiGate, versions: Versions) -> None:
    fg.vdoms[CUST].sslvpn = False
    result = await agent().run(job(versions, fg, "sslvpn", CUST))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_UNSUPPORTED)
    assert fg.imported == []


async def test_errors_carry_no_token(fg: FakeFortiGate, versions: Versions) -> None:
    fg.forbidden.add("monitor/vpn-certificate/local/import")
    with pytest.raises(ConnectorError) as exc:
        await connector().upload(target(fg, CUST), "sslvpn", cert_material(versions.material()))
    assert exc.value.code == DEVICE_REJECTED
    assert TOKEN not in str(exc.value)
    assert TOKEN not in (exc.value.detail or "")
    assert all(r[3] and "access_token" not in r[2] for r in fg.requests)


async def test_a_vdom_the_api_administrator_is_not_assigned_to(fg: FakeFortiGate) -> None:
    """M5 WP-3d (V-3): FortiOS answers 403 when the API administrator lacks the VDOM; the
    detail says so, with the VDOM name. root keeps the M4 detail."""
    fg.denied_vdoms.add(CUST)
    with pytest.raises(ConnectorError) as exc:
        await connector().read_binding(target(fg, CUST), "sslvpn")
    assert exc.value.code == DEVICE_REJECTED
    assert f"not assigned to VDOM {CUST}" in (exc.value.detail or "")
    assert TOKEN not in (exc.value.detail or "")

    fg.forbidden.add("cmdb/vpn.ssl/settings")
    with pytest.raises(ConnectorError) as exc:
        await connector().read_binding(target(fg), "sslvpn")
    assert (
        exc.value.detail
        == "permission denied or source not a trusted host: GET cmdb/vpn.ssl/settings"
    )


# --- through the agent: removal back to Fortinet_Factory (W3-e) -----------------------------------


async def test_remove_binds_fortinet_factory(fg: FakeFortiGate, versions: Versions) -> None:
    assert (await agent().run(job(versions, fg, "sslvpn", CUST))).outcome is Outcome.SUCCESS
    pushed = versions.material().fingerprint
    result = await agent().run_remove(remove_job(fg, "sslvpn", CUST, [pushed]))
    assert result.outcome is Outcome.SUCCESS, result
    assert fg.vdoms[CUST].servercert == FACTORY_SERVICE
    assert fg.presenting[("sslvpn", CUST)] is fg.local[FACTORY_SERVICE]
    name = object_name(cert_material(versions.material()))
    assert result.deleted == [name]
    assert name not in fg.vdoms[CUST].local
    no_secrets(result)


async def test_remove_keeps_what_the_other_binding_keeps(
    fg: FakeFortiGate, versions: Versions
) -> None:
    """M5 WP-3c (C-1), the lab case of 2026-12-23: authentication uses the new certificate and
    kept the one before it; taking the certificate off SSL VPN deletes neither."""
    fg.add_local("wp5-old", versions.old, versions.old_key, MARKER, vdom=CUST)
    fg.add_local("stale", versions.old, versions.old_key, MARKER, vdom=CUST)
    assert (await agent().run(job(versions, fg, "sslvpn", CUST))).outcome is Outcome.SUCCESS
    name = object_name(cert_material(versions.material()))
    fg.vdoms[CUST].auth_cert = name
    removal = remove_job(fg, "sslvpn", CUST, [versions.material().fingerprint])
    removal = removal.model_copy(
        update={
            "remove": removal.remove.model_copy(
                update={
                    "also_keep": [
                        BindingRecord(service="auth", object_name=name),
                        BindingRecord(service="auth", object_name="wp5-old"),
                    ]
                }
            )
        }
    )
    result = await agent().run_remove(removal)
    assert result.outcome is Outcome.SUCCESS, result
    assert fg.vdoms[CUST].servercert == FACTORY_SERVICE
    # Only what no binding keeps; the certificate authentication uses was never tried.
    assert result.deleted == ["stale"]
    assert {name, "wp5-old"} <= set(fg.vdoms[CUST].local)
    no_secrets(result)
