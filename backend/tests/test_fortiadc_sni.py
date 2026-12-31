"""FortiADC: a certificate added to a group beside the others, picked by server name (M5 WP-4k
K-1..K-9), against the in-process fake, whose answers follow write probe 6 (8.0.4, 2026-12-29).

The four scenarios of ``.claude/rules/connectors.md`` run for the push that adds the member.
"""

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

import pytest
from cryptography import x509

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
)
from app.agent.runner import (
    BINDING_VERIFIED,
    CONFIRM_NAME_NOT_COVERED,
    CONFIRM_NAME_TAKEN,
    CONFIRM_SERVER_UNREACHABLE,
    ENTRY_TAKEN,
    FORCED_CHECK_FAILED,
    SHARED_CHECK_FAILED,
)
from app.connectors.base import (
    DEVICE_API_ERROR,
    DEVICE_REJECTED,
    SERIAL_DETAIL,
    ConnectorError,
    TargetInfo,
)
from app.connectors.devices import DeviceDefinition
from app.connectors.fortiadc import DEFINITION, GROUP_DETAIL
from tests import cert_fixtures as cf
from tests import test_fortiadc_connector as base
from tests.agent_fixtures import Versions
from tests.fortiadc_fake import (
    FACTORY,
    GLOBAL,
    GROUP,
    MARKER,
    NO_DEFAULT,
    PROFILE,
    ROOT,
    FakeFortiADC,
    member,
)
from tests.test_fortiadc_connector import (
    MEMBERS,
    Scope,
    agent,
    cert_material,
    connector,
    no_secrets,
    spec,
    target,
    writes,
)

adc = base.adc
versions = base.versions

SHOP = "shop.example.org"
SCOPE: dict[str, str | int] = {"group": GROUP, "member": 2, "vdom": ROOT}
NOTHING = BindingRecord(service="cert_group")


def add_named(adc: FakeFortiADC, name: str, cn: str, *san: str, vdom: str = ROOT) -> None:
    key = cf.ec_key()
    leaf = cf.make_cert(cn, key.public_key(), issuer_key=key, san=san or None)
    adc.add_local(name, leaf, key, vdom=vdom)


@pytest.fixture
def shop(adc: FakeFortiADC) -> FakeFortiADC:
    """The group's default certificate is for another domain."""
    add_named(adc, "shop", SHOP, SHOP)
    adc.root.groups[GROUP].members = {"1": member("shop")}
    return adc


def adding(adc: FakeFortiADC, scope: Scope = SCOPE) -> TargetInfo:
    info = target(adc, scope)
    return TargetInfo(**{**vars(info), "adds_entry": "member"})


def job(
    versions: Versions,
    adc: FakeFortiADC,
    *,
    cert: x509.Certificate | None = None,
    scope: Scope = SCOPE,
    confirm: str | None = None,
    entry_objects: Sequence[str] = (),
    faults: Sequence[Fault] = (),
    port: int | None = None,
) -> JobMessage:
    now = datetime.now(UTC)
    return JobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-fortiadc-sni",
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        push=PushPayload(
            target=spec(adc, scope, port=port).model_copy(update={"adds_entry": "member"}),
            service="cert_group",
            confirm=confirm or adc.confirm(),
            material=versions.material(cert=cert),
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
            faults=list(faults),
            entry_objects=list(entry_objects),
        ),
    )


def removal(
    versions: Versions, adc: FakeFortiADC, objects: Sequence[str], *, confirm: str | None = None
) -> RemoveJobMessage:
    now = datetime.now(UTC)
    return RemoveJobMessage(
        job_id=uuid.uuid4(),
        issued_at=now,
        deadline=now + timedelta(minutes=10),
        remove=RemovePayload(
            target=spec(adc, SCOPE).model_copy(update={"adds_entry": "member"}),
            service="cert_group",
            confirm=confirm,
            fingerprints=[versions.material().fingerprint],
            default=NOTHING,
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
            objects=list(objects),
        ),
    )


async def pushed(versions: Versions, adc: FakeFortiADC) -> str:
    result = await agent().run(job(versions, adc))
    assert result.outcome is Outcome.SUCCESS, result
    assert result.uploaded is not None
    return str(result.uploaded.object_name)


def untouched(adc: FakeFortiADC) -> bool:
    return adc.root.groups[GROUP].members == {"1": member("shop")}


def test_only_the_certificate_group_takes_entries() -> None:
    assert dict(DEFINITION.adds_entry) == {"cert_group": "member"}
    values = {name: getattr(DEFINITION, name) for name in DEFINITION.__dataclass_fields__}
    for wrong in ({"cert_group": "number"}, {"management": "member"}):
        with pytest.raises(ValueError, match="adds_entry"):
            DeviceDefinition(**{**values, "adds_entry": wrong})


# --- the push -------------------------------------------------------------------------------------


async def test_push_adds_a_member(shop: FakeFortiADC, versions: Versions) -> None:
    before = shop.serving(SHOP).fingerprint
    result = await agent().run(job(versions, shop))
    assert (result.outcome, result.code) == (Outcome.SUCCESS, None), result
    assert result.previous is not None
    assert result.previous.object_name is None
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    # K-3: only one more, not the default one.
    assert shop.root.groups[GROUP].members == {
        "1": member("shop"),
        "2": member(name, result.uploaded.details[GROUP_DETAIL], default=False),
    }
    assert writes(shop)[-1] == ("POST", MEMBERS)
    # The other domain, and clients that send no name, are served as before.
    assert {shop.serving(n).fingerprint for n in (SHOP, "unknown.example", None)} == {before}
    no_secrets(result)


async def test_forced_past_an_address_the_device_refuses(
    shop: FakeFortiADC, versions: Versions
) -> None:
    """M5 WP-4t (T-2): the virtual server refuses clients without a domain, so the SSL Check
    cannot pass; the member and its certificate values, read back, decide."""
    shop.root.client_sni[PROFILE] = "enable"
    address = f"127.0.0.1:{shop.service_port}"
    refused = await agent().run(job(versions, shop, confirm=address))
    assert refused.outcome is Outcome.FAILED_UNCHANGED, refused
    assert writes(shop) == []

    message = job(versions, shop, confirm=address)
    forced = message.push.model_copy(update={"force": True})
    result = await agent().run(message.model_copy(update={"push": forced}))
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert FORCED_CHECK_FAILED in result.warnings
    assert result.uploaded is not None
    assert result.current is not None
    assert result.current.object_name == result.uploaded.object_name
    assert result.current.details[SERIAL_DETAIL]
    assert set(shop.root.groups[GROUP].members) == {"1", "2"}
    no_secrets(result)


async def test_rolled_back(shop: FakeFortiADC, versions: Versions) -> None:
    result = await agent().run(job(versions, shop, faults=[Fault.POSTCHECK_MISMATCH]))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert untouched(shop)


async def test_rollback_failed(shop: FakeFortiADC, versions: Versions) -> None:
    shop.refuse = {("DELETE", MEMBERS): -23}
    result = await agent().run(job(versions, shop, faults=[Fault.POSTCHECK_MISMATCH]))
    assert result.outcome is Outcome.ROLLBACK_FAILED, result
    assert set(shop.root.groups[GROUP].members) == {"1", "2"}


async def test_unreachable_before_the_push(
    shop: FakeFortiADC, versions: Versions, unused_tcp_port: int
) -> None:
    result = await agent().run(job(versions, shop, port=unused_tcp_port))
    assert result.outcome is Outcome.FAILED_UNCHANGED, result
    assert writes(shop) == []


async def test_a_group_without_a_default(shop: FakeFortiADC, versions: Versions) -> None:
    """K-4: the device answers "no default certificate" to a member it has added or deleted."""
    shop.root.groups[GROUP].members["1"]["default"] = "disable"
    name = await pushed(versions, shop)
    assert shop.root.groups[GROUP].members["2"]["local_cert"] == name
    result = await agent().run_remove(removal(versions, shop, [name]))
    assert result.outcome is Outcome.WRITTEN_UNCONFIRMED, result
    assert set(shop.root.groups[GROUP].members) == {"1"}


@pytest.mark.parametrize("number", [NO_DEFAULT, 0])
async def test_an_answer_without_a_member_is_a_failure(
    shop: FakeFortiADC, versions: Versions, number: int
) -> None:
    shop.refuse = {("POST", MEMBERS): number}
    result = await agent().run(job(versions, shop))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, DEVICE_API_ERROR), result
    assert untouched(shop)


async def test_a_lost_answer(shop: FakeFortiADC, versions: Versions) -> None:
    shop.drop_on_bind = True
    await pushed(versions, shop)


async def test_a_certificate_the_group_has_already(shop: FakeFortiADC, versions: Versions) -> None:
    """-156. ``upload`` finds the certificate of an earlier push, another member uses it."""
    uploaded = await connector().upload(
        adding(shop), "cert_group", cert_material(versions.material())
    )
    shop.root.groups[GROUP].members["1"] = member(uploaded.object_name)
    with pytest.raises(ConnectorError) as caught:
        await connector().bind(adding(shop), "cert_group", uploaded)
    assert caught.value.code == DEVICE_REJECTED
    assert "already" in str(caught.value.detail)
    assert set(shop.root.groups[GROUP].members) == {"1"}


async def test_the_next_push_replaces_its_own_member(
    shop: FakeFortiADC, versions: Versions
) -> None:
    first = await agent().run(job(versions, shop, cert=versions.old))
    assert first.outcome is Outcome.SUCCESS, first
    assert first.uploaded is not None
    name = str(first.uploaded.object_name)
    renewed = await agent().run(job(versions, shop, entry_objects=[name]))
    assert renewed.outcome is Outcome.SUCCESS, renewed
    assert renewed.previous is not None
    assert renewed.previous.object_name == name
    assert set(shop.root.groups[GROUP].members) == {"1", "2"}
    # A failed one puts the certificate before it back, it does not take the member away.
    again = job(
        versions,
        shop,
        cert=versions.old,
        entry_objects=[name],
        faults=[Fault.POSTCHECK_MISMATCH],
    )
    shop.member(number="2")["local_cert"] = name
    result = await agent().run(again)
    assert result.outcome is Outcome.ALREADY_CURRENT, result
    renew = job(versions, shop, entry_objects=[name], faults=[Fault.POSTCHECK_MISMATCH])
    result = await agent().run(renew)
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert shop.member(number="2")["local_cert"] == name


# --- refused before any change --------------------------------------------------------------------


async def test_the_number_was_taken_meanwhile(shop: FakeFortiADC, versions: Versions) -> None:
    add_named(shop, "by-hand", "mail.example.org", "mail.example.org")
    held = member("by-hand", default=False)
    shop.root.groups[GROUP].members["2"] = dict(held)
    result = await agent().run(job(versions, shop))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, ENTRY_TAKEN), result
    assert (result.steps[-1].step, result.steps[-1].detail) == (Step.READ_BINDING, "by-hand")
    # Nor does the Connector itself change it.
    for call in (
        connector().upload(adding(shop), "cert_group", cert_material(versions.material())),
        connector().rollback(
            adding(shop), "cert_group", await connector().read_binding(target(shop), "cert_group")
        ),
    ):
        with pytest.raises(ConnectorError) as caught:
            await call
        assert caught.value.code == DEVICE_REJECTED
    assert shop.member(number="2") == held
    assert writes(shop) == []


@pytest.mark.parametrize(
    ("cn", "san"),
    [
        ("www.example.com", ("www.example.com",)),
        ("other", ("*.EXAMPLE.com",)),
        ("www.example.com", ("other.example",)),  # The unit also goes by the CN.
    ],
)
async def test_the_domain_has_a_certificate_already(
    shop: FakeFortiADC, versions: Versions, cn: str, san: tuple[str, ...]
) -> None:
    """K-6: the device would go on with the one it has."""
    add_named(shop, "present", cn, *san)
    shop.root.groups[GROUP].members["3"] = member("present", default=False)
    result = await agent().run(job(versions, shop))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, CONFIRM_NAME_TAKEN), result
    assert "www.example.com" in str(result.steps[-1].detail)
    assert writes(shop) == []


async def test_the_address_needs_a_domain_of_the_certificate(
    shop: FakeFortiADC, versions: Versions
) -> None:
    """K-5: with another name the device presents another certificate."""
    for name in (SHOP, "127.0.0.1"):
        address = f"{name}@127.0.0.1:{shop.service_port}"
        if name == "127.0.0.1":
            address = f"127.0.0.1:{shop.service_port}"
        result = await agent().run(job(versions, shop, confirm=address))
        assert (result.outcome, result.code) == (
            Outcome.FAILED_UNCHANGED,
            CONFIRM_NAME_NOT_COVERED,
        ), result
    assert writes(shop) == []

    # Another virtual server shares the group: the address does not hold it back (WP-4u).
    shop.root.servers["second-vs"] = PROFILE
    result = await agent().run(job(versions, shop, confirm=address))
    assert (result.outcome, result.warnings) == (
        Outcome.WRITTEN_UNCONFIRMED,
        [SHARED_CHECK_FAILED],
    ), result


async def test_a_binding_that_replaces_still_needs_its_member(
    shop: FakeFortiADC, versions: Versions
) -> None:
    with pytest.raises(ConnectorError) as caught:
        await connector().read_binding(target(shop, SCOPE), "cert_group")
    assert caught.value.detail == "group member not found"
    now = await connector().read_binding(adding(shop), "cert_group")
    assert now.object_name is None


# --- taking it off --------------------------------------------------------------------------------


async def test_remove_deletes_only_the_added_member(shop: FakeFortiADC, versions: Versions) -> None:
    """K-7."""
    for address in (shop.confirm(), None):
        name = await pushed(versions, shop)
        result = await agent().run_remove(removal(versions, shop, [name], confirm=address))
        expected = Outcome.SUCCESS if address else Outcome.WRITTEN_UNCONFIRMED
        assert result.outcome is expected, result
        assert result.deleted == [name]
        assert untouched(shop)
        assert set(shop.root.local) == {"shop"}
        assert shop.root.ca_groups == {}


async def test_remove_with_client_sni_required(shop: FakeFortiADC, versions: Versions) -> None:
    """WP-4s: without a certificate for the domain the device refuses the handshake. The member
    is gone, so the certificate is deleted all the same."""
    name = await pushed(versions, shop)
    shop.root.client_sni[PROFILE] = "enable"
    message = removal(versions, shop, [name], confirm=shop.confirm())
    result = await agent().run_remove(message)
    assert (result.outcome, result.code) == (Outcome.WRITTEN_UNCONFIRMED, BINDING_VERIFIED), result
    assert (result.deleted, result.warnings) == ([name], [CONFIRM_SERVER_UNREACHABLE])
    # S-2: one refusal is enough.
    assert result.postcheck is not None
    assert len(result.postcheck.attempts) == 1
    assert untouched(shop)
    assert set(shop.root.local) == {"shop"}


async def test_remove_leaves_a_member_that_was_changed_since(
    shop: FakeFortiADC, versions: Versions
) -> None:
    name = await pushed(versions, shop)
    add_named(shop, "by-hand", "mail.example.org", "mail.example.org")
    shop.member(number="2").update({"local_cert": "by-hand", "intermediate_cag": ""})
    result = await agent().run_remove(removal(versions, shop, [name]))
    assert (result.outcome, result.code) == (Outcome.SUCCESS, None), result
    assert shop.member(number="2")["local_cert"] == "by-hand"
    assert set(shop.root.local) == {"shop", "by-hand"}


async def test_remove_when_the_member_is_gone_already(
    shop: FakeFortiADC, versions: Versions
) -> None:
    name = await pushed(versions, shop)
    del shop.root.groups[GROUP].members["2"]
    result = await agent().run_remove(removal(versions, shop, [name]))
    assert result.outcome is Outcome.SUCCESS, result
    assert untouched(shop)
    assert set(shop.root.local) == {"shop"}


# --- virtual domains ------------------------------------------------------------------------------


@pytest.mark.parametrize("vdom", ["vd-a", GLOBAL])
async def test_in_a_vdom_and_in_a_global_group(
    adc: FakeFortiADC, versions: Versions, vdom: str
) -> None:
    adc.enable_vdoms("vd-a")
    group = "shared-group"
    adc.serve_vdom = "vd-a"
    add_named(adc, "shop", SHOP, SHOP, vdom=vdom)
    view = adc.views[vdom]
    view.groups[group] = type(adc.root.groups[GROUP])({"1": member("shop")})
    adc.views["vd-a"].profiles[base.PROFILE] = group
    scope: Scope = {"group": group, "member": 2, "vdom": vdom}
    result = await agent().run(job(versions, adc, scope=scope))
    assert result.outcome is Outcome.SUCCESS, result
    assert result.uploaded is not None
    name = str(result.uploaded.object_name)
    assert view.groups[group].members["2"]["local_cert"] == name
    assert view.local[name].comments == MARKER
    assert adc.root.groups[GROUP].members == {"1": member(FACTORY)}
