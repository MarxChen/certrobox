"""M5 WP-4e: whether an SSL Check address is the place a push changes (``app.agent.address_guard``),
and that the agent stops before any change when it is not."""

import ipaddress
from collections.abc import AsyncIterator, Mapping
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path

import pytest

from app.agent.address_guard import (
    AddressVerdict,
    Place,
    judge_place,
    name_missing,
    place_of,
)
from app.agent.protocol import AddressCheck, CheckAttempt, Outcome, Step, Verdict
from app.agent.runner import CONFIRM_WRONG_CERTIFICATE
from app.connectors.base import (
    ADDRESSES_DETAIL,
    CLIENT_SNI_DETAIL,
    FACTORY_KEY_DETAIL,
    PUBLIC_KEY_DETAIL,
    SERVES_DETAIL,
    SERVES_ELSEWHERE,
    DeviceBinding,
    DeviceInventory,
    ScopeOption,
    TargetInfo,
)
from app.probe import Target
from tests.agent_fixtures import Device, FakeConnector, Versions, make_agent, make_job

OURS, OTHER, NEW = "key-ours", "key-other", "key-new"
LEAVES = {"a" * 64: OURS, "b" * 64: OTHER, "c" * 64: NEW}
LEAF = {key: leaf for leaf, key in LEAVES.items()}
PLACE = Place(frozenset({OURS}), ("172.16.0.63:443 8000-8010", "[2001:db8::1]:443"))


def attempt(*keys: str | None, ip: str = "172.16.0.63") -> CheckAttempt:
    """One answer per key; ``None``: no answer."""
    return CheckAttempt(
        at=datetime.now(UTC),
        verdict=Verdict.MISMATCH if any(keys) else Verdict.UNREACHABLE,
        addresses=[
            AddressCheck(
                ip=ip,
                result="ok" if key else "egress_unreachable",
                leaf=None if key is None else LEAF[key],
            )
            for key in keys
        ],
    )


def confirm(ip: str | None, port: int = 443) -> Target:
    return Target("www.example.com", port, None if ip is None else ipaddress.ip_address(ip))


@pytest.mark.parametrize(
    ("ip", "port", "key", "expected"),
    [
        # K-10: an address of the virtual server, whatever it presents.
        ("172.16.0.63", 443, OTHER, AddressVerdict.OK),
        ("172.16.0.63", 8000, OTHER, AddressVerdict.OK),
        ("172.16.0.63", 8010, None, AddressVerdict.OK),
        ("2001:db8:0::1", 443, OTHER, AddressVerdict.OK),
        # K-11: another address (NAT) that presents this place's certificate, or the new one.
        ("172.16.0.99", 443, OURS, AddressVerdict.ELSEWHERE),
        ("172.16.0.63", 8443, OURS, AddressVerdict.ELSEWHERE),
        ("172.16.0.99", 443, NEW, AddressVerdict.ELSEWHERE),
        # K-12: another address with another certificate, or no answer.
        ("172.16.0.99", 443, OTHER, AddressVerdict.WRONG_ADDRESS),
        ("172.16.0.63", 8011, OTHER, AddressVerdict.WRONG_ADDRESS),
        ("172.16.0.99", 443, None, AddressVerdict.WRONG_ADDRESS),
    ],
)
def test_address_then_certificate(
    ip: str, port: int, key: str | None, expected: AddressVerdict
) -> None:
    assert judge_place(confirm(ip, port), attempt(key), LEAVES, PLACE, NEW) is expected


def test_a_factory_certificate_does_not_prove_the_address() -> None:
    """M5 WP-4h: every device has it, so another device or virtual server presents it too."""
    place = Place(frozenset({OURS, OTHER}), PLACE.addresses, factory_keys=frozenset({OTHER}))

    def judge(ip: str, key: str, new: str = NEW, where: Place = place) -> AddressVerdict:
        return judge_place(confirm(ip), attempt(key), LEAVES, where, new)

    assert judge("172.16.0.99", OTHER) is AddressVerdict.WRONG_ADDRESS
    # The place's own certificate, or an address of the place, still does.
    assert judge("172.16.0.99", OURS) is AddressVerdict.ELSEWHERE
    assert judge("172.16.0.63", OTHER) is AddressVerdict.OK
    # Not every address known: it cannot be told, as before.
    unknown = replace(place, incomplete=True)
    assert judge("172.16.0.99", OTHER, where=unknown) is AddressVerdict.OK


def test_a_name_that_resolves_to_several_addresses() -> None:
    both = attempt(OTHER)
    both.addresses.append(attempt(OTHER, ip="172.16.0.99").addresses[0])
    # The check after the push needs all of them to change.
    assert judge_place(confirm(None), both, LEAVES, PLACE, NEW) is AddressVerdict.WRONG_ADDRESS
    assert judge_place(confirm(None), attempt(OTHER), LEAVES, PLACE, NEW) is AddressVerdict.OK
    # Nothing resolved: nothing to compare.
    assert judge_place(confirm(None), attempt(), LEAVES, PLACE, NEW) is AddressVerdict.OK


def test_without_the_addresses_the_certificate_decides() -> None:
    def judge(place: Place, key: str | None) -> AddressVerdict:
        return judge_place(confirm("172.16.0.99"), attempt(key), LEAVES, place, NEW)

    for place in (
        Place(frozenset({OURS})),
        # A server whose address could not be read, or a list that was cut.
        Place(frozenset({OURS}), PLACE.addresses, incomplete=True),
    ):
        assert judge(place, OTHER) is AddressVerdict.WRONG_CERTIFICATE
        assert judge(place, OURS) is AddressVerdict.OK
        assert judge(place, None) is AddressVerdict.OK
    assert judge(Place(), OTHER) is AddressVerdict.OK
    # Bound by an earlier push already: the service may not have restarted yet.
    assert judge(Place(frozenset({NEW})), OTHER) is AddressVerdict.OK


def test_the_certificates_of_the_same_virtual_servers_belong_together() -> None:
    def option(member: int, key: str, *used_by: str, **more: str) -> ScopeOption:
        return ScopeOption(
            {"group": "g", "member": member}, {PUBLIC_KEY_DETAIL: key, **more}, used_by
        )

    listed = {ADDRESSES_DETAIL: "172.16.0.63:443;;..."}
    found = DeviceInventory(
        scopes={
            "cert_group": [
                option(1, OURS, "vs", **listed),
                option(2, NEW, "vs", **listed),
                option(3, OTHER, "another"),
                option(4, OTHER),
                option(5, NEW),
            ]
        }
    )

    def place(member: int) -> Place | None:
        return place_of(found, "cert_group", {"member": member, "group": "g"})

    assert place(1) == Place(
        frozenset({OURS, NEW}), ("172.16.0.63:443",), incomplete=True, own_key=OURS
    )
    # The factory certificate is marked, also when it is another member's (WP-4h).
    found.scopes["cert_group"] = [
        option(1, OURS, "vs"),
        option(2, OTHER, "vs", **{FACTORY_KEY_DETAIL: "1"}),
        option(4, OTHER),
    ]
    marked = place(1)
    assert marked is not None
    assert marked.factory_keys == {OTHER}
    # Used by nothing: not grouped with the others nothing uses.
    assert place(4) == Place(frozenset({OTHER}), (), incomplete=True, own_key=OTHER)
    assert place(6) is None
    # Still to be added (M5 WP-4k): the group's servers and certificates, none of its own.
    scope = {"member": 6, "group": "g"}
    added = place_of(found, "cert_group", scope, adds_entry="member")
    assert added is not None
    assert (added.public_keys, added.own_key) == ({OURS, OTHER}, None)
    assert place_of(found, "cert_group", {**scope, "group": "h"}, adds_entry="member") is None


def test_a_server_that_refuses_clients_without_a_name() -> None:
    """M5 WP-4r: known for each virtual server, and only told where every one asked does."""
    used_by = ("a", "b", "c")
    option = ScopeOption({"group": "g"}, {CLIENT_SNI_DETAIL: "enable;disable;..."}, used_by)
    found = DeviceInventory(scopes={"cert_group": [option]})

    def needs(server: str | None) -> bool:
        place = place_of(found, "cert_group", {"group": "g"}, server)
        assert place is not None
        return place.needs_name

    assert [needs(s) for s in ("a", "b", "c", None)] == [True, False, False, False]
    place = Place(needs_name=True)
    alone = Target("172.16.0.63", 443)
    assert name_missing(alone, attempt(None), place)
    assert not name_missing(alone, attempt(None), Place())
    # It answered all the same, or a name was sent.
    assert not name_missing(alone, attempt(OURS), place)
    assert not name_missing(confirm("172.16.0.63"), attempt(None), place)


# --- devices that tell the certificate's fingerprint (K-1, K-3, K-4) -------------------------


class TellingConnector(FakeConnector):
    """Reports the fingerprint of what is bound, as FortiGate, FortiWeb and Proxmox VE do."""

    reports: str = "old-object"
    details: Mapping[str, str] = {}

    async def read_binding(self, target: TargetInfo, service: str) -> DeviceBinding:
        binding = await super().read_binding(target, service)
        name = self.reports if self.device.bound in ("old-object", "stranger") else binding
        shown = name if isinstance(name, str) else self.device.bound
        return DeviceBinding(service, shown, self.device.fingerprints[shown], dict(self.details))


@pytest.fixture(scope="module")
def versions() -> Versions:
    return Versions.make()


@pytest.fixture
async def device(tmp_path: Path, versions: Versions) -> AsyncIterator[Device]:
    device = Device(tmp_path, versions)
    async with device.serve():
        yield device


async def test_stops_when_the_address_presents_another_certificate(
    versions: Versions, device: Device
) -> None:
    device.bound = "stranger"  # What the address presents; the device says "old-object".
    connector = TellingConnector(device)
    result = await make_agent(connector).run(make_job(versions, device))
    assert (result.outcome, result.code) == (Outcome.FAILED_UNCHANGED, CONFIRM_WRONG_CERTIFICATE)
    assert connector.calls == ["services", "read_binding"]
    assert [(s.step, s.ok, s.code) for s in result.steps[-1:]] == [
        (Step.PRECHECK, False, CONFIRM_WRONG_CERTIFICATE)
    ]


async def test_goes_on_when_it_cannot_tell(versions: Versions, device: Device) -> None:
    # The certificate in use.
    result = await make_agent(TellingConnector(device)).run(make_job(versions, device))
    assert result.outcome is Outcome.SUCCESS, result
    # A place that may present another one before the push (FortiWeb SNI).
    device.bound = "stranger"
    connector = TellingConnector(device)
    connector.details = {SERVES_DETAIL: SERVES_ELSEWHERE}
    result = await make_agent(connector).run(make_job(versions, device))
    assert result.outcome is Outcome.SUCCESS, result
    # No answer before the push: as before.
    device.bound = "old-object"
    device.up = False
    result = await make_agent(TellingConnector(device)).run(make_job(versions, device))
    assert result.outcome is Outcome.UNCONFIRMED, result


async def test_a_wrong_result_after_a_right_address_is_still_rolled_back(
    versions: Versions, device: Device
) -> None:
    connector = TellingConnector(device, bind_wrong=True)
    result = await make_agent(connector).run(make_job(versions, device))
    assert result.outcome is Outcome.ROLLED_BACK, result
    assert device.bound == "old-object"
