"""Source IP comes from the TCP peer, or from X-Real-IP only when the peer is our nginx."""

import ipaddress

import pytest

from app.auth.client_ip import parse_ip, resolve_client_ip
from tests.conftest import PROXY_PEER, PROXY_SUBNET, ClientFactory
from tests.helpers import Factory

PROXIES = (ipaddress.ip_network(PROXY_SUBNET),)
SPOOF_HEADERS = [
    {"X-Forwarded-For": "192.0.2.1"},
    {"X-Real-IP": "192.0.2.1"},
    {"Forwarded": "for=192.0.2.1"},
    {"X-Forwarded-For": "192.0.2.1", "X-Real-IP": "192.0.2.1", "Forwarded": "for=192.0.2.1"},
]


@pytest.mark.parametrize("headers", SPOOF_HEADERS)
def test_forwarding_headers_from_untrusted_peer_are_ignored(headers: dict[str, str]) -> None:
    lower = {k.lower(): v for k, v in headers.items()}
    assert resolve_client_ip("203.0.113.5", lower, PROXIES) == ipaddress.ip_address("203.0.113.5")


def test_real_ip_from_trusted_proxy_is_used() -> None:
    ip = resolve_client_ip(PROXY_PEER, {"x-real-ip": "203.0.113.7"}, PROXIES)
    assert ip == ipaddress.ip_address("203.0.113.7")


def test_proxy_does_not_honour_x_forwarded_for() -> None:
    # nginx overwrites X-Real-IP; a client-supplied X-Forwarded-For chain is never parsed.
    headers = {"x-forwarded-for": "192.0.2.1", "x-real-ip": "203.0.113.7"}
    assert resolve_client_ip(PROXY_PEER, headers, PROXIES) == ipaddress.ip_address("203.0.113.7")


@pytest.mark.parametrize("bad", ["", "not-an-ip", "203.0.113.7, 192.0.2.1", "999.1.1.1"])
def test_invalid_header_from_proxy_falls_back_to_peer(bad: str) -> None:
    assert resolve_client_ip(PROXY_PEER, {"x-real-ip": bad}, PROXIES) == ipaddress.ip_address(
        PROXY_PEER
    )


def test_no_trusted_proxies_means_peer_always() -> None:
    assert resolve_client_ip(PROXY_PEER, {"x-real-ip": "203.0.113.7"}, ()) == ipaddress.ip_address(
        PROXY_PEER
    )


def test_ipv4_mapped_ipv6_is_normalised() -> None:
    assert parse_ip("::ffff:203.0.113.9") == ipaddress.ip_address("203.0.113.9")
    assert resolve_client_ip("::ffff:203.0.113.9", {}, PROXIES) == ipaddress.ip_address(
        "203.0.113.9"
    )


def test_missing_peer_is_none() -> None:
    assert resolve_client_ip(None, {"x-real-ip": "203.0.113.7"}, PROXIES) is None


@pytest.mark.parametrize("headers", SPOOF_HEADERS)
async def test_spoofed_headers_ignored_end_to_end(
    make_client: ClientFactory, factory: Factory, headers: dict[str, str]
) -> None:
    client = make_client("203.0.113.5")
    await client.post(
        "/api/auth/login", json={"username": "nobody", "password": "x"}, headers=headers
    )
    (row,) = await factory.audit("auth.login")
    assert str(row.source_ip) == "203.0.113.5"


async def test_proxied_request_records_real_client_end_to_end(
    make_client: ClientFactory, factory: Factory
) -> None:
    client = make_client(PROXY_PEER)
    await client.post(
        "/api/auth/login",
        json={"username": "nobody", "password": "x"},
        headers={"X-Real-IP": "203.0.113.7"},
    )
    (row,) = await factory.audit("auth.login")
    assert str(row.source_ip) == "203.0.113.7"
