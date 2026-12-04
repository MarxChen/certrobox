"""AIA downloads for chain completion (M2 WP-5): network policy, limits and formats.

No real network: respx answers for the pinned test address and resolvers are local functions
(the numeric host names use the system resolver, which parses them without any lookup).
"""

import asyncio
import ipaddress
from collections.abc import Iterator

import httpx
import pytest
import respx
from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.core.config import Settings
from app.egress import aia
from app.egress.guard import IPAddress, Resolver, system_resolver
from app.egress.jobs import AiaFetchRequest
from tests import cert_fixtures as cf

IP = "203.0.113.10"
INTER_URL = "http://ca.example.test/inter.crt"
ROOT_URL = "http://ca.example.test/root.crt"


@pytest.fixture
def aia_settings() -> Settings:
    return Settings(docker_network=ipaddress.ip_network("10.77.77.0/24"), master_key_file=None)


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as mock:
        yield mock


def _resolve_to(*addresses: str) -> Resolver:
    async def resolver(host: str, port: int) -> list[IPAddress]:
        return [ipaddress.ip_address(a) for a in addresses]

    return resolver


def _pki(
    leaf_aia: tuple[str, ...] = (INTER_URL,), inter_aia: tuple[str, ...] = (ROOT_URL,)
) -> tuple[x509.Certificate, x509.Certificate, x509.Certificate]:
    root_key, inter_key, leaf_key = cf.ec_key(), cf.ec_key(), cf.ec_key()
    root = cf.make_cert(
        "AIA Root CA", root_key.public_key(), issuer_key=root_key, ca=True, san=None
    )
    inter = cf.make_cert(
        "AIA Issuing CA",
        inter_key.public_key(),
        issuer=root,
        issuer_key=root_key,
        ca=True,
        san=None,
        aia=inter_aia,
    )
    leaf = cf.make_cert(
        "www.example.com", leaf_key.public_key(), issuer=inter, issuer_key=inter_key, aia=leaf_aia
    )
    return root, inter, leaf


def _pinned(path: str, address: str) -> str:
    host = f"[{address}]" if ":" in address else address
    return f"http://{host}{path}"


async def _walk(
    start: x509.Certificate, settings: Settings, resolver: Resolver | None = None
) -> aia.AiaResult:
    return await aia.fetch_issuers(start, settings=settings, resolver=resolver or _resolve_to(IP))


def _codes(result: aia.AiaResult) -> list[str]:
    return [a.code for a in result.attempts]


# --- walking up ----------------------------------------------------------------------------


async def test_two_levels_up_to_the_root(aia_settings: Settings, router: respx.MockRouter) -> None:
    root, inter, leaf = _pki()
    inter_route = router.get(f"http://{IP}/inter.crt").mock(
        return_value=httpx.Response(200, content=cf.der(inter))
    )
    router.get(f"http://{IP}/root.crt").mock(return_value=httpx.Response(200, content=cf.der(root)))
    result = await _walk(leaf, aia_settings)
    assert result.certificates == (inter, root)
    assert [(a.host, a.code) for a in result.attempts] == [
        ("ca.example.test", "ok"),
        ("ca.example.test", "ok"),
    ]
    # Connected to the checked address, named by Host; no proxy settings are read.
    assert inter_route.calls.last.request.headers["host"] == "ca.example.test"


async def test_one_level_and_stops_at_a_self_signed_certificate(
    aia_settings: Settings, router: respx.MockRouter
) -> None:
    root, inter, _ = _pki()
    route = router.get(f"http://{IP}/root.crt").mock(
        return_value=httpx.Response(200, content=cf.der(root))
    )
    result = await _walk(inter, aia_settings)
    assert result.certificates == (root,)
    assert route.call_count == 1
    # The root itself is never followed further.
    assert (await _walk(root, aia_settings)).attempts == ()


@pytest.mark.parametrize("encoding", ["pem", "p7b_der", "p7b_pem"])
async def test_content_decides_the_format(
    aia_settings: Settings, router: respx.MockRouter, encoding: str
) -> None:
    root, inter, leaf = _pki(inter_aia=())
    body = {
        "pem": cf.pem(inter),
        "p7b_der": cf.p7b(inter, root, encoding=serialization.Encoding.DER),
        "p7b_pem": cf.p7b(inter, encoding=serialization.Encoding.PEM),
    }[encoding]
    # A misleading Content-Type does not matter.
    router.get(f"http://{IP}/inter.crt").mock(
        return_value=httpx.Response(200, content=body, headers={"Content-Type": "text/html"})
    )
    result = await _walk(leaf, aia_settings)
    assert inter in result.certificates
    assert _codes(result) == ["ok"]


async def test_unparseable_and_http_errors(
    aia_settings: Settings, router: respx.MockRouter
) -> None:
    *_, leaf = _pki(leaf_aia=("http://a.test/x.crt", "http://b.test/y.crt"), inter_aia=())
    router.get(f"http://{IP}/x.crt").mock(return_value=httpx.Response(200, content=b"<html>"))
    router.get(f"http://{IP}/y.crt").mock(return_value=httpx.Response(404))
    result = await _walk(leaf, aia_settings)
    assert result.certificates == ()
    assert _codes(result) == ["aia_unparseable", "aia_http_error"]


async def test_later_urls_are_tried_until_the_issuer_is_found(
    aia_settings: Settings, router: respx.MockRouter
) -> None:
    _, inter, leaf = _pki(
        leaf_aia=("ldap://ldap.example.test/cn=ca", "http://down.test/a.crt", INTER_URL),
        inter_aia=(),
    )
    router.get(f"http://{IP}/a.crt").mock(side_effect=httpx.ConnectError("refused"))
    router.get(f"http://{IP}/inter.crt").mock(
        return_value=httpx.Response(200, content=cf.der(inter))
    )
    result = await _walk(leaf, aia_settings)
    assert result.certificates == (inter,)
    assert [(a.host, a.code) for a in result.attempts] == [
        ("ldap.example.test", "aia_unsupported_scheme"),
        ("down.test", "egress_unreachable"),
        ("ca.example.test", "ok"),
    ]


async def test_at_most_five_urls(aia_settings: Settings, router: respx.MockRouter) -> None:
    urls = tuple(f"http://ca.example.test/{n}.crt" for n in range(7))
    _, _, leaf = _pki(leaf_aia=urls)
    route = router.get(url__regex=rf"http://{IP}/\d\.crt").mock(return_value=httpx.Response(500))
    result = await _walk(leaf, aia_settings)
    assert route.call_count == aia.MAX_URLS == 5
    assert _codes(result) == ["aia_http_error"] * 5


async def test_at_most_five_levels(aia_settings: Settings, router: respx.MockRouter) -> None:
    """A long ladder of CAs, each pointing at the next: the walk stops after five."""
    keys = [cf.ec_key() for _ in range(8)]
    top = cf.make_cert("CA 7", keys[7].public_key(), issuer_key=keys[7], ca=True, san=None)
    certs = [top]
    for n in range(6, -1, -1):
        parent = certs[0]
        certs.insert(
            0,
            cf.make_cert(
                f"CA {n}",
                keys[n].public_key(),
                issuer=parent,
                issuer_key=keys[n + 1],
                ca=True,
                san=None,
                aia=(f"http://ca.example.test/{n + 1}.crt",),
            ),
        )
    for n, cert in enumerate(certs):
        router.get(f"http://{IP}/{n}.crt").mock(
            return_value=httpx.Response(200, content=cf.der(cert))
        )
    result = await _walk(certs[0], aia_settings)
    assert result.certificates == tuple(certs[1:6])
    assert len(result.attempts) == aia.MAX_DEPTH == 5


# --- network policy (M2-Q22 P2) -------------------------------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "::1",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",  # NAT64 form of 127.0.0.1
        "169.254.169.254",
        "fd00:ec2::254",
        "0.0.0.0",  # noqa: S104 - an address under test, not a bind
        "224.0.0.1",
        "10.77.77.70",  # the platform's own Docker range
    ],
)
async def test_blocked_addresses(
    aia_settings: Settings, router: respx.MockRouter, address: str
) -> None:
    catch_all = router.route().mock(return_value=httpx.Response(200))
    # Both as the name's resolved address and as a literal host in the URL.
    literal = f"[{address}]" if ":" in address else address
    for url, resolver in (
        ("http://ca.example.test/inter.crt", _resolve_to(address)),
        (f"http://{literal}/inter.crt", _resolve_to(IP)),
    ):
        with pytest.raises(aia.AiaFailure) as exc:
            await aia.fetch(url, aia_settings, resolver)
        assert exc.value.code == "egress_not_allowed"
    assert not catch_all.called


async def test_one_blocked_answer_blocks_the_name(aia_settings: Settings) -> None:
    with pytest.raises(aia.AiaFailure) as exc:
        await aia.fetch(INTER_URL, aia_settings, _resolve_to("203.0.113.20", "127.0.0.1"))
    assert exc.value.code == "egress_not_allowed"


@pytest.mark.parametrize("host", ["localhost", "2130706433", "0x7f000001", "017700000001"])
async def test_numeric_and_local_names_resolve_to_blocked_addresses(
    aia_settings: Settings, host: str
) -> None:
    with pytest.raises(aia.AiaFailure) as exc:
        await aia.fetch(f"http://{host}/ca.crt", aia_settings, system_resolver)
    assert exc.value.code == "egress_not_allowed"


@pytest.mark.parametrize("address", ["10.1.2.3", "172.16.0.9", "192.168.10.5", "fd12:3456::1"])
async def test_private_ranges_are_allowed(
    aia_settings: Settings, router: respx.MockRouter, address: str
) -> None:
    """M2-Q22 P2: on-premises CAs publish on private addresses."""
    _, inter, _ = _pki()
    router.get(_pinned("/inter.crt", address)).mock(
        return_value=httpx.Response(200, content=cf.der(inter))
    )
    body = await aia.fetch("http://pki.corp.test/inter.crt", aia_settings, _resolve_to(address))
    assert body == cf.der(inter)


def test_embedded_ipv4() -> None:
    assert aia.embedded_ipv4(ipaddress.ip_address("64:ff9b::a01:203")) == ipaddress.ip_address(
        "10.1.2.3"
    )
    assert aia.embedded_ipv4(ipaddress.ip_address("::ffff:10.0.0.1")) == ipaddress.ip_address(
        "10.0.0.1"
    )
    assert aia.embedded_ipv4(ipaddress.ip_address("2001:db8::1")) is None


@pytest.mark.parametrize(
    "url",
    ["ldap://ldap.example.test/cn=ca", "ftp://ca.example.test/ca.crt", "file:///etc/hosts"],
)
async def test_other_schemes_are_skipped(aia_settings: Settings, url: str) -> None:
    with pytest.raises(aia.AiaFailure) as exc:
        await aia.fetch(url, aia_settings, _resolve_to(IP))
    assert exc.value.code == "aia_unsupported_scheme"


async def test_malformed_urls_do_not_stop_the_walk(
    aia_settings: Settings, router: respx.MockRouter
) -> None:
    _, inter, leaf = _pki(
        leaf_aia=("http://[::1", "http://ca.example.test:99999/x", INTER_URL), inter_aia=()
    )
    router.get(f"http://{IP}/inter.crt").mock(
        return_value=httpx.Response(200, content=cf.der(inter))
    )
    result = await _walk(leaf, aia_settings)
    assert result.certificates == (inter,)
    assert _codes(result)[-1] == "ok"
    assert len(result.attempts) == 3


async def test_credentials_in_the_url_are_refused(aia_settings: Settings) -> None:
    with pytest.raises(aia.AiaFailure) as exc:
        await aia.fetch("http://user:pw@ca.example.test/ca.crt", aia_settings, _resolve_to(IP))
    assert exc.value.code == "egress_not_allowed"


# --- redirects, size, time -------------------------------------------------------------------


def _redirects(router: respx.MockRouter, hops: int, final: bytes) -> None:
    for n in range(hops):
        router.get(f"http://{IP}/r{n}").mock(
            return_value=httpx.Response(302, headers={"Location": f"/r{n + 1}"})
        )
    router.get(f"http://{IP}/r{hops}").mock(return_value=httpx.Response(200, content=final))


async def test_three_redirects_are_followed(
    aia_settings: Settings, router: respx.MockRouter
) -> None:
    _redirects(router, 3, b"cert")
    assert await aia.fetch("http://ca.example.test/r0", aia_settings, _resolve_to(IP)) == b"cert"


async def test_four_redirects_are_refused(aia_settings: Settings, router: respx.MockRouter) -> None:
    _redirects(router, 4, b"cert")
    with pytest.raises(aia.AiaFailure) as exc:
        await aia.fetch("http://ca.example.test/r0", aia_settings, _resolve_to(IP))
    assert exc.value.code == "aia_too_many_redirects"


@pytest.mark.parametrize(
    ("location", "code"),
    [
        ("http://127.0.0.1/ca.crt", "egress_not_allowed"),
        ("http://169.254.169.254/latest/meta-data/", "egress_not_allowed"),
        ("ldap://ldap.example.test/cn=ca", "aia_unsupported_scheme"),
    ],
)
async def test_every_redirect_is_checked_again(
    aia_settings: Settings, router: respx.MockRouter, location: str, code: str
) -> None:
    router.get(f"http://{IP}/moved").mock(
        return_value=httpx.Response(301, headers={"Location": location})
    )
    with pytest.raises(aia.AiaFailure) as exc:
        await aia.fetch("http://ca.example.test/moved", aia_settings, _resolve_to(IP))
    assert exc.value.code == code


async def test_redirect_to_a_name_resolving_to_a_blocked_address(
    aia_settings: Settings, router: respx.MockRouter
) -> None:
    async def resolver(host: str, port: int) -> list[IPAddress]:
        return [ipaddress.ip_address("127.0.0.1" if host == "evil.test" else IP)]

    router.get(f"http://{IP}/moved").mock(
        return_value=httpx.Response(302, headers={"Location": "http://evil.test/x"})
    )
    with pytest.raises(aia.AiaFailure) as exc:
        await aia.fetch("http://ca.example.test/moved", aia_settings, resolver)
    assert exc.value.code == "egress_not_allowed"


async def test_responses_are_capped(aia_settings: Settings, router: respx.MockRouter) -> None:
    router.get(f"http://{IP}/big").mock(
        return_value=httpx.Response(200, content=b"x" * (aia.MAX_RESPONSE_BYTES + 1))
    )
    router.get(f"http://{IP}/fits").mock(
        return_value=httpx.Response(200, content=b"x" * aia.MAX_RESPONSE_BYTES)
    )
    with pytest.raises(aia.AiaFailure) as exc:
        await aia.fetch("http://ca.example.test/big", aia_settings, _resolve_to(IP))
    assert exc.value.code == "aia_too_large"
    body = await aia.fetch("http://ca.example.test/fits", aia_settings, _resolve_to(IP))
    assert len(body) == aia.MAX_RESPONSE_BYTES


async def test_request_timeout(aia_settings: Settings, router: respx.MockRouter) -> None:
    router.get(f"http://{IP}/slow").mock(side_effect=httpx.ReadTimeout("slow"))
    with pytest.raises(aia.AiaFailure) as exc:
        await aia.fetch("http://ca.example.test/slow", aia_settings, _resolve_to(IP))
    assert exc.value.code == "egress_timeout"


async def test_the_whole_walk_has_a_time_limit(
    aia_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(aia, "JOB_SECONDS", 0.05)

    async def slow(host: str, port: int) -> list[IPAddress]:
        await asyncio.sleep(5)
        return [ipaddress.ip_address(IP)]

    _, _, leaf = _pki(leaf_aia=(INTER_URL, "http://second.test/x.crt"))
    result = await _walk(leaf, aia_settings, slow)
    # Stops at the first URL that ran out of time; the second one is never tried.
    assert _codes(result) == ["egress_timeout"]


# --- queue payloads ---------------------------------------------------------------------------


def test_job_takes_a_version_id_only() -> None:
    with pytest.raises(ValueError, match="version_id"):
        AiaFetchRequest.model_validate({"url": "http://169.254.169.254/"})
    with pytest.raises(ValueError, match=r"(?i)extra"):
        AiaFetchRequest.model_validate(
            {"version_id": "0190a8a4-0000-7000-8000-000000000000", "url": "http://x.test/"}
        )


def test_payload_round_trip_drops_malformed_entries() -> None:
    root, inter, _ = _pki()
    sent = aia.AiaResult((inter, root), (aia.AiaAttempt(INTER_URL, "ca.example.test", "ok"),))
    payload = sent.to_payload()
    payload["certificates"].append(b"not a certificate")
    payload["attempts"].append("junk")
    received = aia.AiaResult.from_payload(payload)
    assert received == sent
