"""Revocation checks (M3 WP-3b, M3-Q14): judging OCSP responses and CRLs, and downloading them
through the egress address guard. No real network: respx answers for the pinned test address.
"""

import base64
import ipaddress
from collections.abc import Iterator
from datetime import timedelta
from urllib.parse import unquote

import httpx
import pytest
import respx
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import ocsp

from app.checker import revocation as judge
from app.checker.report import RevocationResult
from app.core.config import Settings
from app.egress import revocation
from app.egress.guard import IPAddress, Resolver
from tests import checker_fixtures as c
from tests.checker_fixtures import NOW

IP = "203.0.113.10"
HOST = "www.example.com"
OCSP_URL = "http://ocsp.example.test/ocsp"
CRL_URL = "http://crl.example.test/issuing.crl"
ROOT_CRL_URL = "http://crl.example.test/root.crl"


@pytest.fixture
def settings() -> Settings:
    return Settings(docker_network=ipaddress.ip_network("10.77.77.0/24"), master_key_file=None)


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as mock:
        yield mock


def resolve_to(*addresses: str) -> Resolver:
    async def resolver(host: str, port: int) -> list[IPAddress]:
        return [ipaddress.ip_address(a) for a in addresses]

    return resolver


def pki(**leaf: object) -> c.Pki:
    root = c.issue("Test Root CA", ca=True)
    inter = c.issue("Test Issuing CA", issuer=root, ca=True, crl_url=ROOT_CRL_URL)
    options: dict[str, object] = {
        "san": (HOST,),
        "ocsp_url": OCSP_URL,
        "crl_url": CRL_URL,
        **leaf,
    }
    end = c.issue(HOST, issuer=inter, **options)  # type: ignore[arg-type]
    return c.Pki(root, inter, end)


# --- OCSP judging --------------------------------------------------------------------------


def test_ocsp_good_revoked_unknown() -> None:
    p = pki()
    good = judge.check_ocsp(
        c.ocsp_response(p.leaf.cert, p.inter), p.leaf.cert, p.inter.cert, now=NOW
    )
    assert good.status == "good"
    revoked = judge.check_ocsp(
        c.ocsp_response(
            p.leaf.cert,
            p.inter,
            status=ocsp.OCSPCertStatus.REVOKED,
            revoked_at=NOW - timedelta(days=1),
            reason=x509.ReasonFlags.key_compromise,
        ),
        p.leaf.cert,
        p.inter.cert,
        now=NOW,
    )
    assert (revoked.status, revoked.reason) == ("revoked", "key_compromise")
    assert revoked.revoked_at == NOW - timedelta(days=1)
    unknown = judge.check_ocsp(
        c.ocsp_response(p.leaf.cert, p.inter, status=ocsp.OCSPCertStatus.UNKNOWN),
        p.leaf.cert,
        p.inter.cert,
        now=NOW,
    )
    assert (unknown.status, unknown.reason) == ("unknown", judge.OCSP_UNKNOWN)


def test_ocsp_delegated_responder_needs_ocsp_signing() -> None:
    p = pki()
    responder = c.issue(
        "OCSP Responder", issuer=p.inter, eku=(x509.oid.ExtendedKeyUsageOID.OCSP_SIGNING,)
    )
    body = c.ocsp_response(p.leaf.cert, p.inter, signer=responder, include_signer=True)
    assert judge.check_ocsp(body, p.leaf.cert, p.inter.cert, now=NOW).status == "good"
    no_eku = c.issue("OCSP Responder", issuer=p.inter)
    body = c.ocsp_response(p.leaf.cert, p.inter, signer=no_eku, include_signer=True)
    assert judge.check_ocsp(body, p.leaf.cert, p.inter.cert, now=NOW).reason == (
        judge.OCSP_BAD_SIGNATURE
    )


def test_ocsp_signed_by_someone_else() -> None:
    p, other = pki(), pki()
    body = c.ocsp_response(p.leaf.cert, p.inter, signer=other.inter, include_signer=True)
    assert judge.check_ocsp(body, p.leaf.cert, p.inter.cert, now=NOW).reason == (
        judge.OCSP_BAD_SIGNATURE
    )


def test_ocsp_stale_wrong_certificate_and_garbage() -> None:
    p = pki()
    stale = c.ocsp_response(p.leaf.cert, p.inter, next_update=NOW - timedelta(hours=1))
    assert judge.check_ocsp(stale, p.leaf.cert, p.inter.cert, now=NOW).reason == judge.OCSP_STALE
    future = c.ocsp_response(p.leaf.cert, p.inter, this_update=NOW + timedelta(hours=1))
    assert judge.check_ocsp(future, p.leaf.cert, p.inter.cert, now=NOW).reason == judge.OCSP_STALE
    old = c.ocsp_response(
        p.leaf.cert, p.inter, this_update=NOW - timedelta(days=8), next_update=None
    )
    assert judge.check_ocsp(old, p.leaf.cert, p.inter.cert, now=NOW).reason == judge.OCSP_STALE
    other_leaf = c.issue(HOST, issuer=p.inter, san=(HOST,))
    wrong = c.ocsp_response(other_leaf.cert, p.inter)
    assert judge.check_ocsp(wrong, p.leaf.cert, p.inter.cert, now=NOW).reason == (
        judge.OCSP_WRONG_CERTIFICATE
    )
    failed = ocsp.OCSPResponseBuilder.build_unsuccessful(
        ocsp.OCSPResponseStatus.TRY_LATER
    ).public_bytes(serialization.Encoding.DER)
    assert judge.check_ocsp(failed, p.leaf.cert, p.inter.cert, now=NOW).reason == (
        judge.OCSP_NOT_SUCCESSFUL
    )
    assert judge.check_ocsp(b"junk", p.leaf.cert, p.inter.cert, now=NOW).reason == (
        judge.OCSP_UNPARSEABLE
    )


def test_ocsp_get_url_or_post() -> None:
    p = pki()
    request = judge.ocsp_request(p.leaf.cert, p.inter.cert)
    url = judge.ocsp_get_url(OCSP_URL, request)
    assert url is not None
    assert base64.b64decode(unquote(url.rsplit("/", 1)[1])) == request
    assert judge.ocsp_get_url(OCSP_URL, request * 4) is None


# --- CRL judging ---------------------------------------------------------------------------


def test_crl_good_revoked_and_problems() -> None:
    p = pki()
    good = judge.check_crl(judge.load_crl(c.crl(p.inter)), p.leaf.cert, p.inter.cert, now=NOW)
    assert good.status == "good"
    listed = c.crl(p.inter, (p.leaf.cert, x509.ReasonFlags.superseded))
    revoked = judge.check_crl(judge.load_crl(listed), p.leaf.cert, p.inter.cert, now=NOW)
    assert (revoked.status, revoked.reason) == ("revoked", "superseded")
    pem = judge.load_crl(
        b"-----BEGIN X509 CRL-----\n" + base64.encodebytes(listed) + b"-----END X509 CRL-----\n"
    )
    assert judge.check_crl(pem, p.leaf.cert, p.inter.cert, now=NOW).status == "revoked"

    other = pki()
    forged = c.crl(p.inter, signer=other.inter)
    assert judge.check_crl(judge.load_crl(forged), p.leaf.cert, p.inter.cert, now=NOW).reason == (
        judge.CRL_BAD_SIGNATURE
    )
    stale = c.crl(p.inter, last_update=NOW - timedelta(days=9), next_update=NOW - timedelta(days=1))
    assert judge.check_crl(judge.load_crl(stale), p.leaf.cert, p.inter.cert, now=NOW).reason == (
        judge.CRL_STALE
    )
    wrong = judge.load_crl(c.crl(other.root))
    assert judge.check_crl(wrong, p.leaf.cert, p.inter.cert, now=NOW).reason == (
        judge.CRL_WRONG_ISSUER
    )
    assert judge.check_crl(judge.load_crl(b"junk"), p.leaf.cert, p.inter.cert, now=NOW).reason == (
        judge.CRL_UNPARSEABLE
    )


# --- downloads -----------------------------------------------------------------------------


def _ocsp_route(router: respx.MockRouter, answer: bytes | int) -> respx.Route:
    response = (
        httpx.Response(answer) if isinstance(answer, int) else httpx.Response(200, content=answer)
    )
    return router.route(host=IP, path__startswith="/ocsp").mock(return_value=response)


def _crl_route(router: respx.MockRouter, path: str, body: bytes | int) -> respx.Route:
    response = httpx.Response(body) if isinstance(body, int) else httpx.Response(200, content=body)
    return router.get(f"http://{IP}{path}").mock(return_value=response)


async def _check(
    settings: Settings,
    chains: dict[str, list[tuple[x509.Certificate, x509.Certificate | None]]],
    resolver: Resolver | None = None,
) -> dict[str, list[RevocationResult]]:
    return await revocation.check_chains(
        chains, settings=settings, resolver=resolver or resolve_to(IP), now=NOW
    )


async def test_ocsp_for_the_leaf_and_crl_for_the_intermediate(
    settings: Settings, router: respx.MockRouter
) -> None:
    p = pki()
    ocsp_route = _ocsp_route(router, c.ocsp_response(p.leaf.cert, p.inter))
    leaf_crl = _crl_route(router, "/issuing.crl", c.crl(p.inter))
    _crl_route(router, "/root.crl", c.crl(p.root))
    results = await _check(
        settings, {"a": [(p.leaf.cert, p.inter.cert), (p.inter.cert, p.root.cert)]}
    )
    assert [(r.status, r.method) for r in results["a"]] == [("good", "ocsp"), ("good", "crl")]
    assert ocsp_route.call_count == 1
    assert ocsp_route.calls[0].request.method == "GET"
    assert leaf_crl.call_count == 0


async def test_ocsp_failure_falls_back_to_crl(settings: Settings, router: respx.MockRouter) -> None:
    p = pki()
    _ocsp_route(router, 500)
    _crl_route(
        router, "/issuing.crl", c.crl(p.inter, (p.leaf.cert, x509.ReasonFlags.key_compromise))
    )
    results = await _check(settings, {"a": [(p.leaf.cert, p.inter.cert)]})
    [result] = results["a"]
    assert (result.status, result.method, result.reason) == ("revoked", "crl", "key_compromise")


async def test_unknown_ocsp_and_failing_crl_keep_the_ocsp_reason(
    settings: Settings, router: respx.MockRouter
) -> None:
    p = pki()
    _ocsp_route(router, c.ocsp_response(p.leaf.cert, p.inter, status=ocsp.OCSPCertStatus.UNKNOWN))
    _crl_route(router, "/issuing.crl", 404)
    [result] = (await _check(settings, {"a": [(p.leaf.cert, p.inter.cert)]}))["a"]
    assert (result.status, result.method, result.reason) == ("unknown", "ocsp", judge.OCSP_UNKNOWN)


async def test_no_url_no_issuer(settings: Settings) -> None:
    p = pki(ocsp_url=None, crl_url=None)
    results = await _check(settings, {"a": [(p.leaf.cert, p.inter.cert), (p.inter.cert, None)]})
    assert [r.reason for r in results["a"]] == [judge.NO_URL, judge.ISSUER_MISSING]


async def test_long_request_uses_post(settings: Settings, router: respx.MockRouter) -> None:
    long_url = "http://ocsp.example.test/ocsp/" + "x" * 300
    p = pki(ocsp_url=long_url)
    route = router.post(f"http://{IP}/ocsp/" + "x" * 300).mock(
        return_value=httpx.Response(200, content=c.ocsp_response(p.leaf.cert, p.inter))
    )
    [result] = (await _check(settings, {"a": [(p.leaf.cert, p.inter.cert)]}))["a"]
    assert result.status == "good"
    assert route.calls[0].request.headers["content-type"] == "application/ocsp-request"


async def test_crl_too_large_and_shared_download(
    settings: Settings, router: respx.MockRouter, monkeypatch: pytest.MonkeyPatch
) -> None:
    p = pki(ocsp_url=None)
    second = c.issue("api.example.com", issuer=p.inter, san=("api.example.com",), crl_url=CRL_URL)
    route = _crl_route(router, "/issuing.crl", c.crl(p.inter))
    results = await _check(
        settings,
        {"a": [(p.leaf.cert, p.inter.cert)], "b": [(second.cert, p.inter.cert)]},
    )
    assert [r.status for r in results["a"] + results["b"]] == ["good", "good"]
    assert route.call_count == 1

    monkeypatch.setattr(revocation, "CRL_MAX_BYTES", 10)
    [result] = (await _check(settings, {"a": [(p.leaf.cert, p.inter.cert)]}))["a"]
    assert result.reason == "revocation_too_large"


async def test_download_budget(settings: Settings, router: respx.MockRouter) -> None:
    root = c.issue("Root", ca=True)
    inter = c.issue("Issuing", issuer=root, ca=True)
    leaves = [
        c.issue(f"h{i}.example.com", issuer=inter, ocsp_url=OCSP_URL, san=(f"h{i}.example.com",))
        for i in range(revocation.MAX_URLS + 1)
    ]
    _ocsp_route(router, 500)
    results = await _check(settings, {"a": [(leaf.cert, inter.cert) for leaf in leaves]})
    assert results["a"][-1].reason == revocation.BUDGET_EXHAUSTED


async def test_guard_refuses_metadata_address(settings: Settings, router: respx.MockRouter) -> None:
    p = pki(crl_url=None)
    route = _ocsp_route(router, c.ocsp_response(p.leaf.cert, p.inter))
    [result] = (
        await _check(settings, {"a": [(p.leaf.cert, p.inter.cert)]}, resolve_to("169.254.169.254"))
    )["a"]
    assert (result.status, result.reason) == ("unknown", "egress_not_allowed")
    assert route.call_count == 0
