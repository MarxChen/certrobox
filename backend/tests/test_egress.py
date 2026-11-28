"""Outbound requests from the worker: allowlist, address guard, limits and queue setup."""

import ipaddress
import logging
from collections.abc import Iterator

import httpx
import pytest
import respx

from app.core.config import Settings
from app.egress import http
from app.egress.client import AUTH_QUEUE, JOB_NAME, InlineEgressClient
from app.egress.errors import EgressError
from app.egress.guard import IPAddress, Resolver, is_blocked
from app.egress.jobs import EgressDeps, run_request
from app.egress.targets import EgressTarget
from app.worker import _HideLoginJobs, build_workers
from tests.helpers import Factory
from tests.sso_fixtures import OidcTestIdp
from tests.sso_helpers import oidc_idp, op_url

DOCKER = ipaddress.ip_network("10.77.77.0/24")


@pytest.mark.parametrize(
    ("address", "blocked"),
    [
        ("127.0.0.1", True),
        ("::1", True),
        ("169.254.169.254", True),  # cloud metadata
        ("fd00:ec2::254", True),
        ("0.0.0.0", True),  # noqa: S104 - an address under test, not a bind
        ("224.0.0.1", True),
        ("::ffff:127.0.0.1", True),
        ("10.77.77.65", True),  # the platform's own Docker range
        ("10.1.2.3", False),  # customers' on-premises IdPs are allowed
        ("192.168.10.5", False),
        ("8.8.8.8", False),
    ],
)
def test_address_guard(address: str, blocked: bool) -> None:
    assert is_blocked(ipaddress.ip_address(address), DOCKER) is blocked


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as mock:
        yield mock


def _resolve_to(address: str) -> Resolver:
    async def resolver(host: str, port: int) -> list[IPAddress]:
        return [ipaddress.ip_address(address)]

    return resolver


async def test_targets_outside_the_allowlist_are_refused(settings: Settings) -> None:
    allowed = {EgressTarget.http("https://op.example.test/token")}
    resolver = _resolve_to("203.0.113.10")
    for url in (
        "https://op.example.test/other",
        "https://evil.test/token",
        "https://op.example.test:8443/token",
        "http://op.example.test/token",
    ):
        with pytest.raises(EgressError) as exc:
            await http.request("GET", url, settings=settings, resolver=resolver, allowed=allowed)
        assert exc.value.code == "egress_not_allowed"


async def test_names_resolving_to_blocked_addresses_are_refused(settings: Settings) -> None:
    url = "https://op.example.test/jwks"
    allowed = {EgressTarget.http(url)}
    for address in ("127.0.0.1", "169.254.169.254", "10.77.77.70"):
        with pytest.raises(EgressError) as exc:
            await http.request(
                "GET",
                url,
                settings=settings,
                resolver=_resolve_to(address),
                allowed=allowed,
            )
        assert exc.value.code == "egress_not_allowed"


async def test_http_needs_the_lab_switch(settings: Settings, router: respx.MockRouter) -> None:
    url = "http://op.example.test/jwks"
    allowed = {EgressTarget.http(url)}
    resolver = _resolve_to("203.0.113.10")
    with pytest.raises(EgressError):
        await http.request("GET", url, settings=settings, resolver=resolver, allowed=allowed)
    router.get("http://203.0.113.10/jwks").mock(return_value=httpx.Response(200, json={}))
    lab = settings.model_copy(update={"sso_allow_insecure_http": True})
    result = await http.request("GET", url, settings=lab, resolver=resolver, allowed=allowed)
    assert result.status == 200


async def test_redirects_are_not_followed_and_bodies_are_capped(
    settings: Settings, router: respx.MockRouter
) -> None:
    resolver = _resolve_to("203.0.113.10")
    redirect = "https://op.example.test/moved"
    big = "https://op.example.test/big"
    router.get("https://203.0.113.10/moved").mock(
        return_value=httpx.Response(302, headers={"Location": "http://169.254.169.254/"})
    )
    router.get("https://203.0.113.10/big").mock(
        return_value=httpx.Response(200, content=b"x" * (http.MAX_BODY_BYTES + 1))
    )
    allowed = {EgressTarget.http(redirect), EgressTarget.http(big)}
    moved = await http.request(
        "GET", redirect, settings=settings, resolver=resolver, allowed=allowed
    )
    assert moved.status == 302  # returned as is; callers treat it as an error
    with pytest.raises(EgressError) as exc:
        await http.request("GET", big, settings=settings, resolver=resolver, allowed=allowed)
    assert exc.value.code == "sso_idp_error"


@pytest.mark.parametrize(
    ("header", "ttl"),
    [
        ("", 3600),
        ("max-age=7200", 7200),
        ("public, max-age=10", 300),
        ("max-age=999999", 86_400),
        ("no-store", 300),
    ],
)
def test_cache_ttl(header: str, ttl: int) -> None:
    headers = httpx.Headers({"Cache-Control": header} if header else {})
    assert http.cache_ttl(headers) == ttl


async def test_requests_name_a_purpose_not_a_url(
    factory: Factory, egress: InlineEgressClient, router: respx.MockRouter
) -> None:
    """The worker derives targets itself; unknown purposes / sources are refused."""
    acme = await factory.tenant("Acme")
    op = OidcTestIdp()
    idp = await oidc_idp(factory, op, acme)
    assert egress.deps is not None
    deps: EgressDeps = egress.deps
    for payload in (
        {"idp_id": str(idp.id), "purpose": "fetch", "params": {"url": "http://169.254.169.254"}},
        {"idp_id": "00000000-0000-0000-0000-000000000000", "purpose": "oidc_discovery"},
        {"idp_id": str(idp.id), "purpose": "oidc_token"},  # no discovery cached yet
        {"url": "https://evil.test"},
    ):
        with pytest.raises(EgressError) as exc:
            await run_request(deps, payload)
        assert exc.value.code == "egress_not_allowed"
    # A discovery document naming another issuer is refused.
    router.get(op_url(op, "/.well-known/openid-configuration")).mock(
        return_value=httpx.Response(200, json={**op.discovery, "issuer": "https://evil.test"})
    )
    with pytest.raises(EgressError) as exc:
        await run_request(deps, {"idp_id": str(idp.id), "purpose": "oidc_discovery"})
    assert exc.value.code == "oidc_issuer_mismatch"


def test_login_queue_has_its_own_worker(settings: Settings) -> None:
    custom = settings.model_copy(update={"worker_max_jobs": 4, "auth_worker_max_jobs": 7})
    deps = EgressDeps(None, None, custom)  # type: ignore[arg-type]
    general, auth = build_workers(custom, deps)
    assert general.queue_name != AUTH_QUEUE
    assert auth.queue_name == AUTH_QUEUE
    assert general.max_jobs == 4
    assert auth.max_jobs == 7
    assert set(auth.functions) == {JOB_NAME}
    assert JOB_NAME not in general.functions
    # Login jobs are never retried and their results are not logged.
    assert auth.max_tries == 1
    assert auth.log_results is False


def test_login_job_lines_are_kept_out_of_the_log() -> None:
    hide = _HideLoginJobs()
    secret_line = logging.LogRecord(
        "arq.worker", logging.INFO, "", 0, "%s(%s)", (JOB_NAME, "code=abc"), None
    )
    other = logging.LogRecord("arq.worker", logging.INFO, "", 0, "ping()", (), None)
    assert hide.filter(secret_line) is False
    assert hide.filter(other) is True
