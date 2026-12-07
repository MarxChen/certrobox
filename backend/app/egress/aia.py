"""AIA (caIssuers) downloads for chain completion (M2 WP-5), run by the worker only.

Starting from one certificate, follow its Authority Information Access "CA Issuers" URLs
upwards and return the certificates found. Nothing here reads or writes the database; the API
checks every certificate returned (WP-2 policy, signatures) before using it.

Network policy (M2-Q22 P2, docs/decisions.md "M2 WP-5"):

- The address guard of ``app.egress.guard`` applies: loopback, link-local / cloud metadata,
  multicast, unspecified, reserved addresses and the platform's Docker range are refused;
  private ranges (RFC 1918 / ULA) are allowed. Addresses embedding an IPv4 address
  (IPv4-mapped, NAT64 ``64:ff9b::/96``) are also checked by that IPv4 address. Every address
  a name resolves to must pass; the request goes to the checked address with ``Host`` and SNI
  set to the original name (no second DNS answer).
- ``http`` and ``https`` only; other schemes (``ldap://``) are skipped.
- At most ``MAX_REDIRECTS`` redirects, each hop checked again; at most ``MAX_RESPONSE_BYTES``
  per response; ``CRX_EGRESS_TIMEOUT_SECONDS`` per request and ``JOB_SECONDS`` in all.
- At most ``MAX_URLS`` URLs fetched and ``MAX_DEPTH`` levels; stops at a self-signed
  certificate. The content decides the format (DER, PEM, PKCS#7), not ``Content-Type``.
- No proxy (``trust_env=False``).

Results carry fixed codes and host names only, never response content.
"""

import asyncio
import ipaddress
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any
from urllib.parse import urljoin, urlsplit

import httpx
from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import AuthorityInformationAccessOID

from app.certs.parse import fingerprint
from app.core.config import Settings
from app.egress.errors import EGRESS_NOT_ALLOWED, EgressError
from app.egress.guard import IPAddress, Resolver, is_blocked
from app.egress.http import pinned_url
from app.egress.targets import EgressTarget

MAX_URLS = 5
MAX_DEPTH = 5
MAX_REDIRECTS = 3
MAX_RESPONSE_BYTES = 256 * 1024
JOB_SECONDS = 30.0
# Certificates kept from all responses together (a PKCS#7 bundle may hold several).
MAX_CERTIFICATES = 16
# Longest URL repeated in a result (URLs come from certificates).
URL_RECORD_MAX = 512

OK = "ok"
UNSUPPORTED_SCHEME = "aia_unsupported_scheme"
NOT_ALLOWED = EGRESS_NOT_ALLOWED
UNREACHABLE = "egress_unreachable"
TIMEOUT = "egress_timeout"
HTTP_ERROR = "aia_http_error"
TOO_LARGE = "aia_too_large"
UNPARSEABLE = "aia_unparseable"
TOO_MANY_REDIRECTS = "aia_too_many_redirects"

NAT64 = ipaddress.ip_network("64:ff9b::/96")
_SCHEMES = frozenset({"http", "https"})
_REDIRECTS = frozenset({301, 302, 303, 307, 308})


class AiaFailure(Exception):
    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


@dataclass(frozen=True)
class AiaAttempt:
    url: str
    host: str | None
    code: str

    def as_dict(self) -> dict[str, str | None]:
        return {"url": self.url, "host": self.host, "code": self.code}


@dataclass(frozen=True)
class AiaResult:
    certificates: tuple[x509.Certificate, ...]
    attempts: tuple[AiaAttempt, ...]

    def to_payload(self) -> dict[str, Any]:
        """What the job returns over the queue: DER certificates and the attempts."""
        return {
            "certificates": [c.public_bytes(serialization.Encoding.DER) for c in self.certificates],
            "attempts": [a.as_dict() for a in self.attempts],
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "AiaResult":
        """The API side: parse the job's answer again; anything malformed is dropped."""
        certs: list[x509.Certificate] = []
        for der in payload.get("certificates", [])[:MAX_CERTIFICATES]:
            if isinstance(der, bytes):
                certs.extend(parse_certificates(der)[:1])
        attempts = [
            AiaAttempt(str(a.get("url", ""))[:URL_RECORD_MAX], a.get("host"), str(a.get("code")))
            for a in payload.get("attempts", [])
            if isinstance(a, dict)
        ]
        return cls(tuple(certs), tuple(attempts))


# --- addresses -----------------------------------------------------------------------------


def embedded_ipv4(ip: IPAddress) -> ipaddress.IPv4Address | None:
    """The IPv4 address an IPv6 address carries (IPv4-mapped or NAT64), if any."""
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return ip.ipv4_mapped
        if ip in NAT64:
            return ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
    return None


def address_blocked(ip: IPAddress, settings: Settings) -> bool:
    inner = embedded_ipv4(ip)
    return is_blocked(ip, settings.docker_network) or (
        inner is not None and is_blocked(inner, settings.docker_network)
    )


async def _checked_address(
    host: str, port: int, settings: Settings, resolver: Resolver
) -> IPAddress:
    try:
        literal: IPAddress | None = ipaddress.ip_address(host)
    except ValueError:
        literal = None
    if literal is not None:
        addresses = [literal]
    else:
        try:
            addresses = await resolver(host, port)
        except EgressError:
            raise AiaFailure(UNREACHABLE) from None
    if not addresses:
        raise AiaFailure(UNREACHABLE)
    if any(address_blocked(a, settings) for a in addresses):
        raise AiaFailure(NOT_ALLOWED)
    first = addresses[0]
    if isinstance(first, ipaddress.IPv6Address) and first.ipv4_mapped is not None:
        return first.ipv4_mapped
    return first


# --- content -------------------------------------------------------------------------------


def parse_certificates(body: bytes) -> list[x509.Certificate]:
    """Certificates in a response (DER, PEM or PKCS#7, by content); [] when none parse."""
    try:
        if b"-----BEGIN " in body:
            try:
                certs = x509.load_pem_x509_certificates(body)
            except ValueError:
                certs = pkcs7.load_pem_pkcs7_certificates(body)
        else:
            try:
                certs = [x509.load_der_x509_certificate(body)]
            except ValueError:
                certs = pkcs7.load_der_pkcs7_certificates(body)
    except (ValueError, UnsupportedAlgorithm):
        return []
    usable = []
    for cert in certs:
        try:
            # Parsed lazily by cryptography: fail here rather than while building the chain.
            _ = cert.subject, cert.issuer, cert.extensions
        except ValueError:
            continue
        usable.append(cert)
    return usable


def ca_issuer_urls(cert: x509.Certificate) -> list[str]:
    try:
        aia = cert.extensions.get_extension_for_class(x509.AuthorityInformationAccess).value
    except (x509.ExtensionNotFound, ValueError):
        return []
    return [
        d.access_location.value
        for d in aia
        if d.access_method == AuthorityInformationAccessOID.CA_ISSUERS
        and isinstance(d.access_location, x509.UniformResourceIdentifier)
    ]


def _host(url: str) -> str | None:
    try:
        return urlsplit(url).hostname
    except ValueError:
        return None


def _scheme(url: str) -> str:
    try:
        return urlsplit(url).scheme
    except ValueError:
        return ""


# --- requests ------------------------------------------------------------------------------


async def _request(
    url: str,
    target: EgressTarget,
    ip: IPAddress,
    settings: Settings,
    max_bytes: int,
    timeout_seconds: float | None,
    post: tuple[bytes, str] | None = None,
) -> tuple[int, str | None, bytes]:
    name = f"[{target.host}]" if ":" in target.host else target.host
    host_header = name if target.port in (80, 443) else f"{name}:{target.port}"
    timeout = httpx.Timeout(timeout_seconds or settings.egress_timeout_seconds)
    headers = {"Host": host_header, "Accept": "*/*"}
    if post is not None:
        headers["Content-Type"] = post[1]
    try:
        async with (
            httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False) as client,
            client.stream(
                "POST" if post is not None else "GET",
                pinned_url(url, ip),
                headers=headers,
                content=post[0] if post is not None else None,
                extensions={"sni_hostname": target.host},
            ) as response,
        ):
            if response.status_code in _REDIRECTS:
                return response.status_code, response.headers.get("location"), b""
            if response.status_code != 200:
                return response.status_code, None, b""
            length = response.headers.get("content-length", "")
            if length.isdigit() and int(length) > max_bytes:
                raise AiaFailure(TOO_LARGE)
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > max_bytes:
                    raise AiaFailure(TOO_LARGE)
            return 200, None, bytes(body)
    except httpx.TimeoutException:
        raise AiaFailure(TIMEOUT) from None
    except (httpx.InvalidURL, UnicodeError):
        # URLs come from certificates: a malformed one is refused, never sent as is.
        raise AiaFailure(NOT_ALLOWED) from None
    except httpx.HTTPError:
        raise AiaFailure(UNREACHABLE) from None


async def fetch(
    url: str,
    settings: Settings,
    resolver: Resolver,
    *,
    max_bytes: int = MAX_RESPONSE_BYTES,
    timeout_seconds: float | None = None,
    post: tuple[bytes, str] | None = None,
) -> bytes:
    """One URL, following up to MAX_REDIRECTS redirects, each hop checked by the address guard.
    Raises AiaFailure(code).

    Also used for trust store downloads (M3 WP-1, ``app.truststore.refresh``), with a larger
    size cap and timeout; those URLs are fixed in code, never taken from a request. And for
    revocation checks (M3 WP-3b, ``app.egress.revocation``): ``post`` is (body, content type)
    for an OCSP request sent by POST; redirects keep the method.
    """
    for _ in range(MAX_REDIRECTS + 1):
        if _scheme(url) not in _SCHEMES:
            raise AiaFailure(UNSUPPORTED_SCHEME)
        try:
            target = EgressTarget.http(url)
        except ValueError:
            raise AiaFailure(NOT_ALLOWED) from None
        ip = await _checked_address(target.host, target.port, settings, resolver)
        status, location, body = await _request(
            url, target, ip, settings, max_bytes, timeout_seconds, post
        )
        if status in _REDIRECTS:
            try:
                url = urljoin(url, location or "")
            except ValueError:
                raise AiaFailure(HTTP_ERROR) from None
            if not location:
                raise AiaFailure(HTTP_ERROR)
            continue
        if status != 200:
            raise AiaFailure(HTTP_ERROR)
        return body
    raise AiaFailure(TOO_MANY_REDIRECTS)


async def fetch_issuers(
    start: x509.Certificate, *, settings: Settings, resolver: Resolver
) -> AiaResult:
    """Follow caIssuers upwards from ``start`` (the top of the chain known so far)."""
    deadline = asyncio.get_running_loop().time() + JOB_SECONDS
    found: dict[str, x509.Certificate] = {}
    attempts: list[AiaAttempt] = []
    fetched = 0
    current = start
    for _ in range(MAX_DEPTH):
        if current.subject == current.issuer:
            break  # self-signed: the root
        issuer: x509.Certificate | None = None
        for url in ca_issuer_urls(current):
            record = url[:URL_RECORD_MAX]
            if _scheme(url) not in _SCHEMES:
                attempts.append(AiaAttempt(record, _host(url), UNSUPPORTED_SCHEME))
                continue
            if fetched >= MAX_URLS:
                break
            fetched += 1
            try:
                async with asyncio.timeout_at(deadline):
                    body = await fetch(url, settings, resolver)
            except TimeoutError:
                attempts.append(AiaAttempt(record, _host(url), TIMEOUT))
                return _result(found, attempts)
            except AiaFailure as exc:
                attempts.append(AiaAttempt(record, _host(url), exc.code))
                continue
            certs = parse_certificates(body)
            if not certs:
                attempts.append(AiaAttempt(record, _host(url), UNPARSEABLE))
                continue
            attempts.append(AiaAttempt(record, _host(url), OK))
            for cert in certs:
                if len(found) < MAX_CERTIFICATES:
                    found.setdefault(fingerprint(cert), cert)
            issuer = next((c for c in certs if c.subject == current.issuer), None)
            if issuer is not None:
                break
        if issuer is None:
            break
        current = issuer
    return _result(found, attempts)


def _result(found: dict[str, x509.Certificate], attempts: Sequence[AiaAttempt]) -> AiaResult:
    return AiaResult(tuple(found.values()), tuple(attempts))
