"""One outbound HTTP request with the egress rules applied.

The URL's host is resolved and checked by the guard, then the request goes to that IP with
``Host`` and TLS SNI set to the original name (so a second DNS answer cannot redirect it, and
the certificate is still verified against the name). Redirects are not followed; the body is
capped; the whole request has a timeout.
"""

import ipaddress
import json
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlsplit, urlunsplit

import httpx

from app.core.config import Settings
from app.egress.errors import (
    EGRESS_IDP_ERROR,
    EGRESS_NOT_ALLOWED,
    EGRESS_TIMEOUT,
    EGRESS_UNREACHABLE,
    EgressError,
)
from app.egress.guard import Resolver, resolve_checked
from app.egress.targets import EgressTarget

MAX_BODY_BYTES = 1024 * 1024
DEFAULT_TTL = 3600
MIN_TTL = 300
MAX_TTL = 86_400
_MAX_AGE = re.compile(r"(?:^|,)\s*max-age\s*=\s*(\d+)", re.IGNORECASE)


@dataclass(frozen=True)
class HttpResult:
    status: int
    headers: httpx.Headers
    body: bytes

    def json(self) -> Any:
        try:
            return json.loads(self.body)
        except ValueError:
            raise EgressError(EGRESS_IDP_ERROR) from None


def cache_ttl(headers: httpx.Headers) -> int:
    """Seconds to cache a document: Cache-Control max-age within [5 min, 24 h], else 1 h."""
    value = headers.get("cache-control", "")
    if "no-store" in value.lower() or "no-cache" in value.lower():
        return MIN_TTL
    match = _MAX_AGE.search(value)
    if not match:
        return DEFAULT_TTL
    return max(MIN_TTL, min(MAX_TTL, int(match.group(1))))


def pinned_url(url: str, ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> str:
    """``url`` with its host replaced by the checked address (shared with ``app.egress.aia``)."""
    parts = urlsplit(url)
    host = f"[{ip}]" if ip.version == 6 else str(ip)
    netloc = f"{host}:{parts.port}" if parts.port else host
    return urlunsplit((parts.scheme, netloc, parts.path or "/", parts.query, ""))


async def request(
    method: str,
    url: str,
    *,
    settings: Settings,
    resolver: Resolver,
    allowed: set[EgressTarget],
    data: dict[str, str] | None = None,
    auth: tuple[str, str] | None = None,
) -> HttpResult:
    try:
        target = EgressTarget.http(url)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    if target not in allowed:
        raise EgressError(EGRESS_NOT_ALLOWED)
    if target.scheme != "https" and not settings.sso_allow_insecure_http:
        raise EgressError(EGRESS_NOT_ALLOWED)
    ip = await resolve_checked(target.host, target.port, settings, resolver)
    host_header = target.host if target.port in (80, 443) else f"{target.host}:{target.port}"
    timeout = httpx.Timeout(settings.egress_timeout_seconds)
    try:
        async with (
            httpx.AsyncClient(timeout=timeout, follow_redirects=False, trust_env=False) as client,
            client.stream(
                method,
                pinned_url(url, ip),
                headers={"Host": host_header, "Accept": "application/json"},
                data=data,
                auth=auth,
                extensions={"sni_hostname": target.host},
            ) as response,
        ):
            body = bytearray()
            async for chunk in response.aiter_bytes():
                body.extend(chunk)
                if len(body) > MAX_BODY_BYTES:
                    raise EgressError(EGRESS_IDP_ERROR)
            return HttpResult(response.status_code, response.headers, bytes(body))
    except httpx.TimeoutException:
        raise EgressError(EGRESS_TIMEOUT) from None
    except httpx.HTTPError:
        raise EgressError(EGRESS_UNREACHABLE) from None
