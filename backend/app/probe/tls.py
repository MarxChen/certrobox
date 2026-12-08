"""Connect to a server and record what it sends (02 §5.2 steps 1-2).

For every address the name resolves to (at most ``MAX_ADDRESSES``), each checked by the
caller's address guard before connecting:

1. one TLS handshake, TLS 1.0 and up, every cipher (old devices must still be inspectable),
   SNI = the name; the server's certificate is **not** verified, only collected in the order
   it was sent (``get_unverified_chain()``);
2. ``GET /`` on that connection for the status, ``Server``, redirect target and page title;
3. one handshake per TLS version (1.0-1.3) for the versions the server accepts.

A handshake the server resets (no TLS alert) is tried once more after a short pause.

Connections go straight to the checked address (no proxy). Every step has its own time limit,
and the whole probe a deadline; what did not finish in time is reported as such.
"""

import asyncio
import contextlib
import html
import ipaddress
import re
import ssl
import warnings
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from urllib.parse import urlsplit

from app.egress.errors import EgressError
from app.probe.result import (
    HANDSHAKE_FAILED,
    NO_CERTIFICATE,
    NOT_ALLOWED,
    OK,
    PROTOCOLS,
    TIMEOUT,
    UNREACHABLE,
    AddressResult,
    HttpInfo,
    ProbeResult,
    ProtocolSupport,
    SentCert,
)
from app.probe.target import IPAddress, Target

Resolver = Callable[[str, int], Awaitable[list[IPAddress]]]
# True when the address must not be connected to (the platform itself, metadata, ...).
Blocked = Callable[[IPAddress], bool]

MAX_ADDRESSES = 8
MAX_CONNECTIONS = 8
HANDSHAKE_SECONDS = 10.0
HTTP_SECONDS = 5.0
HTTP_MAX_BYTES = 64 * 1024
CHAIN_MAX = 20
CERT_MAX_BYTES = 64 * 1024
TEXT_MAX = 200
DEADLINE_SECONDS = 60.0
CLOSE_SECONDS = 1.0
USER_AGENT = "CertRoboX-Probe"
RETRY_DELAY_SECONDS = 0.5
# The alert slot when the connection was reset or closed during the handshake (no TLS alert).
CONNECTION_RESET = "connection_reset"

_VERSIONS: dict[str, ssl.TLSVersion] = {
    "tls1_0": ssl.TLSVersion.TLSv1,
    "tls1_1": ssl.TLSVersion.TLSv1_1,
    "tls1_2": ssl.TLSVersion.TLSv1_2,
    "tls1_3": ssl.TLSVersion.TLSv1_3,
}
_AVAILABLE: dict[str, bool] = {
    "tls1_0": ssl.HAS_TLSv1,
    "tls1_1": ssl.HAS_TLSv1_1,
    "tls1_2": ssl.HAS_TLSv1_2,
    "tls1_3": ssl.HAS_TLSv1_3,
}
# OpenSSL reasons that mean "this client cannot offer it", not "the server refused it".
_LOCAL_REASONS = frozenset({"no_protocols_available", "no_ciphers_available"})

_STATUS = re.compile(rb"^HTTP/\d(?:\.\d)? (\d{3})")
_TITLE = re.compile(rb"<title[^>]*>(.*?)</title\s*>", re.IGNORECASE | re.DOTALL)
_SPACE = re.compile(r"\s+")


class _Failure(Exception):
    def __init__(self, code: str, alert: str | None = None) -> None:
        super().__init__(code)
        self.code = code
        self.alert = alert


def client_context(version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    """A context that accepts anything the server offers (``version`` pins one version)."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    # Security level 0: old key sizes and ciphers too. The probe only looks; WP-3 judges.
    ctx.set_ciphers("ALL:@SECLEVEL=0")
    with warnings.catch_warnings():
        # Python warns that TLS 1.0 / 1.1 are deprecated: offering them is the point here.
        warnings.simplefilter("ignore", DeprecationWarning)
        if version is None:
            ctx.minimum_version = ssl.TLSVersion.TLSv1
            ctx.maximum_version = ssl.TLSVersion.MAXIMUM_SUPPORTED
        else:
            ctx.minimum_version = version
            ctx.maximum_version = version
    return ctx


def _alert(exc: ssl.SSLError) -> str | None:
    reason = getattr(exc, "reason", None)
    return reason.lower()[:TEXT_MAX] if isinstance(reason, str) else None


async def _close(writer: asyncio.StreamWriter) -> None:
    writer.close()
    with contextlib.suppress(Exception):
        await asyncio.wait_for(writer.wait_closed(), CLOSE_SECONDS)


async def _connect(
    ip: IPAddress, target: Target, ctx: ssl.SSLContext, connect_timeout: float
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """TCP to the checked address, then the TLS handshake. Raises _Failure(code)."""
    try:
        async with asyncio.timeout(connect_timeout):
            reader, writer = await asyncio.open_connection(str(ip), target.port)
    except TimeoutError:
        raise _Failure(TIMEOUT) from None
    except OSError:
        raise _Failure(UNREACHABLE) from None
    try:
        # Our own limit: asyncio's ssl_handshake_timeout ends in ConnectionAbortedError, which
        # would read as "the server refused"; it is only a backstop here.
        async with asyncio.timeout(HANDSHAKE_SECONDS):
            await writer.start_tls(
                ctx, server_hostname=target.sni, ssl_handshake_timeout=HANDSHAKE_SECONDS + 5
            )
    except ssl.SSLError as exc:
        await _close(writer)
        raise _Failure(HANDSHAKE_FAILED, _alert(exc)) from None
    except TimeoutError:
        await _close(writer)
        raise _Failure(TIMEOUT) from None
    except OSError:
        # Reset or closed during the handshake: what servers often do for an unwanted version,
        # and what some servers or middleboxes do now and then.
        await _close(writer)
        raise _Failure(HANDSHAKE_FAILED, CONNECTION_RESET) from None
    return reader, writer


async def _connect_retrying(
    ip: IPAddress, target: Target, ctx: ssl.SSLContext, connect_timeout: float
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    """``_connect``, once more after a reset during the handshake. Some servers reset now and
    then (badssl.com from crx-dev: 3 of 12 handshakes, from the host's openssl too); one reset
    must not read as a failed handshake or an unsupported version."""
    try:
        return await _connect(ip, target, ctx, connect_timeout)
    except _Failure as failure:
        if failure.alert != CONNECTION_RESET:
            raise
    await asyncio.sleep(RETRY_DELAY_SECONDS)
    return await _connect(ip, target, ctx, connect_timeout)


def _clean(value: str | None) -> str | None:
    if value is None:
        return None
    text = _SPACE.sub(" ", "".join(c for c in value if c.isprintable() or c.isspace())).strip()
    return text[:TEXT_MAX] or None


def _location(value: str) -> str | None:
    try:
        parts = urlsplit(value.strip())
    except ValueError:
        return None
    return _clean(f"{parts.netloc}{parts.path}")


def parse_http(data: bytes) -> HttpInfo | None:
    """Status, ``Server``, redirect host and path, ``<title>``; None when it is not HTTP."""
    status = _STATUS.match(data)
    if status is None:
        return None
    head, _, body = data.partition(b"\r\n\r\n")
    server: str | None = None
    location: str | None = None
    for line in head.split(b"\r\n")[1:]:
        name, sep, value = line.partition(b":")
        if not sep:
            continue
        key = name.strip().lower()
        text = value.decode("latin-1")
        if key == b"server" and server is None:
            server = _clean(text)
        elif key == b"location" and location is None:
            location = _location(text)
    title = None
    match = _TITLE.search(body)
    if match is not None:
        title = _clean(html.unescape(match.group(1).decode("utf-8", "replace")))
    return HttpInfo(status=int(status.group(1)), server=server, location=location, title=title)


def _host_header(target: Target) -> str:
    host = f"[{target.host}]" if ":" in target.host else target.host
    return host if target.port == 443 else f"{host}:{target.port}"


async def _http(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter, target: Target
) -> HttpInfo | None:
    request = (
        f"GET / HTTP/1.1\r\nHost: {_host_header(target)}\r\nUser-Agent: {USER_AGENT}\r\n"
        "Accept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    )
    data = b""
    with contextlib.suppress(TimeoutError, OSError, ssl.SSLError):
        async with asyncio.timeout(HTTP_SECONDS):
            writer.write(request.encode("ascii"))
            await writer.drain()
            while len(data) < HTTP_MAX_BYTES:
                chunk = await reader.read(HTTP_MAX_BYTES - len(data))
                if not chunk:
                    break
                data += chunk
                if b"</title" in data.lower():
                    break
    return parse_http(data)


def _chain(writer: asyncio.StreamWriter) -> tuple[list[SentCert], bool]:
    sslobj = writer.get_extra_info("ssl_object")
    raw = sslobj.get_unverified_chain() if sslobj is not None else None
    certs = [bytes(der) for der in (raw or [])]
    kept = [SentCert.from_der(der) for der in certs[:CHAIN_MAX] if len(der) <= CERT_MAX_BYTES]
    return kept, len(kept) < len(certs)


async def _main(
    ip: IPAddress,
    target: Target,
    connect_timeout: float,
    limit: asyncio.Semaphore,
    details: bool = True,
) -> AddressResult:
    async with limit:
        try:
            reader, writer = await _connect_retrying(ip, target, client_context(), connect_timeout)
        except _Failure as failure:
            return AddressResult(ip=str(ip), result=failure.code, alert=failure.alert)
        try:
            sslobj = writer.get_extra_info("ssl_object")
            version = sslobj.version() if sslobj is not None else None
            cipher = sslobj.cipher()[0] if sslobj is not None and sslobj.cipher() else None
            chain, truncated = _chain(writer)
            http = await _http(reader, writer, target) if details else None
        finally:
            await _close(writer)
    return AddressResult(
        ip=str(ip),
        result=OK if chain else NO_CERTIFICATE,
        tls_version=version,
        cipher=cipher,
        chain=chain,
        chain_truncated=truncated,
        http=http,
    )


async def _protocol(
    ip: IPAddress,
    target: Target,
    name: str,
    connect_timeout: float,
    limit: asyncio.Semaphore,
    deadline: float,
) -> ProtocolSupport:
    if not _AVAILABLE[name]:
        return "unknown"
    try:
        ctx = client_context(_VERSIONS[name])
    except (ValueError, ssl.SSLError):
        return "unknown"
    try:
        async with asyncio.timeout_at(deadline), limit:
            _, writer = await _connect_retrying(ip, target, ctx, connect_timeout)
            await _close(writer)
    except TimeoutError:
        return "unknown"
    except _Failure as failure:
        if failure.code != HANDSHAKE_FAILED or failure.alert in _LOCAL_REASONS:
            return "unknown"
        return "unsupported"
    return "supported"


async def _address(
    ip: IPAddress,
    target: Target,
    connect_timeout: float,
    limit: asyncio.Semaphore,
    deadline: float,
    details: bool = True,
) -> AddressResult:
    try:
        async with asyncio.timeout_at(deadline):
            main = await _main(ip, target, connect_timeout, limit, details)
    except TimeoutError:
        return AddressResult(ip=str(ip), result=TIMEOUT)
    if main.result != OK or not details:
        return main
    support = await asyncio.gather(
        *(_protocol(ip, target, name, connect_timeout, limit, deadline) for name in PROTOCOLS)
    )
    return main.model_copy(update={"protocols": dict(zip(PROTOCOLS, support, strict=True))})


def _normalize(ip: IPAddress) -> IPAddress:
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


async def probe(
    target: Target,
    *,
    resolver: Resolver,
    blocked: Blocked,
    connect_timeout: float,
    deadline_seconds: float = DEADLINE_SECONDS,
    details: bool = True,
) -> ProbeResult:
    """Probe every address of ``target``. Never raises for network problems: each address
    carries its own result, and ``error`` says why there was nothing to connect to.

    ``details=False`` (the crx-agent's checks before and after a push, M4): only the main
    handshake and the chain; no ``GET /`` and no per-version handshakes. A device restarting
    its service after a push is checked several times, and needs nothing else."""
    started = datetime.now(UTC)

    def done(
        addresses: list[AddressResult], skipped: list[str], error: str | None = None
    ) -> ProbeResult:
        return ProbeResult(
            host=target.host,
            port=target.port,
            ip=None if target.ip is None else str(target.ip),
            sni=target.sni,
            started_at=started,
            finished_at=datetime.now(UTC),
            addresses=addresses,
            skipped_addresses=skipped,
            error=error,
        )

    if target.ip is not None:
        found: list[IPAddress] = [target.ip]
    elif target.host_ip is not None:
        found = [target.host_ip]
    else:
        try:
            found = await resolver(target.host, target.port)
        except (EgressError, OSError):
            return done([], [], UNREACHABLE)
    addresses = list(dict.fromkeys(_normalize(ip) for ip in found))
    if not addresses:
        return done([], [], UNREACHABLE)
    tried, skipped = addresses[:MAX_ADDRESSES], addresses[MAX_ADDRESSES:]

    loop = asyncio.get_running_loop()
    deadline = loop.time() + deadline_seconds
    limit = asyncio.Semaphore(MAX_CONNECTIONS)

    async def one(ip: IPAddress) -> AddressResult:
        if blocked(ip):
            return AddressResult(ip=str(ip), result=NOT_ALLOWED)
        return await _address(ip, target, connect_timeout, limit, deadline, details)

    results = await asyncio.gather(*(one(ip) for ip in tried))
    return done(list(results), [str(ip) for ip in skipped])
