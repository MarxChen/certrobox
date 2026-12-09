"""Pinned HTTPS connections for Connectors that talk to a management API (M4-Q16).

Moved out of the Proxmox VE Connector (WP-5b) in WP-6 (W6-g) so Proxmox VE and FortiGate share
one implementation; the behaviour is unchanged.

Every connection goes to ``address`` (the agent's checked IP literal) whatever the URL's host,
which stays the device's name for SNI and Host. Right after the TLS handshake, before any byte
of the HTTP request (and so the credential) is sent, the leaf certificate the server presents is
compared with the pins; any other certificate closes the connection with ``PinMismatch``.
"""

import hashlib
import ssl
from collections.abc import Iterable
from typing import Any

import httpcore
import httpx


class PinMismatch(Exception):
    """The server's certificate is not pinned; nothing was sent."""


def _leaf_fingerprint(stream: httpcore.AsyncNetworkStream) -> str | None:
    sslobj = stream.get_extra_info("ssl_object")
    if sslobj is None:
        return None
    der = sslobj.getpeercert(binary_form=True)
    return None if der is None else hashlib.sha256(der).hexdigest()


class _PinnedStream(httpcore.AsyncNetworkStream):
    # The ``timeout`` parameters are httpcore's interface (ASYNC109 is disabled per method).

    def __init__(self, inner: httpcore.AsyncNetworkStream, pins: frozenset[str]) -> None:
        self._inner = inner
        self._pins = pins

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:  # noqa: ASYNC109
        return await self._inner.read(max_bytes, timeout)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:  # noqa: ASYNC109
        await self._inner.write(buffer, timeout)

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> httpcore.AsyncNetworkStream:
        stream = await self._inner.start_tls(ssl_context, server_hostname, timeout)
        if _leaf_fingerprint(stream) not in self._pins:
            await stream.aclose()
            raise PinMismatch
        return stream

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    """Connects to one address whatever the URL's host, and checks the pins after TLS."""

    def __init__(self, address: str, port: int, pins: frozenset[str]) -> None:
        self._inner = httpcore.AnyIOBackend()
        self._address = address
        self._port = port
        self._pins = pins

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        if port != self._port:
            raise PinMismatch
        stream = await self._inner.connect_tcp(
            self._address, self._port, timeout, local_address, socket_options
        )
        return _PinnedStream(stream, self._pins)

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise PinMismatch

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def _unverified_context() -> ssl.SSLContext:
    # The pins replace certificate verification: a device's management certificate is often
    # self-signed or issued by a private CA.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class PinnedTransport(httpx.AsyncHTTPTransport):
    """httpx transport whose connections go to ``address`` and must present a pinned leaf.

    httpx has no hook between the TLS handshake and the request, so the connection pool is
    replaced by one with a checking network backend (httpx 0.28 / httpcore 1.x)."""

    def __init__(self, address: str, port: int, pins: Iterable[str]) -> None:
        super().__init__(retries=0)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=_unverified_context(),
            max_connections=2,
            http1=True,
            http2=False,
            network_backend=_PinnedBackend(address, port, frozenset(pins)),
        )


def url_host(host: str) -> str:
    """``host`` as it goes into a URL (IPv6 literals in brackets)."""
    return f"[{host}]" if ":" in host else host
