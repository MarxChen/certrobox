"""TLS probe (M3 WP-2) against TLS servers started in this test process.

The servers listen on 127.0.0.1, which the real address guard blocks, so these tests pass a
guard that lets the test address through; the real guard has its own tests below (no
connection is made for a blocked address). No external network.
"""

import asyncio
import contextlib
import ipaddress
import socket
import ssl
import struct
import uuid
import warnings
from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from redis.exceptions import ConnectionError as RedisConnectionError

from app.core.config import Settings
from app.egress.client import (
    PROBE_JOB_NAME,
    PROBE_WAIT_SECONDS,
    ArqEgressClient,
    InlineEgressClient,
)
from app.egress.errors import EgressError
from app.egress.guard import IPAddress
from app.egress.jobs import EgressDeps, run_probe
from app.probe import ProbeResult, parse_target, probe
from app.probe import tls as probe_tls
from app.probe.result import PROTOCOLS, AddressResult
from app.worker import PROBE_JOB_TIMEOUT_SECONDS, build_workers
from tests import cert_fixtures as cf

LOCAL = ipaddress.ip_address("127.0.0.1")
HTML = (
    b"HTTP/1.1 200 OK\r\nServer: nginx/1.25.3\r\nContent-Type: text/html\r\n"
    b"Connection: close\r\n\r\n<html><head><title>\n  Login &amp; Portal\n</title></head></html>"
)


def allow_all(ip: IPAddress) -> bool:
    return False


def resolve_to(*addresses: str) -> Callable[[str, int], Any]:
    calls: list[tuple[str, int]] = []

    async def resolver(host: str, port: int) -> list[IPAddress]:
        calls.append((host, port))
        return [ipaddress.ip_address(a) for a in addresses]

    resolver.calls = calls  # type: ignore[attr-defined]
    return resolver


async def no_resolver(host: str, port: int) -> list[IPAddress]:
    raise AssertionError("the resolver must not be called")


# --- test servers --------------------------------------------------------------------------


def _write_identity(
    tmp: Path, chain: list[x509.Certificate], key: ec.EllipticCurvePrivateKey
) -> tuple[Path, Path]:
    name = uuid.uuid4().hex
    cert_file, key_file = tmp / f"{name}.crt", tmp / f"{name}.pem"
    cert_file.write_bytes(cf.pem(*chain))
    key_file.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_file, key_file


def server_context(
    tmp: Path,
    chain: list[x509.Certificate],
    key: ec.EllipticCurvePrivateKey,
    versions: tuple[ssl.TLSVersion, ssl.TLSVersion] | None = None,
) -> ssl.SSLContext:
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*_write_identity(tmp, chain, key))
    if versions is not None:
        ctx.set_ciphers("ALL:@SECLEVEL=0")
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", DeprecationWarning)
            ctx.minimum_version, ctx.maximum_version = versions
    return ctx


@dataclass
class Server:
    port: int
    seen_sni: list[str | None] = field(default_factory=list)


@contextlib.asynccontextmanager
async def tls_server(
    ctx: ssl.SSLContext | None, http: bytes | None = HTML, *, raw: bytes | None = None
) -> AsyncIterator[Server]:
    """``ctx`` None: a plain TCP server that writes ``raw`` (or nothing) and waits."""
    state = Server(port=0)
    if ctx is not None:

        def remember(sslobj: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> None:
            state.seen_sni.append(name)

        if ctx.sni_callback is None:
            ctx.sni_callback = remember

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            if raw is not None:
                writer.write(raw)
                await writer.drain()
            if ctx is None:
                await asyncio.sleep(30)
            if http is not None:
                async with asyncio.timeout(2):
                    await reader.readuntil(b"\r\n\r\n")
                writer.write(http)
                await writer.drain()
        writer.close()

    server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=ctx)
    state.port = server.sockets[0].getsockname()[1]
    try:
        yield state
    finally:
        server.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(server.wait_closed(), 2)


async def run(text: str, resolver: Any = None, **kwargs: Any) -> ProbeResult:
    return await probe(
        parse_target(text),
        resolver=resolver or resolve_to("127.0.0.1"),
        blocked=kwargs.pop("blocked", allow_all),
        connect_timeout=2.0,
        **kwargs,
    )


def only(result: ProbeResult) -> AddressResult:
    assert result.error is None
    assert len(result.addresses) == 1
    return result.addresses[0]


def sha(cert: x509.Certificate) -> str:
    import hashlib

    return hashlib.sha256(cf.der(cert)).hexdigest()


@pytest.fixture
def pki() -> cf.Hierarchy:
    return cf.hierarchy()


# --- handshake and chain -------------------------------------------------------------------


async def test_chain_in_sent_order_with_http(tmp_path: Path, pki: cf.Hierarchy) -> None:
    ctx = server_context(tmp_path, [pki.leaf, pki.inter], pki.leaf_key)
    async with tls_server(ctx) as server:
        result = await run(f"www.example.com:{server.port}")
    address = only(result)
    assert address.result == "ok"
    assert address.ip == "127.0.0.1"
    assert [c.sha256 for c in address.chain] == [sha(pki.leaf), sha(pki.inter)]
    assert address.chain[0].der() == cf.der(pki.leaf)
    assert not address.chain_truncated
    assert address.tls_version == "TLSv1.3"
    assert address.cipher
    assert address.http is not None
    assert (address.http.status, address.http.server, address.http.title) == (
        200,
        "nginx/1.25.3",
        "Login & Portal",
    )
    # Python's server default: TLS 1.2 and 1.3.
    assert address.protocols["tls1_2"] == "supported"
    assert address.protocols["tls1_3"] == "supported"
    assert address.protocols["tls1_1"] in ("unsupported", "unknown")
    assert set(server.seen_sni) == {"www.example.com"}


async def test_without_details_only_the_chain(tmp_path: Path, pki: cf.Hierarchy) -> None:
    """The crx-agent's checks (M4 WP-1): one handshake, no GET and no per-version handshakes."""
    ctx = server_context(tmp_path, [pki.leaf, pki.inter], pki.leaf_key)
    async with tls_server(ctx) as server:
        result = await run(f"www.example.com:{server.port}", details=False)
    address = only(result)
    assert address.result == "ok"
    assert [c.sha256 for c in address.chain] == [sha(pki.leaf), sha(pki.inter)]
    assert address.http is None
    assert address.protocols == {}
    assert server.seen_sni == ["www.example.com"]
    assert (result.host, result.port) == ("www.example.com", server.port)
    assert result.sni == "www.example.com"


async def test_wrong_order_and_extra_certificates_are_kept_as_sent(
    tmp_path: Path, pki: cf.Hierarchy
) -> None:
    other = cf.hierarchy()
    ctx = server_context(tmp_path, [pki.leaf, pki.root, other.inter, pki.inter], pki.leaf_key)
    async with tls_server(ctx) as server:
        address = only(await run(f"www.example.com:{server.port}"))
    assert [c.sha256 for c in address.chain] == [
        sha(pki.leaf),
        sha(pki.root),
        sha(other.inter),
        sha(pki.inter),
    ]


async def test_leaf_only(tmp_path: Path, pki: cf.Hierarchy) -> None:
    ctx = server_context(tmp_path, [pki.leaf], pki.leaf_key)
    async with tls_server(ctx) as server:
        address = only(await run(f"www.example.com:{server.port}"))
    assert [c.sha256 for c in address.chain] == [sha(pki.leaf)]


async def test_long_chain_is_cut(tmp_path: Path, pki: cf.Hierarchy) -> None:
    extra = [cf.hierarchy().root for _ in range(probe_tls.CHAIN_MAX + 2)]
    ctx = server_context(tmp_path, [pki.leaf, *extra], pki.leaf_key)
    async with tls_server(ctx) as server:
        address = only(await run(f"www.example.com:{server.port}"))
    assert len(address.chain) == probe_tls.CHAIN_MAX
    assert address.chain_truncated


async def test_tls12_only_server(tmp_path: Path, pki: cf.Hierarchy) -> None:
    v12 = ssl.TLSVersion.TLSv1_2
    ctx = server_context(tmp_path, [pki.leaf, pki.inter], pki.leaf_key, (v12, v12))
    async with tls_server(ctx) as server:
        address = only(await run(f"www.example.com:{server.port}"))
    assert address.tls_version == "TLSv1.2"
    assert address.protocols["tls1_2"] == "supported"
    assert address.protocols["tls1_3"] == "unsupported"


async def test_tls10_server_is_still_inspected(tmp_path: Path, pki: cf.Hierarchy) -> None:
    v10 = ssl.TLSVersion.TLSv1
    ctx = server_context(tmp_path, [pki.leaf, pki.inter], pki.leaf_key, (v10, v10))
    async with tls_server(ctx) as server:
        address = only(await run(f"www.example.com:{server.port}"))
    assert address.result == "ok"
    assert address.tls_version == "TLSv1"
    assert address.protocols["tls1_0"] == "supported"
    assert address.protocols["tls1_2"] == "unsupported"
    assert address.protocols["tls1_3"] == "unsupported"


async def test_sni_selects_the_certificate(tmp_path: Path, pki: cf.Hierarchy) -> None:
    other = cf.hierarchy()
    default = server_context(tmp_path, [pki.leaf, pki.inter], pki.leaf_key)
    alt = server_context(tmp_path, [other.leaf, other.inter], other.leaf_key)
    seen: list[str | None] = []

    def choose(sslobj: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> None:
        seen.append(name)
        if name == "alt.example.test":
            sslobj.context = alt

    default.sni_callback = choose
    async with tls_server(default) as server:
        by_name = only(await run(f"alt.example.test:{server.port}"))
        by_ip = only(await run(f"127.0.0.1:{server.port}"))
    assert by_name.chain[0].sha256 == sha(other.leaf)
    assert by_ip.chain[0].sha256 == sha(pki.leaf)
    assert set(seen) == {None, "alt.example.test"}


async def test_pinned_address_skips_dns_and_keeps_sni(tmp_path: Path, pki: cf.Hierarchy) -> None:
    ctx = server_context(tmp_path, [pki.leaf], pki.leaf_key)
    async with tls_server(ctx) as server:
        result = await run(f"www.example.com@127.0.0.1:{server.port}", resolver=no_resolver)
    assert result.ip == "127.0.0.1"
    assert only(result).result == "ok"
    assert set(server.seen_sni) == {"www.example.com"}


async def test_not_http_is_not_an_error(tmp_path: Path, pki: cf.Hierarchy) -> None:
    ctx = server_context(tmp_path, [pki.leaf], pki.leaf_key)
    async with tls_server(ctx, http=None) as server:
        address = only(await run(f"www.example.com:{server.port}"))
    assert (address.result, address.http) == ("ok", None)


# --- failures ------------------------------------------------------------------------------


async def test_not_tls_is_a_handshake_failure() -> None:
    async with tls_server(None, http=None, raw=b"220 smtp.example.com ESMTP\r\n") as server:
        address = only(await run(f"www.example.com:{server.port}"))
    assert address.result == "probe_handshake_failed"
    assert address.alert
    assert address.chain == []
    assert address.protocols == {}


@dataclass
class Front:
    port: int
    # One entry per connection, in arrival order: True when it was reset.
    resets: list[bool] = field(default_factory=list)


@contextlib.asynccontextmanager
async def resetting_front(backend_port: int, reset: Callable[[int], bool]) -> AsyncIterator[Front]:
    """A TCP front for ``backend_port``: connection number n (from 0) is reset (RST) after its
    ClientHello when ``reset(n)``, otherwise relayed to the backend."""
    state = Front(port=0)
    decisions = state.resets

    async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
        with contextlib.suppress(Exception):
            while data := await src.read(65536):
                dst.write(data)
                await dst.drain()
        dst.close()

    async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        number = len(decisions)
        decisions.append(reset(number))
        if decisions[number]:
            with contextlib.suppress(Exception):
                await reader.read(1024)
                sock = writer.get_extra_info("socket")
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
            writer.transport.abort()
            return
        up_reader, up_writer = await asyncio.open_connection("127.0.0.1", backend_port)
        await asyncio.gather(pipe(reader, up_writer), pipe(up_reader, writer))

    front = await asyncio.start_server(handle, "127.0.0.1", 0)
    state.port = front.sockets[0].getsockname()[1]
    try:
        yield state
    finally:
        front.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(front.wait_closed(), 2)


async def test_one_reset_is_retried(
    tmp_path: Path, pki: cf.Hierarchy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(probe_tls, "RETRY_DELAY_SECONDS", 0.05)
    ctx = server_context(tmp_path, [pki.leaf, pki.inter], pki.leaf_key)
    async with tls_server(ctx) as server, resetting_front(server.port, lambda n: n == 0) as front:
        address = only(await run(f"www.example.com:{front.port}"))
    assert address.result == "ok"
    assert address.alert is None
    assert front.resets[:2] == [True, False]


async def test_reset_twice_is_a_handshake_failure(
    tmp_path: Path, pki: cf.Hierarchy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(probe_tls, "RETRY_DELAY_SECONDS", 0.05)
    ctx = server_context(tmp_path, [pki.leaf, pki.inter], pki.leaf_key)
    async with tls_server(ctx) as server, resetting_front(server.port, lambda n: True) as front:
        address = only(await run(f"www.example.com:{front.port}"))
    assert (address.result, address.alert) == ("probe_handshake_failed", "connection_reset")
    assert front.resets == [True, True]  # one retry, then no version probes
    assert address.protocols == {}


async def test_version_probes_are_retried_after_a_reset(
    tmp_path: Path, pki: cf.Hierarchy, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(probe_tls, "RETRY_DELAY_SECONDS", 0.2)
    connecting = 0
    for name in PROTOCOLS:
        try:
            probe_tls.client_context(probe_tls._VERSIONS[name])
        except (ValueError, ssl.SSLError):
            continue
        connecting += probe_tls._AVAILABLE[name]
    ctx = server_context(tmp_path, [pki.leaf, pki.inter], pki.leaf_key)
    # The main handshake goes through; the first try of every version probe is reset.
    first_tries = range(1, 1 + connecting)
    async with (
        tls_server(ctx) as server,
        resetting_front(server.port, lambda n: n in first_tries) as front,
    ):
        address = only(await run(f"www.example.com:{front.port}"))
    assert address.result == "ok"
    assert front.resets.count(True) == connecting
    assert address.protocols["tls1_2"] == "supported"
    assert address.protocols["tls1_3"] == "supported"


async def test_closed_port_is_unreachable() -> None:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    address = only(await run(f"www.example.com:{port}"))
    assert address.result == "egress_unreachable"


async def test_silent_server_times_out(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(probe_tls, "HANDSHAKE_SECONDS", 0.3)
    async with tls_server(None, http=None) as server:
        address = only(await run(f"www.example.com:{server.port}"))
    assert address.result == "egress_timeout"


async def test_deadline_ends_the_probe() -> None:
    async with tls_server(None, http=None) as server:
        result = await run(f"www.example.com:{server.port}", deadline_seconds=0.3)
    assert only(result).result == "egress_timeout"


async def test_unresolvable_name() -> None:
    async def fail(host: str, port: int) -> list[IPAddress]:
        raise EgressError("egress_unreachable")

    result = await run("nowhere.example.test", resolver=fail)
    assert (result.error, result.addresses) == ("egress_unreachable", [])
    result = await run("nowhere.example.test", resolver=resolve_to())
    assert result.error == "egress_unreachable"


# --- addresses -----------------------------------------------------------------------------


async def test_every_address_is_tried_and_a_blocked_one_is_not_connected(
    tmp_path: Path, pki: cf.Hierarchy
) -> None:
    ctx = server_context(tmp_path, [pki.leaf], pki.leaf_key)
    async with tls_server(ctx) as server:
        result = await run(
            f"www.example.com:{server.port}",
            resolver=resolve_to("127.0.0.1", "127.0.0.2", "::ffff:127.0.0.1"),
            blocked=lambda ip: ip == ipaddress.ip_address("127.0.0.2"),
        )
    # The IPv4-mapped form is the same address: tried once.
    assert [(a.ip, a.result) for a in result.addresses] == [
        ("127.0.0.1", "ok"),
        ("127.0.0.2", "egress_not_allowed"),
    ]


async def test_address_limit() -> None:
    addresses = [f"192.0.2.{n}" for n in range(1, 11)]
    result = await run(
        "many.example.test", resolver=resolve_to(*addresses), blocked=lambda ip: True
    )
    assert [a.ip for a in result.addresses] == addresses[: probe_tls.MAX_ADDRESSES]
    assert result.skipped_addresses == addresses[probe_tls.MAX_ADDRESSES :]


@pytest.fixture
def guard_settings() -> Settings:
    return Settings(docker_network=ipaddress.ip_network("10.77.77.0/24"), master_key_file=None)


def deps(settings: Settings, resolver: Any) -> EgressDeps:
    return EgressDeps(sessionmaker=None, vault=None, settings=settings, resolver=resolver)  # type: ignore[arg-type]


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "::1",
        "169.254.169.254",
        "fd00:ec2::254",
        "10.77.77.5",
        "::ffff:127.0.0.1",
        "64:ff9b::7f00:1",
        "0.0.0.0",  # noqa: S104 - an address to refuse, not to bind
        "224.0.0.1",
    ],
)
async def test_real_guard_blocks_platform_and_metadata(
    guard_settings: Settings, address: str
) -> None:
    payload = await run_probe(
        deps(guard_settings, resolve_to(address)), {"target": "inside.example.test"}
    )
    result = ProbeResult.from_payload(payload)
    assert [a.result for a in result.addresses] == ["egress_not_allowed"]


async def test_real_guard_also_checks_a_pinned_address(guard_settings: Settings) -> None:
    payload = await run_probe(
        deps(guard_settings, no_resolver), {"target": "www.example.com@169.254.169.254"}
    )
    assert [a["result"] for a in payload["addresses"]] == ["egress_not_allowed"]  # type: ignore[index]


# --- HTTP parsing --------------------------------------------------------------------------


def test_parse_http() -> None:
    info = probe_tls.parse_http(
        b"HTTP/1.1 302 Found\r\nserver:  Apache\r\n"
        b"Location: https://portal.example.com/login?token=secret#x\r\n\r\n"
    )
    assert info is not None
    assert (info.status, info.server, info.location, info.title) == (
        302,
        "Apache",
        "portal.example.com/login",
        None,
    )
    assert probe_tls.parse_http(b"") is None
    assert probe_tls.parse_http(b"SSH-2.0-OpenSSH_9.6\r\n") is None
    long = probe_tls.parse_http(
        b"HTTP/1.0 200 OK\r\nServer: x\x01y\r\n\r\n<TITLE>" + b"A" * 500 + b"</TITLE>"
    )
    assert long is not None
    assert long.server == "xy"
    assert long.title == "A" * probe_tls.TEXT_MAX


# --- result, job, client, worker -----------------------------------------------------------


async def test_result_round_trips_as_json(tmp_path: Path, pki: cf.Hierarchy) -> None:
    ctx = server_context(tmp_path, [pki.leaf, pki.inter], pki.leaf_key)
    async with tls_server(ctx) as server:
        result = await run(f"www.example.com:{server.port}")
    payload = result.to_payload()
    assert ProbeResult.from_payload(payload) == result


@pytest.mark.parametrize(
    "payload",
    [{}, {"target": "*.example.com"}, {"target": "x" * 301}, {"target": "a.test", "url": "x"}],
)
async def test_job_refuses_bad_payloads(guard_settings: Settings, payload: dict[str, Any]) -> None:
    with pytest.raises(EgressError) as exc:
        await run_probe(deps(guard_settings, no_resolver), payload)
    assert exc.value.code == "egress_not_allowed"


async def test_inline_client(guard_settings: Settings) -> None:
    client = InlineEgressClient(deps(guard_settings, resolve_to("127.0.0.1")))
    payload = await client.probe("www.example.com")
    assert client.probe_calls == [{"target": "www.example.com"}]
    assert payload["host"] == "www.example.com"
    client.queue_down = True
    with pytest.raises(EgressError) as exc:
        await client.probe("www.example.com")
    assert exc.value.code == "egress_unavailable"


async def test_client_queue_errors_map_to_unavailable(
    guard_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    client = ArqEgressClient(guard_settings)

    async def down() -> None:
        raise RedisConnectionError("Error 111 connecting")

    monkeypatch.setattr(client, "_redis", down)
    with pytest.raises(EgressError) as exc:
        await client.probe("www.example.com")
    assert exc.value.code == "egress_unavailable"


async def test_client_waits_on_the_general_queue(
    guard_settings: Settings, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: dict[str, Any] = {}

    class FakeJob:
        async def result(self, timeout: float, poll_delay: float) -> dict[str, Any]:  # noqa: ASYNC109 - arq's signature
            seen["wait"] = timeout
            return {"host": "www.example.com"}

    class FakeRedis:
        async def enqueue_job(self, name: str, *args: Any, **options: Any) -> FakeJob:
            seen.update(name=name, args=args, options=options)
            return FakeJob()

    async def fake_redis() -> FakeRedis:
        return FakeRedis()

    client = ArqEgressClient(guard_settings)
    monkeypatch.setattr(client, "_redis", fake_redis)
    assert await client.probe("www.example.com") == {"host": "www.example.com"}
    assert seen["name"] == PROBE_JOB_NAME
    assert seen["args"] == ({"target": "www.example.com"},)
    assert "_queue_name" not in seen["options"]
    assert seen["wait"] == PROBE_WAIT_SECONDS


def test_worker_registers_the_job(guard_settings: Settings) -> None:
    general, auth = build_workers(guard_settings, deps(guard_settings, no_resolver))
    assert PROBE_JOB_NAME in general.functions
    assert PROBE_JOB_NAME not in auth.functions
    job = general.functions[PROBE_JOB_NAME]
    assert job.max_tries == 1
    assert job.timeout_s == PROBE_JOB_TIMEOUT_SECONDS
    assert probe_tls.DEADLINE_SECONDS < PROBE_JOB_TIMEOUT_SECONDS < PROBE_WAIT_SECONDS
