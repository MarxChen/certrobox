"""Replays device API answers recorded in a lab run (M4 closing plan FX-c, approved 2026-12-10).

The answers in ``tests/fixtures/<device>/`` were recorded with ``CRX_LAB_RECORD`` against the
lab devices (FG-VM FortiOS 7.2.14 and PVE249, 2026-12-11) and desensitized by
``scripts/desensitize_fixtures.py``. ``ReplayDevice`` serves a slice of them, in the recorded
order, over HTTPS on 127.0.0.1, so the Connectors run through ``PinnedTransport`` exactly as
against the device. Each request must be the one recorded next (method, path, query); anything
else is answered with HTTP 599 and reported when the block ends.

Certificates in the answers are placeholders (``<<CERT:cert-N>>``, ``<<FP:cert-N>>``):
``stand_ins`` makes a certificate and key for each label, following ``certs.json`` (CA or not,
self-signed or not, issuer), so a test can push the stand-in the device reported back.
"""

import asyncio
import contextlib
import json
import re
import ssl
import uuid
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.agent.secrets import Secret
from app.certs.parse import fingerprint
from app.connectors.base import CertMaterial
from tests import cert_fixtures as cf

FIXTURES = Path(__file__).parent / "fixtures"
PLACEHOLDER_RE = re.compile(r"<<(CERT|FP):(cert-\d+)>>(\n?)")


@dataclass(frozen=True)
class Answer:
    seq: int
    method: str
    path: str
    query: str
    status: int
    content_type: str
    body: str


@dataclass(frozen=True)
class StandIn:
    cert: x509.Certificate
    key: ec.EllipticCurvePrivateKey

    @property
    def pem(self) -> str:
        return cf.pem(self.cert).decode("ascii")

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.cert)


def answers(device: str, first: int, last: int) -> list[Answer]:
    """The recorded answers ``first``..``last`` (sequence numbers, inclusive)."""
    out = []
    for seq in range(first, last + 1):
        raw = json.loads((FIXTURES / device / f"{seq:04d}.json").read_text())
        out.append(
            Answer(
                seq=raw["seq"],
                method=raw["method"],
                path=raw["path"],
                query=raw["query"],
                status=raw["status"],
                content_type=raw["content_type"],
                body=raw["body"],
            )
        )
    return out


def stand_ins(device: str, issuers: Mapping[str, str] | None = None) -> dict[str, StandIn]:
    """A certificate and key for each label in ``certs.json``. ``issuers`` overrides the
    recorded issuer: the lab runs make a new test CA each time with the same subject, so the
    desensitizing script (which links by subject) can name an older one."""
    manifest = FIXTURES / device / "certs.json"
    described: dict[str, dict[str, Any]] = json.loads(manifest.read_text())
    links = {label: info.get("issuer") for label, info in described.items()}
    links.update(issuers or {})
    outside_key = cf.ec_key()
    outside = cf.make_cert(
        "Replay outside CA", outside_key.public_key(), issuer_key=outside_key, ca=True, san=None
    )
    made: dict[str, StandIn] = {}

    def make(label: str) -> StandIn:
        if label in made:
            return made[label]
        info = described[label]
        key = cf.ec_key()
        subject = f"replay {device} {label}"
        if info["self_signed"]:
            cert = cf.make_cert(subject, key.public_key(), issuer_key=key, ca=info["ca"], san=None)
        else:
            parent = links.get(label)
            issuer = make(parent) if parent else StandIn(outside, outside_key)
            cert = cf.make_cert(
                subject,
                key.public_key(),
                issuer=issuer.cert,
                issuer_key=issuer.key,
                ca=info["ca"],
                san=None if info["ca"] else (f"{label}.lab.example",),
            )
        made[label] = StandIn(cert, key)
        return made[label]

    for label in described:
        make(label)
    return made


def material(
    leaf: StandIn, chain: tuple[StandIn, ...], short_name: str, not_after: datetime
) -> CertMaterial:
    return CertMaterial(
        leaf_pem=leaf.pem,
        chain_pem=tuple(c.pem for c in chain),
        key=Secret(
            leaf.key.private_bytes(
                serialization.Encoding.DER,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        ),
        fingerprint=leaf.fingerprint,
        short_name=short_name,
        not_after=not_after,
    )


def colon(fp: str) -> str:
    return ":".join(fp[i : i + 2] for i in range(0, len(fp), 2)).upper()


@dataclass
class ReplayDevice:
    tmp: Path
    script: list[Answer]
    certs: dict[str, StandIn]
    port: int = 0
    served: int = 0
    unexpected: list[str] = field(default_factory=list)
    front: StandIn = field(init=False)

    def __post_init__(self) -> None:
        key = cf.ec_key()
        cert = cf.make_cert("replay.lab.example", key.public_key(), issuer_key=key, san=None)
        self.front = StandIn(cert, key)

    @property
    def pin(self) -> str:
        return self.front.fingerprint

    def _fill(self, text: str) -> str:
        def one(match: re.Match[str]) -> str:
            stand_in = self.certs[match.group(2)]
            if match.group(1) == "FP":
                return colon(stand_in.fingerprint) + match.group(3)
            # A stand-in PEM ends with a newline, like the device's did.
            return stand_in.pem

        return PLACEHOLDER_RE.sub(one, text)

    def _body(self, answer: Answer) -> bytes:
        if "json" in answer.content_type:
            # Fill inside the parsed answer: a PEM in a JSON string needs escaping.
            def walk(value: Any) -> Any:
                if isinstance(value, dict):
                    return {k: walk(v) for k, v in value.items()}
                if isinstance(value, list):
                    return [walk(v) for v in value]
                return self._fill(value) if isinstance(value, str) else value

            return json.dumps(walk(json.loads(answer.body))).encode()
        return self._fill(answer.body).encode()

    def _next(self, method: str, path: str, query: str) -> Answer | None:
        if self.served >= len(self.script):
            self.unexpected.append(f"{method} {path}?{query}: nothing more was recorded")
            return None
        answer = self.script[self.served]
        if (
            answer.method != method
            or unquote(answer.path) != path
            or parse_qs(answer.query) != parse_qs(query)
        ):
            self.unexpected.append(
                f"{method} {path}?{query}: recorded #{answer.seq} is "
                f"{answer.method} {answer.path}?{answer.query}"
            )
            return None
        self.served += 1
        return answer

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, OSError):
            writer.close()
            return
        lines = head.decode("latin-1").split("\r\n")
        method, request_target, _ = lines[0].split(" ", 2)
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        if "content-length" in headers:
            await reader.readexactly(int(headers["content-length"]))
        url = urlsplit(request_target)
        answer = self._next(method, unquote(url.path), url.query)
        if answer is None:
            status, content_type, payload = 599, "text/plain", b"not recorded"
        else:
            status, content_type, payload = answer.status, answer.content_type, self._body(answer)
        writer.write(
            f"HTTP/1.1 {status} replay\r\nContent-Type: {content_type}\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
            + payload
        )
        with contextlib.suppress(OSError):
            await writer.drain()
        writer.close()

    def assert_done(self) -> None:
        assert self.unexpected == []
        left = [f"#{a.seq} {a.method} {a.path}" for a in self.script[self.served :]]
        assert left == [], "recorded requests the Connector did not make"

    @contextlib.asynccontextmanager
    async def serve(self) -> AsyncIterator["ReplayDevice"]:
        stem = self.tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        cert_file.write_text(self.front.pem)
        key_file.write_bytes(
            self.front.key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_file, key_file)
        server = await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=context)
        self.port = server.sockets[0].getsockname()[1]
        try:
            yield self
        except BaseException:
            if self.unexpected:
                raise AssertionError(f"requests not recorded: {self.unexpected}") from None
            raise
        finally:
            server.close()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(server.wait_closed(), 2)
