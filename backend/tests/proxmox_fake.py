"""An in-process Proxmox VE node for the Connector tests (M4 WP-5b).

HTTPS on 127.0.0.1 with the parts of the API the Connector uses, written from the Proxmox VE
documentation (not recorded from a device; the lab tests run against PVE249):

- ``GET  /api2/json/nodes/{node}/certificates/info``
- ``POST /api2/json/nodes/{node}/certificates/custom`` (form: certificates, key, force, restart)
- ``DELETE /api2/json/nodes/{node}/certificates/custom`` (query: restart)
- ``POST /api2/json/nodes/{node}/services/pveproxy/reload`` (returns a task UPID)
- ``GET  /api2/json/nodes/{node}/tasks/{upid}/status``

Like pveproxy, the server keeps presenting the certificate it loaded until it is reloaded (or
an upload / delete asks for a restart). Every request is recorded (method, path, whether it
carried the right token); a TLS handshake without a request records nothing.
"""

import asyncio
import contextlib
import json
import ssl
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization

from app.certs.parse import fingerprint
from tests import cert_fixtures as cf

NODE = "PVE249"
TOKEN_ID = "crx@pve!certrobox"
# Test value, deliberately low-entropy (not a real token; keeps secret scanners quiet).
TOKEN_SECRET = "abababab-abab-4bab-abab-abababababab"
HOST = "pve249.example"
UPID = "UPID:{node}:0000AAAA:0000BBBB:00000000:srvreload:pveproxy:" + TOKEN_ID + ":"


def credential_json(token_id: str = TOKEN_ID, secret: str = TOKEN_SECRET) -> str:
    return json.dumps({"token_id": token_id, "token_secret": secret})


def _colon_fingerprint(fp: str) -> str:
    return ":".join(fp[i : i + 2] for i in range(0, len(fp), 2)).upper()


@dataclass
class _Cert:
    chain_pem: str
    key_pem: str
    leaf: x509.Certificate
    context: ssl.SSLContext

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.leaf)

    def info(self, filename: str) -> dict[str, Any]:
        return {
            "filename": filename,
            "fingerprint": _colon_fingerprint(self.fingerprint),
            "subject": self.leaf.subject.rfc4514_string(),
            "issuer": self.leaf.issuer.rfc4514_string(),
            "notafter": int(self.leaf.not_valid_after_utc.timestamp()),
            "pem": self.leaf.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        }


@dataclass
class FakePve:
    tmp: Path
    node: str = NODE
    token: str = f"PVEAPIToken={TOKEN_ID}={TOKEN_SECRET}"
    # Paths answered with 403 (a token without the permission).
    forbidden: set[str] = field(default_factory=set)
    # Reload accepted but pveproxy keeps the old certificate.
    reload_noop: bool = False
    # The reload task answers "running" this many times before "stopped".
    task_running_polls: int = 0
    task_exitstatus: str = "OK"
    requests: list[tuple[str, str, bool]] = field(default_factory=list)
    port: int = 0
    default: _Cert = field(init=False)
    custom: _Cert | None = field(init=False, default=None)
    serving: _Cert = field(init=False)
    _task_polls: int = field(init=False, default=0)

    def __post_init__(self) -> None:
        key = cf.ec_key()
        leaf = cf.make_cert(self.node, key.public_key(), issuer_key=key, san=(HOST,), ca=False)
        self.default = self._cert(cf.pem(leaf).decode("ascii"), _key_pem(key))
        self.serving = self.default

    # --- state ----------------------------------------------------------------------------

    def _cert(self, chain_pem: str, key_pem: str) -> _Cert:
        stem = self.tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        cert_file.write_text(chain_pem)
        key_file.write_text(key_pem)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        leaf = x509.load_pem_x509_certificates(chain_pem.encode("ascii"))[0]
        return _Cert(chain_pem, key_pem, leaf, ctx)

    def set_custom(self, chain_pem: str, key_pem: str, *, serve: bool = True) -> None:
        self.custom = self._cert(chain_pem, key_pem)
        if serve:
            self.serving = self.custom

    def reload(self) -> None:
        if not self.reload_noop:
            self.serving = self.custom or self.default

    def confirm(self) -> str:
        return f"{HOST}@127.0.0.1:{self.port}"

    # --- HTTP -----------------------------------------------------------------------------

    def _route(
        self, method: str, path: str, query: dict[str, list[str]], body: bytes
    ) -> tuple[int, Any]:
        prefix = f"/api2/json/nodes/{self.node}/"
        if not path.startswith("/api2/json/nodes/"):
            return 404, None
        if not path.startswith(prefix):
            # What a cluster answers for a node it does not have.
            return 500, None
        rest = path[len(prefix) :]
        if rest in self.forbidden:
            return 403, None
        if (method, rest) == ("GET", "certificates/info"):
            files = [self.default.info("pve-ssl.pem")]
            if self.custom is not None:
                files.append(self.custom.info("pveproxy-ssl.pem"))
            return 200, files
        if (method, rest) == ("POST", "certificates/custom"):
            form = {k: v[0] for k, v in parse_qs(body.decode("ascii")).items()}
            if self.custom is not None and form.get("force") != "1":
                return 500, None
            try:
                chain = form["certificates"]
                key_pem = form["key"]
                leaf = x509.load_pem_x509_certificates(chain.encode("ascii"))[0]
                key = serialization.load_pem_private_key(key_pem.encode("ascii"), None)
            except (KeyError, ValueError):
                return 400, None
            if leaf.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            ) != key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            ):
                return 400, None
            self.set_custom(chain, key_pem, serve=False)
            if form.get("restart") == "1":
                self.reload()
            assert self.custom is not None
            return 200, self.custom.info("pveproxy-ssl.pem")
        if (method, rest) == ("DELETE", "certificates/custom"):
            self.custom = None
            if query.get("restart") == ["1"]:
                self.reload()
            return 200, None
        if (method, rest) == ("POST", "services/pveproxy/reload"):
            self.reload()
            self._task_polls = 0
            return 200, UPID.format(node=self.node)
        if (method, rest) == ("GET", f"tasks/{UPID.format(node=self.node)}/status"):
            self._task_polls += 1
            if self._task_polls <= self.task_running_polls:
                return 200, {"status": "running", "upid": UPID.format(node=self.node)}
            return 200, {"status": "stopped", "exitstatus": self.task_exitstatus}
        return 501, None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, OSError):
            # A TLS check (the agent's probe) or a client that gave up: no request.
            writer.close()
            return
        lines = head.decode("latin-1").split("\r\n")
        method, target, _ = lines[0].split(" ", 2)
        headers = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        body = b""
        if "content-length" in headers:
            body = await reader.readexactly(int(headers["content-length"]))
        url = urlsplit(target)
        path = unquote(url.path)
        authorized = headers.get("authorization") == self.token
        self.requests.append((method, path, authorized))
        if not authorized:
            status, data = 401, None
        else:
            status, data = self._route(method, path, parse_qs(url.query), body)
        payload = json.dumps({"data": data}).encode()
        reason = {200: "OK", 401: "authentication failure"}.get(status, "error")
        writer.write(
            f"HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
            + payload
        )
        with contextlib.suppress(OSError):
            await writer.drain()
        writer.close()

    def _select(self, sslobj: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> None:
        sslobj.context = self.serving.context

    @contextlib.asynccontextmanager
    async def serve(self) -> AsyncIterator["FakePve"]:
        front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        front.load_cert_chain(*self._front_files())
        front.sni_callback = self._select
        server = await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=front)
        self.port = server.sockets[0].getsockname()[1]
        try:
            yield self
        finally:
            server.close()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(server.wait_closed(), 2)

    def _front_files(self) -> tuple[Path, Path]:
        stem = self.tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        cert_file.write_text(self.default.chain_pem)
        key_file.write_text(self.default.key_pem)
        return cert_file, key_file


def _key_pem(key: Any) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
