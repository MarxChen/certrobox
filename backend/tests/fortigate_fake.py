"""An in-process FortiGate for the Connector tests (M4 WP-6).

HTTPS on 127.0.0.1 with the parts of the FortiOS REST API the Connector uses, written from the
FortiOS 7.2 documentation and corrected after the first lab run (FortiOS 7.2.14, 2026-12-10):
the lists leave ``ca`` / ``certificate`` empty, certificates come from the download call, the
CA list starts with bundle roots, and importing a CA already present fails with HTTP 500.

- ``GET  /api/v2/cmdb/system/global`` / ``PUT`` (``admin-server-cert``)
- ``GET  /api/v2/cmdb/vpn.certificate/local`` and ``/{name}``; ``PUT`` (``comments``);
  ``DELETE``
- ``GET  /api/v2/cmdb/vpn.certificate/ca``
- ``GET  /api/v2/monitor/system/certificate/download`` (``mkey``, ``type=ca|local``; the PEM
  as ``application/octet-stream``; 404 for the names in ``no_download``, like ``self-sign``)
- ``POST /api/v2/monitor/vpn-certificate/ca/import`` (``import_method``, ``scope``,
  ``file_content``)
- ``POST /api/v2/monitor/vpn-certificate/local/import`` (``type=pkcs12``, ``certname``,
  ``password``, ``file_content``, ``scope``)

Like the HTTPS daemon, the server presents the certificate named by ``admin-server-cert`` from
the next connection on. Every request is recorded (method, path, query, whether it carried the
right token); a TLS handshake without a request records nothing.
"""

import asyncio
import base64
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
from cryptography.hazmat.primitives.serialization import pkcs12

from app.certs.parse import fingerprint
from tests import cert_fixtures as cf

# Test value, deliberately low-entropy (not a real token; keeps secret scanners quiet).
TOKEN = "ab" * 15
HOST = "fg100f.example"
FACTORY = "Fortinet_GUI_Server"
MARKER = "Managed by CertRoboX"


def credential_json(token: str = TOKEN) -> str:
    return json.dumps({"api_token": token})


def _key_pem(key: Any) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


@dataclass
class _Local:
    leaf: x509.Certificate
    context: ssl.SSLContext
    comments: str = ""

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.leaf)

    def pem(self) -> str:
        return self.leaf.public_bytes(serialization.Encoding.PEM).decode("ascii")


@dataclass
class FakeFortiGate:
    tmp: Path
    token: str = TOKEN
    # Paths (after /api/v2/) answered with 403 (no permission / not a trusted host).
    forbidden: set[str] = field(default_factory=set)
    # Accept the admin-server-cert change but keep presenting the old certificate.
    bind_noop: bool = False
    # Switch certificates, then drop the connection without an answer (W6-e).
    drop_on_bind: bool = False
    # Local certificates some other setting uses: DELETE is refused.
    in_use: set[str] = field(default_factory=set)
    # Local certificates the download call does not hand out (the built-in ``self-sign``).
    no_download: set[str] = field(default_factory=set)
    requests: list[tuple[str, str, str, bool]] = field(default_factory=list)
    imported: list[dict[str, Any]] = field(default_factory=list)
    port: int = 0
    local: dict[str, _Local] = field(default_factory=dict)
    cas: list[x509.Certificate] = field(default_factory=list)
    admin_cert: str = FACTORY
    serving: _Local = field(init=False)
    bundle: x509.Certificate = field(init=False)

    def __post_init__(self) -> None:
        key = cf.ec_key()
        leaf = cf.make_cert("FG100F", key.public_key(), issuer_key=key, san=(HOST,), ca=False)
        self.local[FACTORY] = self._local(leaf, key)
        self.serving = self.local[FACTORY]
        root_key = cf.ec_key()
        self.bundle = cf.make_cert("Bundle Root", root_key.public_key(), issuer_key=root_key)

    # --- state ----------------------------------------------------------------------------

    def _local(self, leaf: x509.Certificate, key: Any, comments: str = "") -> _Local:
        stem = self.tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        key_file.write_text(_key_pem(key))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        return _Local(leaf, ctx, comments)

    def add_local(self, name: str, leaf: x509.Certificate, key: Any, comments: str = "") -> None:
        self.local[name] = self._local(leaf, key, comments)

    def bind(self, name: str) -> None:
        self.admin_cert = name
        if not self.bind_noop:
            self.serving = self.local[name]

    def confirm(self) -> str:
        return f"{HOST}@127.0.0.1:{self.port}"

    @property
    def factory(self) -> _Local:
        return self.local[FACTORY]

    # --- HTTP -----------------------------------------------------------------------------

    def _download(self, query: dict[str, str]) -> tuple[int, Any]:
        name, kind = query.get("mkey", ""), query.get("type")
        cert: x509.Certificate | None = None
        if kind == "local" and name in self.local and name not in self.no_download:
            cert = self.local[name].leaf
        elif kind == "ca" and name == "ACCVRAIZ1":
            cert = self.bundle
        elif kind == "ca" and name.startswith("CA_Cert_"):
            index = int(name.removeprefix("CA_Cert_")) - 1
            cert = self.cas[index] if 0 <= index < len(self.cas) else None
        if cert is None:
            return 404, None
        return 200, cert.public_bytes(serialization.Encoding.PEM)

    def _route(
        self, method: str, path: str, body: Any, query: dict[str, str] | None = None
    ) -> tuple[int, Any]:
        """(status, results); ``status`` -1 = drop the connection without an answer; bytes
        results are sent as they are (``application/octet-stream``)."""
        if path in self.forbidden:
            return 403, None
        if (method, path) == ("GET", "monitor/system/certificate/download"):
            return self._download(query or {})
        local_prefix = "cmdb/vpn.certificate/local/"
        if (method, path) == ("GET", "cmdb/system/global"):
            return 200, {"admin-server-cert": self.admin_cert, "hostname": "FG100F"}
        if (method, path) == ("PUT", "cmdb/system/global"):
            name = body.get("admin-server-cert") if isinstance(body, dict) else None
            if name not in self.local:
                return 500, None
            self.bind(name)
            return (-1, None) if self.drop_on_bind else (200, None)
        if (method, path) == ("GET", "cmdb/vpn.certificate/local"):
            return 200, [
                {
                    "name": n,
                    "comments": c.comments,
                    "range": "global",
                    "source": "factory" if n == FACTORY else "user",
                    "certificate": "",
                }
                for n, c in self.local.items()
            ]
        if path.startswith(local_prefix):
            name = path[len(local_prefix) :]
            entry = self.local.get(name)
            if entry is None:
                return 404, None
            if method == "GET":
                return 200, [{"name": name, "comments": entry.comments, "certificate": ""}]
            if method == "PUT":
                entry.comments = str(body.get("comments", entry.comments))
                return 200, None
            if method == "DELETE":
                if name == self.admin_cert or name in self.in_use or name == FACTORY:
                    return 500, None
                del self.local[name]
                return 200, None
        if (method, path) == ("GET", "cmdb/vpn.certificate/ca"):
            return 200, [
                {"name": "ACCVRAIZ1", "ca": "", "range": "global", "source": "bundle"},
                *(
                    {"name": f"CA_Cert_{i + 1}", "ca": "", "range": "global", "source": "user"}
                    for i in range(len(self.cas))
                ),
            ]
        if (method, path) == ("POST", "monitor/vpn-certificate/ca/import"):
            if body.get("import_method") != "file" or body.get("scope") != "global":
                return 400, None
            cert = x509.load_pem_x509_certificate(base64.b64decode(body["file_content"]))
            if any(fingerprint(c) == fingerprint(cert) for c in self.cas):
                return 500, None
            self.cas.append(cert)
            return 200, None
        if (method, path) == ("POST", "monitor/vpn-certificate/local/import"):
            if body.get("type") != "pkcs12" or body.get("scope") != "global":
                return 400, None
            name = body.get("certname")
            if not isinstance(name, str) or name in self.local or len(name) > 35:
                return 500, None
            try:
                key, leaf, _ = pkcs12.load_key_and_certificates(
                    base64.b64decode(body["file_content"]), body["password"].encode("ascii")
                )
            except (KeyError, ValueError):
                return 500, None
            assert key is not None
            assert leaf is not None
            self.imported.append({k: v for k, v in body.items() if k != "file_content"})
            self.add_local(name, leaf, key)
            return 200, None
        return 404, None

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
        raw = b""
        if "content-length" in headers:
            raw = await reader.readexactly(int(headers["content-length"]))
        url = urlsplit(target)
        path = unquote(url.path)
        authorized = headers.get("authorization") == f"Bearer {self.token}"
        self.requests.append((method, path, url.query, authorized))
        prefix = "/api/v2/"
        if not authorized:
            status, results = 401, None
        elif not path.startswith(prefix):
            status, results = 404, None
        else:
            try:
                body = json.loads(raw) if raw else {}
            except ValueError:
                body = None
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            status, results = self._route(method, path[len(prefix) :], body, query)
        if status == -1:
            writer.close()
            return
        if status == 200 and isinstance(results, bytes):
            writer.write(
                b"HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n"
                + f"Content-Length: {len(results)}\r\nConnection: close\r\n\r\n".encode()
                + results
            )
            with contextlib.suppress(OSError):
                await writer.drain()
            writer.close()
            return
        ok = status == 200
        payload = json.dumps(
            {
                "http_method": method,
                "results": results if results is not None else [],
                "status": "success" if ok else "error",
                "http_status": status,
                **({} if ok else {"error": -5}),
            }
        ).encode()
        writer.write(
            f"HTTP/1.1 {status} {'OK' if ok else 'Error'}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
            + payload
        )
        with contextlib.suppress(OSError):
            await writer.drain()
        writer.close()

    def _select(self, sslobj: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> None:
        sslobj.context = self.serving.context

    @contextlib.asynccontextmanager
    async def serve(self) -> AsyncIterator["FakeFortiGate"]:
        front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        stem = self.tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        # Any certificate: the SNI callback swaps in the bound one before the handshake ends.
        key = cf.ec_key()
        leaf = cf.make_cert("front", key.public_key(), issuer_key=key, san=(HOST,), ca=False)
        cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        key_file.write_text(_key_pem(key))
        front.load_cert_chain(cert_file, key_file)
        front.sni_callback = self._select
        server = await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=front)
        self.port = server.sockets[0].getsockname()[1]
        try:
            yield self
        finally:
            server.close()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(server.wait_closed(), 2)
