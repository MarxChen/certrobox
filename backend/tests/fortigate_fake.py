"""An in-process FortiGate for the Connector tests (M4 WP-6; M5 WP-3 adds SSL VPN,
authentication and VDOMs).

HTTPS on 127.0.0.1 with the parts of the FortiOS REST API the Connector uses, written from the
FortiOS 7.2 documentation and corrected after the first lab run (FortiOS 7.2.14, 2026-12-10):
the lists leave ``ca`` / ``certificate`` empty, certificates come from the download call, the
CA list starts with bundle roots, and importing a CA already present fails with HTTP 500. The
VDOM parts follow the documentation only (no lab FortiGate with multiple VDOMs yet).

- ``GET  /api/v2/cmdb/system/global`` / ``PUT`` (``admin-server-cert``)
- ``GET  /api/v2/cmdb/vpn.ssl/settings`` / ``PUT`` (``servercert``; 404 on a VDOM without SSL
  VPN, like the models FortiOS 7.6.3 took it from)
- ``GET  /api/v2/cmdb/user/setting`` / ``PUT`` (``auth-cert``)
- ``GET  /api/v2/cmdb/system/vdom``
- ``GET  /api/v2/cmdb/vpn.certificate/local`` and ``/{name}``; ``PUT`` (``comments``);
  ``DELETE`` (refused while some setting uses the certificate)
- ``GET  /api/v2/cmdb/vpn.certificate/ca``
- ``GET  /api/v2/monitor/system/certificate/download`` (``mkey``, ``type=ca|local``; the PEM
  as ``application/octet-stream``; 404 for the names in ``no_download``, like ``self-sign``)
- ``POST /api/v2/monitor/vpn-certificate/ca/import`` (``import_method``, ``scope``,
  ``file_content``)
- ``POST /api/v2/monitor/vpn-certificate/local/import`` (``type=pkcs12``, ``certname``,
  ``password``, ``file_content``, ``scope``)

Every call may carry ``?vdom=<name>`` (none: ``root``). Global certificates are seen from every
VDOM; a certificate imported with ``scope=vdom`` only from its own.

Like the HTTPS daemon, the management server presents the certificate named by
``admin-server-cert`` from the next connection on; one more listener per VDOM and service
(``service_port``) presents what ``servercert`` / ``auth-cert`` name. Every request is recorded
(method, path, query, whether it carried the right token); a TLS handshake without a request
records nothing.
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
FACTORY_SERVICE = "Fortinet_Factory"
MARKER = "Managed by CertRoboX"
ROOT = "root"
SERVICES = ("sslvpn", "auth")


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
class Vdom:
    servercert: str = FACTORY_SERVICE
    # FortiOS leaves the authentication certificate unset by default.
    auth_cert: str = ""
    sslvpn: bool = True
    # Certificates imported into this VDOM (``scope=vdom``).
    local: dict[str, _Local] = field(default_factory=dict)


@dataclass
class FakeFortiGate:
    tmp: Path
    token: str = TOKEN
    # Paths (after /api/v2/) answered with 403 (no permission / not a trusted host).
    forbidden: set[str] = field(default_factory=set)
    # VDOMs the API administrator is not assigned to: ``?vdom=`` there is answered with 403
    # (Fortinet "API error 403 … in multi-VDOM environment"; M5 WP-3d).
    denied_vdoms: set[str] = field(default_factory=set)
    # Accept a certificate change but keep presenting the old certificate.
    bind_noop: bool = False
    # Switch certificates, then drop the connection without an answer (W6-e).
    drop_on_bind: bool = False
    # Local certificates some other setting uses: DELETE is refused.
    in_use: set[str] = field(default_factory=set)
    # Local certificates the download call does not hand out (the built-in ``self-sign``).
    no_download: set[str] = field(default_factory=set)
    requests: list[tuple[str, str, str, bool]] = field(default_factory=list)
    imported: list[dict[str, Any]] = field(default_factory=list)
    ca_imports: list[str] = field(default_factory=list)
    port: int = 0
    # Global certificates.
    local: dict[str, _Local] = field(default_factory=dict)
    cas: list[x509.Certificate] = field(default_factory=list)
    admin_cert: str = FACTORY
    vdoms: dict[str, Vdom] = field(default_factory=lambda: {ROOT: Vdom()})
    serving: _Local = field(init=False)
    # What each (service, VDOM) listener presents now.
    presenting: dict[tuple[str, str], _Local] = field(default_factory=dict)
    service_ports: dict[tuple[str, str], int] = field(default_factory=dict)
    bundle: x509.Certificate = field(init=False)

    def __post_init__(self) -> None:
        key = cf.ec_key()
        leaf = cf.make_cert("FG100F", key.public_key(), issuer_key=key, san=(HOST,), ca=False)
        self.local[FACTORY] = self._local(leaf, key)
        self.serving = self.local[FACTORY]
        key = cf.ec_key()
        leaf = cf.make_cert("Fortinet Factory", key.public_key(), issuer_key=key, ca=False)
        self.local[FACTORY_SERVICE] = self._local(leaf, key)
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

    def add_local(
        self, name: str, leaf: x509.Certificate, key: Any, comments: str = "", vdom: str = ""
    ) -> None:
        store = self.vdoms[vdom].local if vdom else self.local
        store[name] = self._local(leaf, key, comments)

    def add_vdom(self, name: str, **kwargs: Any) -> Vdom:
        self.vdoms[name] = Vdom(**kwargs)
        return self.vdoms[name]

    def find(self, name: str, vdom: str = ROOT) -> _Local | None:
        """A certificate as seen from ``vdom``: its own, then the global ones."""
        return self.vdoms[vdom].local.get(name) or self.local.get(name)

    def bind(self, name: str) -> None:
        self.admin_cert = name
        if not self.bind_noop:
            self.serving = self.local[name]

    def set_service(self, service: str, vdom: str, name: str) -> None:
        vd = self.vdoms[vdom]
        if service == "sslvpn":
            vd.servercert = name
        else:
            vd.auth_cert = name
        if not self.bind_noop:
            self.presenting[(service, vdom)] = self._presented(service, vdom)

    def bound(self, service: str, vdom: str = ROOT) -> str:
        vd = self.vdoms[vdom]
        return vd.servercert if service == "sslvpn" else vd.auth_cert

    def _presented(self, service: str, vdom: str) -> _Local:
        found = self.find(self.bound(service, vdom), vdom)
        return found or self.local[FACTORY_SERVICE]

    def in_use_names(self) -> set[str]:
        used = {self.admin_cert, FACTORY, FACTORY_SERVICE, *self.in_use}
        for vd in self.vdoms.values():
            used.update({vd.servercert, vd.auth_cert})
        return used

    def confirm(self) -> str:
        return f"{HOST}@127.0.0.1:{self.port}"

    def service_confirm(self, service: str, vdom: str = ROOT) -> str:
        return f"{HOST}@127.0.0.1:{self.service_ports[(service, vdom)]}"

    @property
    def factory(self) -> _Local:
        return self.local[FACTORY]

    # --- HTTP -----------------------------------------------------------------------------

    def _download(self, query: dict[str, str], vdom: str) -> tuple[int, Any]:
        name, kind = query.get("mkey", ""), query.get("type")
        cert: x509.Certificate | None = None
        found = self.find(name, vdom)
        if kind == "local" and found is not None and name not in self.no_download:
            cert = found.leaf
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
        query = query or {}
        if path in self.forbidden:
            return 403, None
        vdom = query.get("vdom", ROOT)
        if vdom in self.denied_vdoms:
            return 403, None
        if vdom not in self.vdoms:
            return 400, None
        vd = self.vdoms[vdom]
        if (method, path) == ("GET", "monitor/system/certificate/download"):
            return self._download(query, vdom)
        local_prefix = "cmdb/vpn.certificate/local/"
        if (method, path) == ("GET", "cmdb/system/global"):
            return 200, {"admin-server-cert": self.admin_cert, "hostname": "FG100F"}
        if (method, path) == ("PUT", "cmdb/system/global"):
            name = body.get("admin-server-cert") if isinstance(body, dict) else None
            if name not in self.local:
                return 500, None
            self.bind(name)
            return (-1, None) if self.drop_on_bind else (200, None)
        if (method, path) == ("GET", "cmdb/system/vdom"):
            return 200, [{"name": n} for n in self.vdoms]
        if path in ("cmdb/vpn.ssl/settings", "cmdb/user/setting"):
            ssl_settings = path == "cmdb/vpn.ssl/settings"
            service, key = ("sslvpn", "servercert") if ssl_settings else ("auth", "auth-cert")
            if service == "sslvpn" and not vd.sslvpn:
                return 404, None
            if method == "GET":
                return 200, {key: self.bound(service, vdom)}
            if method == "PUT":
                name = body.get(key) if isinstance(body, dict) else None
                if not isinstance(name, str) or (
                    self.find(name, vdom) is None and not (service == "auth" and name == "")
                ):
                    return 500, None
                self.set_service(service, vdom, name)
                return (-1, None) if self.drop_on_bind else (200, None)
        if (method, path) == ("GET", "cmdb/vpn.certificate/local"):
            listed = [
                {
                    "name": n,
                    "comments": c.comments,
                    "range": "global",
                    "source": "factory" if n in (FACTORY, FACTORY_SERVICE) else "user",
                    "certificate": "",
                }
                for n, c in self.local.items()
            ]
            listed += [
                {"name": n, "comments": c.comments, "range": "vdom", "source": "user"}
                for n, c in vd.local.items()
            ]
            return 200, listed
        if path.startswith(local_prefix):
            name = path[len(local_prefix) :]
            store = vd.local if name in vd.local else self.local
            entry = store.get(name)
            if entry is None:
                return 404, None
            if method == "GET":
                return 200, [{"name": name, "comments": entry.comments, "certificate": ""}]
            if method == "PUT":
                entry.comments = str(body.get("comments", entry.comments))
                return 200, None
            if method == "DELETE":
                if name in self.in_use_names():
                    return 500, None
                del store[name]
                return 200, None
        if (method, path) == ("GET", "cmdb/vpn.certificate/ca"):
            return 200, [
                {"name": "ACCVRAIZ1", "ca": "", "range": "global", "source": "bundle"},
                *(
                    {"name": f"CA_Cert_{i + 1}", "ca": "", "range": "global", "source": "user"}
                    for i in range(len(self.cas))
                ),
            ]
        expected_scope = "global" if vdom == ROOT else "vdom"
        if (method, path) == ("POST", "monitor/vpn-certificate/ca/import"):
            if body.get("import_method") != "file" or body.get("scope") != expected_scope:
                return 400, None
            cert = x509.load_pem_x509_certificate(base64.b64decode(body["file_content"]))
            if any(fingerprint(c) == fingerprint(cert) for c in self.cas):
                return 500, None
            self.cas.append(cert)
            self.ca_imports.append(vdom)
            return 200, None
        if (method, path) == ("POST", "monitor/vpn-certificate/local/import"):
            if body.get("type") != "pkcs12" or body.get("scope") != expected_scope:
                return 400, None
            name = body.get("certname")
            if not isinstance(name, str) or self.find(name, vdom) is not None or len(name) > 35:
                return 500, None
            try:
                key, leaf, _ = pkcs12.load_key_and_certificates(
                    base64.b64decode(body["file_content"]), body["password"].encode("ascii")
                )
            except (KeyError, ValueError):
                return 500, None
            assert key is not None
            assert leaf is not None
            self.imported.append(
                {**{k: v for k, v in body.items() if k != "file_content"}, "vdom": vdom}
            )
            self.add_local(name, leaf, key, vdom="" if vdom == ROOT else vdom)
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

    def _front(self) -> ssl.SSLContext:
        front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        stem = self.tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        # Any certificate: the SNI callback swaps in the bound one before the handshake ends.
        key = cf.ec_key()
        leaf = cf.make_cert("front", key.public_key(), issuer_key=key, san=(HOST,), ca=False)
        cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        key_file.write_text(_key_pem(key))
        front.load_cert_chain(cert_file, key_file)
        return front

    @staticmethod
    async def _drop(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """A service listener only shows its certificate (the TLS check needs nothing more)."""
        writer.close()

    @contextlib.asynccontextmanager
    async def serve(self) -> AsyncIterator["FakeFortiGate"]:
        front = self._front()
        front.sni_callback = self._select
        servers = [await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=front)]
        self.port = servers[0].sockets[0].getsockname()[1]
        for vdom in self.vdoms:
            for service in SERVICES:
                key = (service, vdom)
                self.presenting[key] = self._presented(service, vdom)

                def select(
                    sslobj: ssl.SSLObject,
                    name: str | None,
                    _: ssl.SSLContext,
                    key: tuple[str, str] = key,
                ) -> None:
                    sslobj.context = self.presenting[key].context

                ctx = self._front()
                ctx.sni_callback = select
                server = await asyncio.start_server(self._drop, "127.0.0.1", 0, ssl=ctx)
                servers.append(server)
                self.service_ports[key] = server.sockets[0].getsockname()[1]
        try:
            yield self
        finally:
            for server in servers:
                server.close()
            for server in servers:
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(server.wait_closed(), 2)
