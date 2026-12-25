"""An in-process FortiWeb for the Connector tests (M5 WP-2).

Two HTTPS listeners on 127.0.0.1: the management API and GUI, which presents the GUI
certificate (``https-certificate``, from the next connection on; the factory
``defaulthttpscert`` at first), and one server policy's HTTPS service, which presents the
policy's certificate, or an SNI entry's when the policy has SNI on and the client's server name
matches the entry's domain.

Read paths and fields follow the lab diagnostics on FortiWeb 7.6.11 / 8.0.8 (2026-12-17); write
paths follow Fortinet's documentation (``app/connectors/fortiweb.py``). ``return_pem`` switches
between 8.0.8 (``system/certificate.local`` gives the PEM) and 7.6.11 (serial number only).

- ``GET  cmdb/server-policy/policy``, ``PUT ...?mkey=<policy>`` (``{"data": {...}}``)
- ``GET  cmdb/system/certificate.sni``, ``GET/PUT .../members?mkey=<sni>[&sub_mkey=<id>]``
- ``GET  system/certificate.local``; ``GET/POST cmdb/system/certificate.local``,
  ``PUT/DELETE ...?mkey=<name>``
- ``GET  system/certificate.intermediateca`` (serial number, issuer, subject);
  ``GET/POST cmdb/system/certificate.intermediate-certificate`` (``name``, ``certificate``)
- ``GET/POST/DELETE cmdb/system/certificate.intermediate-certificate-group`` and
  ``GET/POST .../members?mkey=<group>``
- ``GET/PUT cmdb/system/global`` (``https-certificate``, ``https-intermediate-certificate``)
- ``GET cmdb/system/admin-certificate.local``, ``PUT/DELETE ...?mkey=<name>``; ``POST
  system/admin.certlocal`` (the GUI's multipart PFX upload, named after the file)
- ``GET cmdb/system/admin-certificate.intermediate-ca`` (``name``, ``q_ref``), ``DELETE
  ...?mkey=<name>``; ``POST system/admin.inter_cert`` (multipart, named ``Inter_Cert_<n>``)
- ``GET/POST/DELETE cmdb/system/admin-certificate.intermediate-ca-group`` and its members

Every ``cmdb`` create of a certificate answers HTTP 500, as on the lab devices (2026-12-18).

ADOMs (M5 WP-2i, from Fortinet's documentation, not seen on a device): ``add_adom`` adds an ADOM
with its own server policies and SNI configurations. The login's ``vdom`` picks the ADOM
(``root`` = the fields above); an unknown one answers 401. The certificate stores stay shared,
as the documentation lists X.509 certificates among the global settings, and ``q_ref`` counts
the references of every ADOM.

Every request is recorded (method, path, query, whether it carried the right login), and the
login's ``vdom`` in ``logins``; a TLS handshake without a request records nothing.
"""

import asyncio
import base64
import contextlib
import email.policy
import json
import re
import ssl
import uuid
from collections.abc import AsyncIterator
from dataclasses import dataclass, field
from email.parser import BytesParser
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12

from app.certs.parse import fingerprint
from tests import cert_fixtures as cf

USER = "crx"
# Test value, deliberately low-entropy (not a real password; keeps secret scanners quiet).
PASSWORD = "pw" * 6
HOST = "fortiweb.example"
SERVICE_HOST = "www.example.com"
FACTORY = "defaulthttpscert"
MARKER = "Managed by CertRoboX"
POLICY = "crx-lab-policy"
SNI_NAME = "crx-lab-sni"


def credential_json(user: str = USER, password: str = PASSWORD) -> str:
    return json.dumps({"username": user, "password": password})


def login_header(user: str = USER, password: str = PASSWORD, vdom: str = "root") -> str:
    login = json.dumps({"username": user, "password": password, "vdom": vdom})
    return base64.b64encode(login.encode()).decode("ascii")


def _login(header: str | None) -> tuple[str, str, str] | None:
    """(username, password, vdom) of an ``Authorization`` header, or None."""
    try:
        data = json.loads(base64.b64decode(header or "", validate=True))
        return str(data["username"]), str(data["password"]), str(data["vdom"])
    except (ValueError, KeyError, TypeError):
        return None


def default_policy(name: str = POLICY) -> dict[str, Any]:
    return {
        "name": name,
        "ssl": "enable",
        "certificate": FACTORY,
        "intermediate-certificate-group": "",
        "multi-certificate": "disable",
        "certificate-type": "disable",
        "sni": "disable",
        "sni-certificate": "",
        "deployment-mode": "server-pool",
    }


@dataclass
class Adom:
    """One ADOM's server policies and SNI configurations (M5 WP-2i)."""

    policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    sni: dict[str, list[dict[str, Any]]] = field(default_factory=dict)


def _key_pem(key: Any) -> str:
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")


def _serial_text(serial: int) -> str:
    hexed = f"{serial:x}"
    hexed = "0" * (len(hexed) % 2) + hexed
    return ":".join(hexed[i : i + 2] for i in range(0, len(hexed), 2)) + " "


@dataclass
class _Multipart:
    """A ``multipart/form-data`` body: its fields and its files (file name, content)."""

    form: dict[str, str]
    files: dict[str, tuple[str, bytes]]


def _multipart(content_type: str, raw: bytes) -> _Multipart | None:
    message = BytesParser(policy=email.policy.HTTP).parsebytes(
        f"Content-Type: {content_type}\r\n\r\n".encode("latin-1") + raw
    )
    if not message.is_multipart():
        return None
    form: dict[str, str] = {}
    files: dict[str, tuple[str, bytes]] = {}
    for part in message.iter_parts():
        name = part.get_param("name", header="content-disposition")
        content = part.get_payload(decode=True)
        if not isinstance(name, str) or not isinstance(content, bytes):
            return None
        filename = part.get_filename()
        if filename is None:
            form[name] = content.decode("utf-8")
        else:
            files[name] = (filename, content)
    return _Multipart(form, files)


@dataclass
class _Local:
    leaf: x509.Certificate
    context: ssl.SSLContext
    comment: str = ""

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.leaf)


@dataclass
class FakeFortiWeb:
    tmp: Path
    # 8.0.8 hands out the PEM of local certificates; 7.6.11 does not.
    return_pem: bool = True
    # Paths (after /api/v2.0/) answered with 421, as for a profile without permission.
    forbidden: set[str] = field(default_factory=set)
    # Accept a binding change but leave the configuration as it was.
    bind_noop: bool = False
    # Change the GUI certificate, then drop the connection without an answer.
    drop_on_bind: bool = False
    # After a GUI certificate change, drop this many requests without an answer: the HTTPS
    # service restarting (lab 2026-12-19). ``restarting`` counts down.
    restart_on_bind: int = 0
    restarting: int = 0
    # HA: ``cfg_sync_state`` of system/status.hastatus ("In sync" on the primary, "Secondary"
    # on a secondary); None answers 404, as for a unit without the status.
    ha_state: str | None = None
    requests: list[tuple[str, str, str, bool]] = field(default_factory=list)
    imported: list[dict[str, Any]] = field(default_factory=list)
    port: int = 0
    service_port: int = 0
    # The policy store (hidden ``defaulthttpscert`` stands for the policy's first certificate).
    local: dict[str, _Local] = field(default_factory=dict)
    intermediates: dict[str, x509.Certificate] = field(default_factory=dict)
    groups: dict[str, list[str]] = field(default_factory=dict)
    policies: dict[str, dict[str, Any]] = field(default_factory=dict)
    sni: dict[str, list[dict[str, Any]]] = field(default_factory=dict)
    # The GUI store.
    admin_local: dict[str, _Local] = field(default_factory=dict)
    admin_cas: dict[str, x509.Certificate] = field(default_factory=dict)
    admin_groups: dict[str, list[str]] = field(default_factory=dict)
    # The number FortiWeb gives the next intermediate uploaded through the GUI.
    admin_ca_next: int = 1
    https_certificate: str = FACTORY
    https_intermediate: str = ""
    gui: _Local = field(init=False)
    # ADOMs other than root (M5 WP-2i); the policy the HTTPS service presents is in
    # ``serve_adom`` (None = root); every request's login ``vdom``.
    adoms: dict[str, Adom] = field(default_factory=dict)
    serve_adom: str | None = None
    logins: list[str] = field(default_factory=list)
    _root: Adom = field(init=False)

    def __post_init__(self) -> None:
        key = cf.ec_key()
        leaf = cf.make_cert("FortiWeb", key.public_key(), issuer_key=key, san=(HOST,), ca=False)
        self.admin_local[FACTORY] = self._local(leaf, key)
        self.gui = self.admin_local[FACTORY]
        key = cf.ec_key()
        leaf = cf.make_cert("policy", key.public_key(), issuer_key=key, san=(HOST,), ca=False)
        self.local[FACTORY] = self._local(leaf, key)
        self.policies[POLICY] = default_policy()
        # The same dictionaries: requests in another ADOM swap ``policies`` / ``sni`` only.
        self._root = Adom(self.policies, self.sni)

    def add_adom(self, name: str, policy: str = POLICY) -> Adom:
        """An ADOM with one HTTPS server policy on the factory certificate."""
        adom = Adom(policies={policy: default_policy(policy)})
        self.adoms[name] = adom
        return adom

    def _views(self) -> list[Adom]:
        return [self._root, *self.adoms.values()]

    # --- state ----------------------------------------------------------------------------

    def _local(self, leaf: x509.Certificate, key: Any, comment: str = "") -> _Local:
        stem = self.tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        key_file.write_text(_key_pem(key))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        return _Local(leaf, ctx, comment)

    def add_local(self, name: str, leaf: x509.Certificate, key: Any, comment: str = "") -> None:
        self.local[name] = self._local(leaf, key, comment)

    @property
    def factory(self) -> _Local:
        return self.admin_local[FACTORY]

    @property
    def management(self) -> _Local:
        """What the management API presents now."""
        return self.gui

    def add_admin(self, name: str, leaf: x509.Certificate, key: Any, comment: str = "") -> None:
        self.admin_local[name] = self._local(leaf, key, comment)

    def bind_gui(self, name: str, group: str = "") -> None:
        self.https_certificate, self.https_intermediate = name, group
        self.gui = self.admin_local[name]

    def add_intermediate(self, cert: x509.Certificate) -> str:
        """As imported through the GUI: FortiWeb names it."""
        name = f"Inter_Cert_{len(self.intermediates) + 1}"
        self.intermediates[name] = cert
        return name

    def add_sni(self, domain: str, local_cert: str, inter_group: str = "") -> None:
        """An SNI configuration with one entry, used by the policy."""
        self.sni[SNI_NAME] = [
            {
                "id": "1",
                "domain": domain,
                "domain-type": "plain",
                "local-cert": local_cert,
                "inter-group": inter_group,
                "multi-local-cert": "disable",
                "certificate-type": "disable",
            }
        ]
        self.policies[POLICY].update({"sni": "enable", "sni-certificate": SNI_NAME})

    @property
    def policy(self) -> dict[str, Any]:
        return self.policies[POLICY]

    def member(self) -> dict[str, Any]:
        return self.sni[SNI_NAME][0]

    def q_ref(self, name: str) -> int:
        refs = 0
        for view in self._views():
            refs += sum(p.get("certificate") == name for p in view.policies.values())
            refs += sum(m.get("local-cert") == name for ms in view.sni.values() for m in ms)
        return refs

    def group_q_ref(self, name: str) -> int:
        refs = 0
        for view in self._views():
            refs += sum(
                p.get("intermediate-certificate-group") == name for p in view.policies.values()
            )
            refs += sum(m.get("inter-group") == name for ms in view.sni.values() for m in ms)
        return refs

    def serving(self, server_name: str | None) -> _Local:
        """What the policy's HTTPS service presents for this server name."""
        if self.serve_adom is not None:
            # Only the policy itself (no SNI) in another ADOM.
            [policy] = self.adoms[self.serve_adom].policies.values()
            return self.local[policy["certificate"]]
        policy = self.policy
        if policy.get("sni") == "enable" and server_name:
            for member in self.sni.get(policy.get("sni-certificate", ""), []):
                domain = member["domain"]
                matched = (
                    re.fullmatch(domain, server_name)
                    if member["domain-type"] == "regular"
                    else domain.lower() == server_name.lower()
                )
                if matched and member["local-cert"] in self.local:
                    return self.local[member["local-cert"]]
        return self.local[policy["certificate"]]

    def confirm(self, server_name: str = SERVICE_HOST) -> str:
        return f"{server_name}@127.0.0.1:{self.service_port}"

    # --- HTTP -----------------------------------------------------------------------------

    def _info(self, name: str, cert: x509.Certificate) -> dict[str, Any]:
        entry: dict[str, Any] = {
            "_id": name,
            "name": name,
            "serialNumber": _serial_text(cert.serial_number),
            "issuer": cert.issuer.rfc4514_string(),
            "subject": cert.subject.rfc4514_string(),
            "status": "OK",
        }
        if self.return_pem:
            entry["certificate"] = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        return entry

    def _add_ca(self, data: Any, store: dict[str, x509.Certificate]) -> tuple[int, Any]:
        name = data.get("name") if isinstance(data, dict) else None
        if not isinstance(name, str) or name in store or len(name) > 63:
            return 500, None
        try:
            cert = x509.load_pem_x509_certificate(data["certificate"].encode("ascii"))
        except (KeyError, ValueError, AttributeError):
            return 500, None
        store[name] = cert
        return 200, None

    def _route(self, method: str, path: str, body: Any, query: dict[str, str]) -> tuple[int, Any]:
        """(status, results); ``status`` -1 = drop the connection without an answer."""
        if path in self.forbidden:
            return 421, None
        mkey = query.get("mkey", "")
        data = body.get("data") if isinstance(body, dict) else None
        group_path = "cmdb/system/certificate.intermediate-certificate-group"
        match (method, path):
            case ("GET", "system/status.hastatus"):
                if self.ha_state is None:
                    return 404, None
                return 200, {"cfg_sync_state": self.ha_state}
            case ("GET", "cmdb/server-policy/policy"):
                return 200, [dict(p) for p in self.policies.values()]
            case ("PUT", "cmdb/server-policy/policy"):
                policy = self.policies.get(mkey)
                if policy is None or not isinstance(data, dict):
                    return 500, None
                cert = data.get("certificate", policy["certificate"])
                group = data.get("intermediate-certificate-group", "")
                if cert not in self.local or (group and group not in self.groups):
                    return 500, None
                if not self.bind_noop:
                    policy.update({"certificate": cert, "intermediate-certificate-group": group})
                return 200, None
            case ("GET", "cmdb/system/certificate.sni"):
                return 200, [{"name": n, "sz_members": len(m)} for n, m in self.sni.items()]
            case ("GET", "cmdb/system/certificate.sni/members"):
                if mkey not in self.sni:
                    return 500, None
                return 200, [dict(m) for m in self.sni[mkey]]
            case ("PUT", "cmdb/system/certificate.sni/members"):
                members = self.sni.get(mkey, [])
                member = next((m for m in members if m["id"] == query.get("sub_mkey")), None)
                if member is None or not isinstance(data, dict):
                    return 500, None
                cert = data.get("local-cert", member["local-cert"])
                group = data.get("inter-group", "")
                if cert not in self.local or (group and group not in self.groups):
                    return 500, None
                if not self.bind_noop:
                    member.update({"local-cert": cert, "inter-group": group})
                return 200, None
            case ("GET", "system/certificate.local"):
                return 200, [self._info(n, c.leaf) for n, c in self.local.items() if n != FACTORY]
            case ("GET", "cmdb/system/certificate.local"):
                return 200, [
                    {"name": n, "comment": c.comment, "certificate": "", "q_ref": self.q_ref(n)}
                    for n, c in self.local.items()
                    if n != FACTORY
                ]
            case ("PUT", "cmdb/system/certificate.local"):
                entry = self.local.get(mkey)
                if entry is None or not isinstance(data, dict):
                    return 500, None
                entry.comment = str(data.get("comment", entry.comment))
                return 200, None
            case ("DELETE", "cmdb/system/certificate.local"):
                if mkey not in self.local or mkey == FACTORY or self.q_ref(mkey):
                    return 500, None
                del self.local[mkey]
                return 200, None
            case ("POST", "cmdb/system/certificate.local") | (
                "POST",
                "cmdb/system/certificate.intermediate-certificate",
            ):
                # Lab write probe 2026-12-18 (7.6.11, 8.0.8): errcode -7721 "This certificate
                # is invalid", whatever the body.
                return 500, None
            case ("POST", "system/certificate.local.json_cert"):
                return self._import_json(body)
            case ("POST", "system/certificate.json_inter_ca"):
                return self._add_ca(body, self.intermediates)
            case ("GET", "system/certificate.intermediateca"):
                return 200, [self._info(n, c) for n, c in self.intermediates.items()]
            case ("GET", "cmdb/system/certificate.intermediate-certificate"):
                return 200, [{"name": n, "certificate": ""} for n in self.intermediates]
            case ("GET", "cmdb/system/global"):
                return 200, {
                    "https-certificate": self.https_certificate,
                    "https-intermediate-certificate": self.https_intermediate,
                    "hostname": "FortiWeb-808",
                }
            case ("PUT", "cmdb/system/global"):
                if not isinstance(data, dict):
                    return 500, None
                cert = data.get("https-certificate", self.https_certificate)
                group = data.get("https-intermediate-certificate", "")
                if cert not in self.admin_local or (group and group not in self.admin_groups):
                    return 500, None
                if self.bind_noop:
                    return 200, None
                self.bind_gui(cert, group)
                self.restarting = self.restart_on_bind
                return (-1, None) if self.drop_on_bind else (200, None)
            case ("GET", "cmdb/system/admin-certificate.local"):
                return 200, [
                    {
                        "name": n,
                        "comment": c.comment,
                        "certificate": "",
                        "q_ref": int(n == self.https_certificate),
                    }
                    for n, c in self.admin_local.items()
                ]
            case ("POST", "cmdb/system/admin-certificate.local") | (
                "POST",
                "cmdb/system/admin-certificate.intermediate-ca",
            ):
                # Refused like the policy store's cmdb creates (lab write probe 2026-12-18).
                return 500, None
            case ("POST", "system/admin.certlocal"):
                return self._import_pfx(body)
            case ("POST", "system/admin.inter_cert"):
                return self._upload_ca(body)
            case ("PUT", "cmdb/system/admin-certificate.local"):
                entry = self.admin_local.get(mkey)
                if entry is None or not isinstance(data, dict):
                    return 500, None
                entry.comment = str(data.get("comment", entry.comment))
                return 200, None
            case ("DELETE", "cmdb/system/admin-certificate.local"):
                if mkey not in self.admin_local or mkey in (FACTORY, self.https_certificate):
                    return 500, None
                del self.admin_local[mkey]
                return 200, None
            case ("GET", "cmdb/system/admin-certificate.intermediate-ca"):
                return 200, [
                    {"name": n, "certificate": "", "q_ref": self.admin_ca_q_ref(n)}
                    for n in self.admin_cas
                ]
            case ("DELETE", "cmdb/system/admin-certificate.intermediate-ca"):
                if mkey not in self.admin_cas or self.admin_ca_q_ref(mkey):
                    return 500, None
                del self.admin_cas[mkey]
                return 200, None
        for groups_path, groups, known, refs in (
            (group_path, self.groups, set(self.intermediates), self.group_q_ref),
            (
                "cmdb/system/admin-certificate.intermediate-ca-group",
                self.admin_groups,
                set(self.admin_cas),
                lambda n: int(n == self.https_intermediate),
            ),
        ):
            if path in (groups_path, f"{groups_path}/members"):
                return self._group_route(
                    method, path.endswith("/members"), mkey, data, groups, known, refs
                )
        return 404, None

    @staticmethod
    def _group_route(
        method: str,
        members: bool,
        mkey: str,
        data: Any,
        groups: dict[str, list[str]],
        known: set[str],
        refs: Any,
    ) -> tuple[int, Any]:
        name = data.get("name") if isinstance(data, dict) else None
        match (method, members):
            case ("GET", False):
                return 200, [{"name": n, "q_ref": refs(n)} for n in groups]
            case ("POST", False):
                if not isinstance(name, str) or name in groups:
                    return 500, None
                groups[name] = []
                return 200, None
            case ("DELETE", False):
                if mkey not in groups or refs(mkey):
                    return 500, None
                del groups[mkey]
                return 200, None
            case ("GET", True):
                if mkey not in groups:
                    return 500, None
                return 200, [{"id": str(i + 1), "name": n} for i, n in enumerate(groups[mkey])]
            case ("POST", True):
                if mkey not in groups or name not in known or name in groups[mkey]:
                    return 500, None
                groups[mkey].append(name)
                return 200, None
        return 404, None

    def _import_json(self, body: Any) -> tuple[int, Any]:
        """``POST system/certificate.local.json_cert``: a plain body, the key's password in
        ``password`` (the lab probe: ``passwd`` is refused with HTTP 500)."""
        if not isinstance(body, dict) or "passwd" in body:
            return 500, None
        name = body.get("name")
        if not isinstance(name, str) or name in self.local or len(name) > 63:
            return 500, None
        try:
            leaf = x509.load_pem_x509_certificate(body["certificate"].encode("ascii"))
            password = body.get("password")
            key = serialization.load_pem_private_key(
                body["private-key"].encode("ascii"),
                password.encode("ascii") if isinstance(password, str) and password else None,
            )
        except (KeyError, ValueError, TypeError, AttributeError):
            return 500, None
        self.imported.append(
            {k: v for k, v in body.items() if k not in ("private-key", "password")}
        )
        self.imported[-1]["encrypted"] = "ENCRYPTED" in body["private-key"]
        self.add_local(name, leaf, key)
        return 200, None

    def admin_ca_q_ref(self, name: str) -> int:
        """GUI-store groups holding the intermediate."""
        return sum(name in members for members in self.admin_groups.values())

    def _import_pfx(self, body: Any) -> tuple[int, Any]:
        """``POST system/admin.certlocal``: the GUI's PFX upload (``type=PKCS12Certificate``,
        ``password``, file ``certificateWithKeyFile``); the object is named after the file."""
        if not isinstance(body, _Multipart) or body.form.get("type") != "PKCS12Certificate":
            return 500, None
        filename, content = body.files.get("certificateWithKeyFile", ("", b""))
        name = filename.removesuffix(".pfx")
        password = body.form.get("password", "")
        if not filename.endswith(".pfx") or not name or name in self.admin_local or len(name) > 63:
            return 500, None
        try:
            key, leaf, _ = pkcs12.load_key_and_certificates(
                content, password.encode("utf-8") or None
            )
        except ValueError:
            return 500, None
        if key is None or leaf is None:
            return 500, None
        self.imported.append({"name": name, "type": body.form["type"], "encrypted": bool(password)})
        self.add_admin(name, leaf, key)
        return 200, None

    def _upload_ca(self, body: Any) -> tuple[int, Any]:
        """``POST system/admin.inter_cert``: the GUI's upload (``type=localPC``, file
        ``uploadedFile``); FortiWeb names the object ``Inter_Cert_<n>``, not after the file."""
        if not isinstance(body, _Multipart) or body.form.get("type") != "localPC":
            return 500, None
        _, content = body.files.get("uploadedFile", ("", b""))
        try:
            cert = x509.load_pem_x509_certificate(content)
        except ValueError:
            return 500, None
        self.admin_cas[f"Inter_Cert_{self.admin_ca_next}"] = cert
        self.admin_ca_next += 1
        return 200, None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            head = await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), 5)
        except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, TimeoutError, OSError):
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
        login = _login(headers.get("authorization"))
        vdom = login[2] if login is not None else ""
        authorized = (
            login is not None
            and login[:2] == (USER, PASSWORD)
            and (vdom == "root" or vdom in self.adoms)
        )
        self.requests.append((method, path, url.query, authorized))
        self.logins.append(vdom)
        if self.restarting > 0:
            self.restarting -= 1
            writer.close()
            return
        prefix = "/api/v2.0/"
        if not authorized:
            status, results = 401, None
        elif not path.startswith(prefix):
            status, results = 404, None
        else:
            body: Any
            content_type = headers.get("content-type", "")
            if content_type.startswith("multipart/form-data"):
                body = _multipart(content_type, raw)
            else:
                try:
                    body = json.loads(raw) if raw else {}
                except ValueError:
                    body = None
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            view = self.adoms.get(vdom, self._root)
            self.policies, self.sni = view.policies, view.sni
            try:
                status, results = self._route(method, path[len(prefix) :], body, query)
            finally:
                self.policies, self.sni = self._root.policies, self._root.sni
        if status == -1:
            writer.close()
            return
        ok = status == 200
        payload = json.dumps(
            {"results": results if results is not None else {}}
            if ok
            else {"results": {"errcode": -1, "message": "error"}}
        ).encode()
        writer.write(
            f"HTTP/1.1 {status} {'OK' if ok else 'Error'}\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(payload)}\r\nConnection: close\r\n\r\n".encode()
            + payload
        )
        with contextlib.suppress(OSError):
            await writer.drain()
        writer.close()

    async def _service(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        # The agent's TLS check only needs the handshake.
        with contextlib.suppress(Exception):
            await asyncio.wait_for(reader.read(1), 2)
        writer.close()

    def _front(self) -> ssl.SSLContext:
        front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        stem = self.tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        # Any certificate: the SNI callback swaps in the right one before the handshake ends.
        key = cf.ec_key()
        leaf = cf.make_cert("front", key.public_key(), issuer_key=key, san=(HOST,), ca=False)
        cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        key_file.write_text(_key_pem(key))
        front.load_cert_chain(cert_file, key_file)
        return front

    @contextlib.asynccontextmanager
    async def serve(self) -> AsyncIterator["FakeFortiWeb"]:
        api = self._front()

        def management(sslobj: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> None:
            sslobj.context = self.gui.context

        def service(sslobj: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> None:
            sslobj.context = self.serving(name).context

        api.sni_callback = management
        https = self._front()
        https.sni_callback = service
        server = await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=api)
        policy_server = await asyncio.start_server(self._service, "127.0.0.1", 0, ssl=https)
        self.port = server.sockets[0].getsockname()[1]
        self.service_port = policy_server.sockets[0].getsockname()[1]
        try:
            yield self
        finally:
            for s in (server, policy_server):
                s.close()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(s.wait_closed(), 2)
