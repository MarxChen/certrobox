"""An in-process FortiADC for the Connector tests (M5 WP-4).

Two HTTPS listeners on 127.0.0.1: the management API and GUI, which presents the GUI
certificate (``https-server-cert``, from the next connection on; ``Factory`` at first), and one
virtual server's HTTPS service, which presents the certificate of the group its client SSL
profile names: the member whose certificate names the client's server name, else the default one.

Paths, fields and answers follow the read-only diagnostics and the write probes on FortiADC
7.6.8 / 8.0.4 (2026-12-25, ``docs/connectors/fortiadc.md``): a refusal is HTTP 200 with a
negative number in ``payload`` (-15 the name exists, -23 in use, -1 anything else), a wrong
token 401, an unknown path 404, and no answer carries a PEM or a reference count.

- ``GET system_ha/status``, ``system_vdom``; ``GET/PUT system_global``
- ``GET system_certificate_local``, ``PUT ...?mkey=`` (``comments``), ``DELETE ...?mkey=``;
  ``POST upload/certificate_local`` (multipart, ``type=CertKey``)
- ``GET/DELETE system_certificate_intermediate_ca``; ``POST upload/certificate_intmed_ca``
- ``GET/POST/DELETE system_certificate_intermediate_ca_group``, ``GET/POST
  ..._child_group_member?pkey=``
- ``GET/POST/DELETE system_certificate_local_cert_group``, ``GET/POST/PUT/DELETE
  ..._child_group_member?pkey=[&mkey=]``
- ``GET/PUT load_balance_client_ssl_profile`` (``local_certificate_group``,
  ``client_sni_required``), ``GET load_balance_virtual_server``
- ``GET/PUT load_balance_real_server_ssl_profile`` (``local_cert``, may be empty; write probe 9 of
  2026-12-31), ``GET load_balance_pool`` and its ``_child_pool_member?pkey=`` (``rs_profile``)
- ``GET/PUT global_dns_server_general``, on 8.0.4 (``dns_path``) ``global_dns_server_security``
  for the DNS over TLS / HTTPS settings. ``PUT ...?mkey=-1`` (write probe 10 of 2026-12-31): 0
  but nothing kept while neither protocol is enabled; with one enabled an empty certificate is
  refused (-56). A certificate the field names while both are off can be deleted

With virtual domains (``enable_vdoms``; write probes 4 and 5 on 8.0.4, 2026-12-26):

- no ``?vdom=`` is the global view: only the objects of ``global``; a VDOM's view adds its own;
- a read with ``?vdom=global`` is refused for the certificates and empty for everything else;
  only an upload names ``global``, and one that names no VDOM is refused (-56);
- the names of certificates, intermediates and groups are unique on the whole device (-15);
- a VDOM uses the objects of ``global`` but does not change them, nor another VDOM's (-37);
- a read that names a VDOM the unit does not have lists the global groups (a push on 8.0.4,
  2026-12-26 17:40; the other lists and the refusal of a write there are assumed).

**Not seen on a device** (written from the documentation): changing ``https-server-cert`` and
the HTTPS restart after it; the HA states of a cluster; the virtual server's field that names
the client SSL profile. Not probed either: client SSL profiles of ``global``, and whether two
VDOMs may use one name for an intermediate CA group (here refused, like the other names) or a
profile (here allowed).

Every request is recorded (method, path, query, whether it carried the right token); a TLS
handshake without a request records nothing.
"""

import asyncio
import base64
import contextlib
import hashlib
import json
import ssl
import uuid
from collections.abc import AsyncIterator, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, unquote, urlsplit

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.x509.oid import NameOID

from app.certs.parse import fingerprint
from tests import cert_fixtures as cf
from tests.fortiweb_fake import _key_pem, _Multipart, _multipart

# Test value, deliberately low-entropy (not a real token; keeps secret scanners quiet).
TOKEN = "tk" * 16
HOST = "fortiadc.example"
SERVICE_HOST = "www.example.com"
FACTORY = "Factory"
BUILT_IN_GROUP = "LOCAL_CERT_GROUP"
BUILT_IN_PROFILE = "LB_CLIENT_SSL_PROF_DEFAULT"
MARKER = "Managed by CertRoboX"
GROUP = "crx-lab-group"
PROFILE = "crx-lab-ssl"
VIRTUAL_SERVER = "crx-lab-vs"
BUILT_IN_SERVER_PROFILE = "LB_RS_SSL_PROF_MEDIUM"
DNS_GENERAL = "global_dns_server_general"
DNS_SECURITY = "global_dns_server_security"
ROOT = "root"
GLOBAL = "global"

EXISTS = -15
IN_USE = -23
DENIED = -37
EMPTY = -56
REFUSED = -1
# Certificate groups (write probe 6): done, but no member is the default; refused for a second
# default; refused for a certificate that is a member already.
NO_DEFAULT = -154
SECOND_DEFAULT = -155
SAME_CERTIFICATE = -156


def group_of(vdom: str) -> str:
    """The name of a VDOM's own certificate group: no two VDOMs share one."""
    return GROUP if vdom == ROOT else f"{vdom}-group"


def credential_json(token: str = TOKEN) -> str:
    return json.dumps({"api_token": token})


def spki(cert: x509.Certificate) -> str:
    der = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def _is_for(cert: x509.Certificate, server_name: str) -> bool:
    """The unit's choice by server name (write probe 6): SAN and CN, whatever the case, a
    wildcard for one level."""
    try:
        san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names = san.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        names = []
    names += [str(a.value) for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    asked = server_name.lower()
    return any(n.lower() in (asked, f"*.{asked.partition('.')[2]}") for n in names)


@dataclass
class Local:
    leaf: x509.Certificate
    context: ssl.SSLContext
    comments: str = ""
    built_in: bool = False

    @property
    def fingerprint(self) -> str:
        return fingerprint(self.leaf)


def member(local_cert: str, group: str = "", *, default: bool = True) -> dict[str, Any]:
    return {
        "local_cert": local_cert,
        "intermediate_cag": group,
        "default": "enable" if default else "disable",
        "OCSP_stapling": "",
        "extra_local_cert": "",
        "extra_intermediate_cag": "",
        "extra_OCSP_stapling": "",
    }


@dataclass
class Group:
    members: dict[str, dict[str, Any]] = field(default_factory=dict)
    built_in: bool = False


@dataclass
class View:
    """The objects of one VDOM (``root`` holds everything while VDOMs are off)."""

    local: dict[str, Local] = field(default_factory=dict)
    cas: dict[str, x509.Certificate] = field(default_factory=dict)
    ca_groups: dict[str, dict[str, str]] = field(default_factory=dict)
    groups: dict[str, Group] = field(default_factory=dict)
    # Client SSL profile -> certificate group; virtual server -> client SSL profile.
    profiles: dict[str, str] = field(default_factory=dict)
    servers: dict[str, str] = field(default_factory=dict)
    # Virtual server -> fields that replace those answered for it (WP-4e); every other one
    # listens where the simulated service does, with the port written as 7.6.8 does.
    listens: dict[str, dict[str, str]] = field(default_factory=dict)
    # Client SSL profile -> ``client_sni_required`` when it is not ``disable`` (WP-4l).
    client_sni: dict[str, str] = field(default_factory=dict)
    # WP-4n. Real server SSL profile -> its certificate, or empty; real server pool -> the
    # profile of the pool and of each member; virtual server -> its pool.
    server_profiles: dict[str, str] = field(default_factory=dict)
    pools: dict[str, list[str]] = field(default_factory=dict)
    pool_of: dict[str, str] = field(default_factory=dict)
    # The DNS service's certificate, and its fields that are not as at first.
    dns: dict[str, str] = field(default_factory=lambda: {"certificate": ""})


@dataclass
class FakeFortiADC:
    tmp: Path
    # (method, path after /api/) -> the number answered in ``payload`` instead of doing it.
    refuse: dict[tuple[str, str], int] = field(default_factory=dict)
    # Accept a binding change but leave the configuration as it was.
    bind_noop: bool = False
    # Make the change, then drop the connection without an answer.
    drop_on_bind: bool = False
    # After a GUI certificate change, drop this many requests: the HTTPS service restarting.
    restart_on_bind: int = 0
    restarting: int = 0
    # ``local_state`` of system_ha/status.
    ha_state: str = "Standalone"
    vdom_admin: bool = False
    # The VDOM whose virtual server the HTTPS service stands for.
    serve_vdom: str = ROOT
    # Where this version keeps the DNS certificate; ``None``: nowhere.
    dns_path: str | None = DNS_GENERAL
    # The HTTPS service stands for the DNS service's DNS over TLS instead of the virtual server.
    serve_dns: bool = False
    # What a change of a WP-4n setting stores instead of the certificate it names.
    stores_instead: str | None = None
    requests: list[tuple[str, str, str, bool]] = field(default_factory=list)
    imported: list[dict[str, Any]] = field(default_factory=list)
    port: int = 0
    service_port: int = 0
    views: dict[str, View] = field(default_factory=lambda: {ROOT: View(), GLOBAL: View()})
    settings: dict[str, str] = field(
        default_factory=lambda: {
            "hostname": "FortiADC",
            "https-port": "443",
            "https-server-cert": FACTORY,
            "default-intermediate-ca-group": "",
        }
    )
    gui: Local = field(init=False)

    def __post_init__(self) -> None:
        key = cf.ec_key()
        leaf = cf.make_cert("FortiADC", key.public_key(), issuer_key=key, san=(HOST,), ca=False)
        shared = self.views[GLOBAL]
        shared.local[FACTORY] = self._local(leaf, key)
        shared.local[FACTORY].built_in = True
        shared.groups[BUILT_IN_GROUP] = Group({"1": member(FACTORY)}, built_in=True)
        shared.profiles[BUILT_IN_PROFILE] = BUILT_IN_GROUP
        self.gui = self.factory
        self._lab_objects(ROOT)

    def _lab_objects(self, vdom: str) -> None:
        """A group, profile and virtual server as in the lab preparation list."""
        view = self.views[vdom]
        view.groups[group_of(vdom)] = Group({"1": member(FACTORY)})
        view.profiles[PROFILE] = group_of(vdom)
        view.servers[VIRTUAL_SERVER] = PROFILE

    # --- state ----------------------------------------------------------------------------

    @property
    def root(self) -> View:
        return self.views[ROOT]

    def enable_vdoms(self, *names: str) -> None:
        self.vdom_admin = True
        for name in names:
            self.views[name] = View()
            self._lab_objects(name)

    def _local(self, leaf: x509.Certificate, key: Any, comments: str = "") -> Local:
        stem = self.tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        cert_file.write_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        key_file.write_text(_key_pem(key))
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        return Local(leaf, ctx, comments)

    def add_local(
        self,
        name: str,
        leaf: x509.Certificate,
        key: Any,
        comments: str = "",
        *,
        vdom: str = ROOT,
    ) -> None:
        self.views[vdom].local[name] = self._local(leaf, key, comments)

    def bind_gui(self, name: str, group: str = "") -> None:
        self.settings.update({"https-server-cert": name, "default-intermediate-ca-group": group})
        self.gui = self._find(self._gui_view(), name)

    @property
    def factory(self) -> Local:
        return self.views[GLOBAL].local[FACTORY]

    @property
    def management(self) -> Local:
        """What the management API presents now."""
        return self.gui

    def member(self, vdom: str = ROOT, group: str = "", number: str = "1") -> dict[str, Any]:
        return self.views[vdom].groups[group or group_of(vdom)].members[number]

    def _gui_view(self) -> str:
        return GLOBAL if self.vdom_admin else ROOT

    def _find(self, vdom: str, name: str) -> Local:
        return self.views[vdom].local.get(name) or self.views[GLOBAL].local[name]

    def _seen(self, vdom: str) -> Iterator[View]:
        yield self.views[GLOBAL]
        if vdom != GLOBAL:
            yield self.views[vdom]

    def _named(self, kind: str, name: str) -> bool:
        """Some view has an object of this kind (a field of ``View``) with this name."""
        return any(name in getattr(view, kind) for view in self.views.values())

    def _missing(self, kind: str, name: str) -> int:
        """The answer to changing an object the asked view does not own."""
        return DENIED if self._named(kind, name) else REFUSED

    def serving(self, server_name: str | None) -> Local:
        """What the virtual server presents for this server name."""
        view, shared = self.views[self.serve_vdom], self.views[GLOBAL]
        used = view.profiles[view.servers[VIRTUAL_SERVER]]
        group = view.groups.get(used) or shared.groups[used]
        entries = [group.members[n] for n in sorted(group.members, key=int)]
        held = [self._find(self.serve_vdom, entry["local_cert"]) for entry in entries]
        for one in held:
            if server_name is not None and _is_for(one.leaf, server_name):
                return one
        chosen = [h for h, e in zip(held, entries, strict=True) if e["default"] == "enable"]
        return (chosen or held)[0]

    def confirm(self, server_name: str = SERVICE_HOST) -> str:
        return f"{server_name}@127.0.0.1:{self.service_port}"

    # --- references -----------------------------------------------------------------------

    def _members(self) -> Iterator[dict[str, Any]]:
        for view in self.views.values():
            for group in view.groups.values():
                yield from group.members.values()

    def _local_used(self, name: str) -> bool:
        views = self.views.values()
        return (
            self.settings["https-server-cert"] == name
            or any(name in (m["local_cert"], m["extra_local_cert"]) for m in self._members())
            or any(name in v.server_profiles.values() for v in views)
            or any(name == v.dns["certificate"] for v in views if self._dns_on(v))
        )

    def _ca_group_used(self, name: str) -> bool:
        return self.settings["default-intermediate-ca-group"] == name or any(
            name in (m["intermediate_cag"], m["extra_intermediate_cag"]) for m in self._members()
        )

    def _ca_used(self, name: str) -> bool:
        return any(name in g.values() for v in self.views.values() for g in v.ca_groups.values())

    # --- answers --------------------------------------------------------------------------

    @staticmethod
    def _info(name: str, cert: x509.Certificate, built_in: bool = False) -> dict[str, Any]:
        sha1 = cert.fingerprint(hashes.SHA1()).hex().upper()  # noqa: S303
        serial = f"{cert.serial_number:X}"
        return {
            "mkey": name,
            "sn": "0" * (len(serial) % 2) + serial,
            "fingerprint": ":".join(sha1[i : i + 2] for i in range(0, len(sha1), 2)),
            "pin-sha256": spki(cert),
            "issuer": cert.issuer.rfc4514_string(),
            "subject": cert.subject.rfc4514_string(),
            "status": "OK",
            "_nondeletable": int(built_in),
            "_noneditable": int(built_in),
        }

    def _fits(self, name: str) -> bool:
        """64 characters are kept with virtual domains (write probe 11); the handbook says 35."""
        return 0 < len(name) <= (64 if self.vdom_admin else 35)

    def _import_local(self, body: Any, view: View) -> int:
        if not isinstance(body, _Multipart) or body.form.get("type") != "CertKey":
            return REFUSED
        name, password = body.form.get("mkey", ""), body.form.get("passwd", "")
        if not self._fits(name):
            return REFUSED
        if self._named("local", name):
            return EXISTS
        key_pem = body.files.get("key", ("", b""))[1]
        try:
            leaf = x509.load_pem_x509_certificate(body.files.get("cert", ("", b""))[1])
            key = serialization.load_pem_private_key(key_pem, password.encode() or None)
        except (ValueError, TypeError):
            return -4450
        self.imported.append(
            {
                "name": name,
                "vdom": body.form.get("vdom", ""),
                "encrypted": b"BEGIN ENCRYPTED PRIVATE KEY" in key_pem,
            }
        )
        view.local[name] = self._local(leaf, key)
        return 0

    def _import_ca(self, body: Any, view: View) -> int:
        if not isinstance(body, _Multipart):
            return REFUSED
        name = body.form.get("mkey", "")
        if not self._fits(name):
            return REFUSED
        if self._named("cas", name):
            return EXISTS
        try:
            view.cas[name] = x509.load_pem_x509_certificate(body.files.get("cert", ("", b""))[1])
        except ValueError:
            return -4450
        return 0

    def _delete(self, view: View, kind: str, name: str, used: bool) -> int:
        store = getattr(view, kind)
        if name not in store:
            return self._missing(kind, name)
        if used:
            return IN_USE
        del store[name]
        return 0

    def _set_global(self, body: Any) -> int:
        """HTTP status -1 = drop the connection after the change."""
        certificate = body.get("https-server-cert", self.settings["https-server-cert"])
        group = body.get(
            "default-intermediate-ca-group", self.settings["default-intermediate-ca-group"]
        )
        view = self._gui_view()
        seen = list(self._seen(view))
        if not any(certificate in v.local for v in seen):
            return REFUSED
        if group and not any(group in v.ca_groups for v in seen):
            return REFUSED
        if not self.bind_noop:
            self.bind_gui(certificate, group)
            self.restarting = self.restart_on_bind
        return 0

    def _add_member(self, group: Group | None, vdom: str, body: Any) -> int:
        """A new member gets the number asked for, else the lowest free one (write probe 6)."""
        seen = list(self._seen(vdom))
        if group is None or not any(body["local_cert"] in v.local for v in seen):
            return REFUSED
        held = group.members
        entry = {**member(FACTORY), **{k: v for k, v in body.items() if k != "mkey"}}
        if any(m["local_cert"] == entry["local_cert"] for m in held.values()):
            return SAME_CERTIFICATE
        if entry["default"] == "enable" and any(m["default"] == "enable" for m in held.values()):
            return SECOND_DEFAULT
        free = next(n for n in range(1, len(held) + 2) if str(n) not in held)
        number = str(body.get("mkey") or free)
        if number in held:
            return EXISTS
        held[number] = entry
        return self._without_default(group)

    @staticmethod
    def _without_default(group: Group) -> int:
        """The answer to a member added or deleted: done either way."""
        members = group.members.values()
        return NO_DEFAULT if members and all(m["default"] != "enable" for m in members) else 0

    def _set_profile(self, view: View, vdom: str, name: str, body: Any) -> int:
        group = body["local_certificate_group"]
        if name not in view.profiles:
            return self._missing("profiles", name)
        if not any(group in v.groups for v in self._seen(vdom)):
            return REFUSED
        if not self.bind_noop:
            view.profiles[name] = group
        return 0

    def _set_direct(
        self, holder: dict[str, str], key: str, field_name: str, vdom: str, body: Any
    ) -> int:
        """A setting that names one certificate, or none."""
        certificate = body[field_name]
        if certificate and not any(certificate in v.local for v in self._seen(vdom)):
            return REFUSED
        if not self.bind_noop:
            holder[key] = certificate if self.stores_instead is None else self.stores_instead
            self.stores_instead = None
        return 0

    def _dns(self, view: View) -> dict[str, str]:
        return {
            "dot_status": "disable",
            "dot_port": "853",
            "dohs_status": "disable",
            "dohs_port": "443",
            **view.dns,
        }

    def _dns_on(self, view: View) -> bool:
        return "enable" in (self._dns(view)["dot_status"], self._dns(view)["dohs_status"])

    def _set_member(self, view: View, vdom: str, query: dict[str, str], body: Any) -> int:
        group = view.groups.get(query.get("pkey", ""))
        if group is None:
            return self._missing("groups", query.get("pkey", ""))
        entry = group.members.get(query.get("mkey", ""))
        if entry is None:
            return REFUSED
        seen = list(self._seen(vdom))
        certificate = body.get("local_cert", entry["local_cert"])
        ca_group = body.get("intermediate_cag", entry["intermediate_cag"])
        if not any(certificate in v.local for v in seen):
            return REFUSED
        if ca_group and not any(ca_group in v.ca_groups for v in seen):
            return REFUSED
        if not self.bind_noop:
            entry.update({k: v for k, v in body.items() if k in entry})
        return 0

    def _route(self, method: str, path: str, body: Any, query: dict[str, str]) -> tuple[int, Any]:
        """(HTTP status, ``payload``); status -1 drops the connection without an answer."""
        if (method, path) in self.refuse:
            return 200, self.refuse[(method, path)]
        vdom = query.get("vdom", GLOBAL) if self.vdom_admin else ROOT
        if vdom not in self.views:
            if method != "GET" or not self.vdom_admin:
                return 200, REFUSED
            vdom, query = GLOBAL, {k: v for k, v in query.items() if k != "vdom"}
        if self.vdom_admin:
            if path.startswith("upload/"):
                if "vdom" not in query or not body.form.get("vdom"):
                    return 200, EMPTY
            elif query.get("vdom") == GLOBAL:
                empty = method == "GET" and path != "system_certificate_local"
                return 200, [] if empty else REFUSED
        view = self.views[vdom]
        seen = list(self._seen(vdom))
        name, parent = query.get("mkey", ""), query.get("pkey", "")
        local, ca = "system_certificate_local", "system_certificate_intermediate_ca"
        answer: Any = None
        match method, path:
            case "GET", "system_ha/status":
                answer = {"mode": "standalone", "local_state": self.ha_state, "peers": []}
            case "GET", "system_vdom":
                answer = [{"mkey": v} for v in self.views if v != GLOBAL]
            case "GET", "system_global":
                state = "enable" if self.vdom_admin else "disable"
                answer = {**self.settings, "vdom-admin": state}
            case "PUT", "system_global":
                answer = self._set_global(body)
                if answer == 0 and self.drop_on_bind:
                    return -1, None
            case "GET", "system_certificate_local":
                answer = [
                    {**self._info(n, c.leaf, c.built_in), "comments": c.comments}
                    for v in seen
                    for n, c in v.local.items()
                ]
            case "PUT", "system_certificate_local":
                answer = self._missing("local", name)
                if name in view.local:
                    view.local[name].comments = body["comments"]
                    answer = 0
            case "DELETE", "system_certificate_local":
                answer = self._delete(view, "local", name, self._local_used(name))
            case "POST", "upload/certificate_local":
                answer = self._import_local(body, view)
            case "GET", "system_certificate_intermediate_ca":
                answer = [self._info(n, c) for v in seen for n, c in v.cas.items()]
            case "DELETE", "system_certificate_intermediate_ca":
                answer = self._delete(view, "cas", name, self._ca_used(name))
            case "POST", "upload/certificate_intmed_ca":
                answer = self._import_ca(body, view)
            case "GET", p if p == f"{ca}_group":
                answer = [
                    {"mkey": n, "member_count": len(m)}
                    for v in seen
                    for n, m in v.ca_groups.items()
                ]
            case "POST", p if p == f"{ca}_group":
                answer = EXISTS if self._named("ca_groups", body["mkey"]) else 0
                if answer == 0:
                    view.ca_groups[body["mkey"]] = {}
            case "DELETE", p if p == f"{ca}_group":
                answer = self._delete(view, "ca_groups", name, self._ca_group_used(name))
            case "GET", p if p == f"{ca}_group_child_group_member":
                answer = [
                    {"mkey": n, "intmed_ca": c}
                    for v in seen
                    for n, c in v.ca_groups.get(parent, {}).items()
                ]
            case "POST", p if p == f"{ca}_group_child_group_member":
                answer = REFUSED
                if parent in view.ca_groups and any(body["intmed_ca"] in v.cas for v in seen):
                    members = view.ca_groups[parent]
                    members[str(len(members) + 1)] = body["intmed_ca"]
                    answer = 0
            case "GET", p if p == f"{local}_cert_group":
                answer = [
                    {
                        "mkey": n,
                        "member_count": len(g.members),
                        "_noneditable": int(g.built_in),
                    }
                    for v in seen
                    for n, g in v.groups.items()
                ]
            case "GET", p if p == f"{local}_cert_group_child_group_member":
                answer = [
                    {"mkey": n, "_noneditable": int(g.built_in), **m}
                    for v in seen
                    for key, g in v.groups.items()
                    if key == parent
                    for n, m in g.members.items()
                ]
            case "PUT", p if p == f"{local}_cert_group_child_group_member":
                answer = self._set_member(view, vdom, query, body)
                if answer == 0 and self.drop_on_bind:
                    return -1, None
            case "POST", p if p == f"{local}_cert_group":
                answer = EXISTS if self._named("groups", body["mkey"]) else 0
                if answer == 0:
                    view.groups[body["mkey"]] = Group()
            case "DELETE", p if p == f"{local}_cert_group":
                used = any(name in v.profiles.values() for v in self.views.values())
                answer = self._delete(view, "groups", name, used)
            case "POST", p if p == f"{local}_cert_group_child_group_member":
                answer = self._add_member(view.groups.get(parent), vdom, body)
                # Not while a new group gets its first member: nothing is bound by that.
                if self.drop_on_bind and body["default"] != "enable" and answer in (0, NO_DEFAULT):
                    return -1, None
            case "DELETE", p if p == f"{local}_cert_group_child_group_member":
                group = view.groups.get(parent, Group())
                gone = group.members.pop(name, None) is not None
                answer = self._without_default(group) if gone else REFUSED
            case "GET", "load_balance_client_ssl_profile":
                answer = [
                    {
                        "mkey": n,
                        "local_certificate_group": g,
                        "client_sni_required": v.client_sni.get(n, "disable"),
                        "_noneditable": int(n == BUILT_IN_PROFILE),
                    }
                    for v in seen
                    for n, g in v.profiles.items()
                ]
            case "PUT", "load_balance_client_ssl_profile":
                answer = self._set_profile(view, vdom, name, body)
                if answer == 0 and self.drop_on_bind:
                    return -1, None
            case "GET", "load_balance_virtual_server":
                answer = [
                    {
                        "mkey": n,
                        "status": "enable",
                        "client_ssl_profile": p,
                        "addr-type": "ipv4",
                        "address": "127.0.0.1",
                        "address6": "::",
                        "port": f"{self.service_port} ",
                        "pool": v.pool_of.get(n, ""),
                        **v.listens.get(n, {}),
                    }
                    for v in seen
                    for n, p in v.servers.items()
                ]
            case "GET", "load_balance_real_server_ssl_profile":
                # Only the VDOMs have any (8.0.4), each its own built-in ones too.
                own = [] if vdom == GLOBAL else [*view.server_profiles.items()]
                built_in = [] if vdom == GLOBAL else [(BUILT_IN_SERVER_PROFILE, "")]
                answer = [
                    {"mkey": n, "ssl": "enable", "local_cert": c, "_noneditable": int(i == 0)}
                    for i, group in enumerate((built_in, own))
                    for n, c in group
                ]
            case "PUT", "load_balance_real_server_ssl_profile":
                answer = REFUSED
                if name in view.server_profiles:
                    answer = self._set_direct(view.server_profiles, name, "local_cert", vdom, body)
                if answer == 0 and self.drop_on_bind:
                    return -1, None
            case "GET", "load_balance_pool":
                answer = [{"mkey": n, "rs_profile": p[0]} for n, p in view.pools.items()]
            case "GET", "load_balance_pool_child_pool_member":
                answer = [
                    {"mkey": str(i), "ssl": "disable", "rs_profile": p}
                    for i, p in enumerate(view.pools.get(parent, [])[1:], 1)
                ]
            case "GET", p if p in (DNS_GENERAL, DNS_SECURITY):
                if vdom == GLOBAL:
                    return 200, REFUSED
                if p == self.dns_path:
                    answer = self._dns(view)
                elif p == DNS_GENERAL:
                    answer = {"gds_status": "disable", "doh_status": "disable"}
                else:
                    return 404, None
            case "PUT", p if p == self.dns_path:
                if name != "-1":
                    return 400, "Query string should contain ?mkey="
                if not self._dns_on(view):
                    return 200, 0  # and keeps nothing
                if not body["certificate"]:
                    return 200, EMPTY
                answer = self._set_direct(view.dns, "certificate", "certificate", vdom, body)
            case _:
                return 404, None
        return 200, answer

    # --- HTTP -----------------------------------------------------------------------------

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
        authorized = headers.get("apitoken") == TOKEN
        self.requests.append((method, path, url.query, authorized))
        if self.restarting > 0:
            self.restarting -= 1
            writer.close()
            return
        body: Any
        content_type = headers.get("content-type", "")
        if content_type.startswith("multipart/form-data"):
            body = _multipart(content_type, raw)
        else:
            body = json.loads(raw) if raw else {}
        status: int
        payload: Any
        if not authorized:
            status, payload = 401, None
        elif not path.startswith("/api/"):
            status, payload = 404, None
        else:
            query = {k: v[0] for k, v in parse_qs(url.query).items()}
            status, payload = self._route(method, path.removeprefix("/api/"), body, query)
        if status == -1:
            writer.close()
            return
        content = json.dumps({"payload": payload}).encode()
        writer.write(
            f"HTTP/1.1 {status} X\r\nContent-Type: application/json\r\n"
            f"Content-Length: {len(content)}\r\nConnection: close\r\n\r\n".encode()
            + content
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
        # Any certificate: the SNI callback swaps in the right one before the handshake ends.
        key = cf.ec_key()
        leaf = cf.make_cert("front", key.public_key(), issuer_key=key, san=(HOST,), ca=False)
        return self._local(leaf, key).context

    @contextlib.asynccontextmanager
    async def serve(self) -> AsyncIterator["FakeFortiADC"]:
        def management(sslobj: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> None:
            sslobj.context = self.gui.context

        def service(sslobj: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> int | None:
            view = self.views[self.serve_vdom]
            if self.serve_dns:
                if not view.dns["certificate"]:
                    return ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE
                sslobj.context = self._find(self.serve_vdom, view.dns["certificate"]).context
                return None
            serving = self.serving(name)
            if view.client_sni.get(view.servers[VIRTUAL_SERVER]) == "enable" and (
                name is None or not _is_for(serving.leaf, name)
            ):
                return ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE
            sslobj.context = serving.context
            return None

        api, https = self._front(), self._front()
        api.sni_callback = management
        https.sni_callback = service
        server = await asyncio.start_server(self._handle, "127.0.0.1", 0, ssl=api)
        virtual = await asyncio.start_server(self._service, "127.0.0.1", 0, ssl=https)
        self.port = server.sockets[0].getsockname()[1]
        self.service_port = virtual.sockets[0].getsockname()[1]
        try:
            yield self
        finally:
            for s in (server, virtual):
                s.close()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(s.wait_closed(), 2)
