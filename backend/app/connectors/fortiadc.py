"""FortiADC Connector (M5 WP-4, approved with AUTH-WP-4 on 2026-12-25; WP-4b, AUTH-WP-4b).

Services: ``management`` (the certificate of the administrative GUI, which the REST API also
presents) and ``cert_group`` (one member of a local certificate group, scope ``group`` +
``member``, optional ``vdom``; F-2). A business certificate reaches the clients as virtual
server -> client SSL profile -> local certificate group -> member: only the member changes, so
one push takes effect on every virtual server whose profile uses the group.

Creating the group (WP-4b S-6, WP-4p O-1..O-6): the scope names a group that does not exist yet,
``profile_group_name(profile, vdom)``: ``bind`` creates it for that client SSL profile and points
the profile at it, so from then on a push concerns that profile's virtual servers only: all of
them, when several use it (WP-4u, which replaced O-4). The profile may use a built-in group,
which has no member this Connector may change, or any other one, for example a group that several
profiles or every VDOM share: the new group then takes over its members, with their numbers, and
only the scope's member gets the new certificate.
Such a scope is the person's consent (the binding form offers it behind a switch); no group is
created for any other. Refused when more virtual servers use the profile than ``used_by`` can
name, since the person could not see them all. A built-in profile, or one of ``global``, is never
changed, and no profile is copied (S-7).

Another certificate in the same group (SNI, WP-4k): with ``TargetInfo.adds_entry`` the scope's
member is one the push adds, with that number, beside those that are there. The device then picks
by the name the client asks for (write probe 6 on 8.0.4, 2026-12-29): a certificate whose Common
Name or SAN matches, else the default member, else the first one; "Client SNI Required" of the
client SSL profile plays no part. A rollback of the first push and a removal delete that member
only. A member whose certificate is not ours is never changed.

Settings that name one certificate themselves (WP-4n): ``server_ssl`` (a real server SSL profile,
scope ``profile`` + optional ``vdom``), the certificate FortiADC presents to back ends that ask
for one, and ``dns_tls`` (scope optional ``vdom``), the one DNS over TLS and DNS over HTTPS share.
Only the field that names the certificate is written, then read again. A profile's may be empty
before a push (``EMPTY_DETAIL``): a rollback and a removal then empty it again. While neither DNS
protocol is enabled the device answers 0 and keeps no certificate, and with one enabled the field
cannot be empty (write probe 10, both versions, 2026-12-31): a push is refused until one is on.
Neither setting can name intermediates, so none are imported (N-13). Built-in profiles are never
changed or copied (N-4).

The REST API (``/api/<resource>``) takes a REST API administrator's token in the header
``APITOKEN`` (F-1; ``Authorization: Bearer`` is refused). It is sent only to a pinned
management certificate. Every FortiADC VM presents the same ``Factory`` certificate (lab,
2026-12-25), so pinning that one does not tell two devices apart. Refusals often come as HTTP
200 with a negative number in ``payload``: every answer is checked for it.

Confirmed on FortiADC 7.6.8 and 8.0.4 by the read-only diagnostics and the write probes of
2026-12-25 (``docs/connectors/fortiadc.md``), without virtual domains:

- ``GET system_global`` (``vdom-admin``, ``https-server-cert``,
  ``default-intermediate-ca-group``), ``system_ha/status`` (``local_state``), ``system_vdom``;
- ``GET system_certificate_local``: ``mkey``, ``comments``, ``sn``, ``fingerprint`` (SHA-1),
  ``pin-sha256`` (SHA-256 of the public key); no PEM, no reference count;
- ``POST upload/certificate_local`` (multipart ``type=CertKey``, ``mkey``, ``passwd``,
  ``vdom``, files ``cert`` and ``key``: the key as encrypted PKCS#8);
  ``PUT system_certificate_local?mkey=`` writes ``comments``;
- ``POST upload/certificate_intmed_ca`` (multipart ``mkey``, ``passwd`` empty, ``vdom``, file
  ``cert``); an intermediate CA has no comment field;
- ``POST system_certificate_intermediate_ca_group`` and its ``_child_group_member?pkey=``
  (``intmed_ca``);
- ``PUT system_certificate_local_cert_group_child_group_member?pkey=&mkey=`` with only
  ``local_cert`` and ``intermediate_cag``: the member's other fields stay;
- a name in use is refused (-15), an object in use is not deleted (-23);
- ``POST`` / ``DELETE system_certificate_local_cert_group`` and its members (the first member
  gets number 1), and ``PUT load_balance_client_ssl_profile?mkey=`` with only
  ``local_certificate_group``: the profile's other fields stay (write probe 3).

Virtual domains (F-5), confirmed on 8.0.4 by write probes 4 and 5 (2026-12-26, WP-4g):

- a call without ``?vdom=`` concerns the global objects only, which every VDOM sees and may use
  but not change (-37); ``vdom=global`` is right for the two uploads only;
- the names of certificates, intermediates and certificate groups are unique on the whole
  device: one taken by another VDOM is refused (-15) and not visible from here.

So each VDOM, and ``global``, has its own objects: a push uses and a cleanup deletes only those
of its place. ``global`` is the place of the GUI's certificate and of the certificate groups
created there: the scope's ``vdom`` is then ``global``, the certificate is imported once and
every VDOM whose client SSL profiles use the group gets it at once (WP-4i). A binding in a VDOM
may also keep its certificate in ``global`` (``TargetInfo.shared_store``, O-7), where every VDOM
can use it, private key included. Write probe 7 (8.0.4, 2026-12-30): the group of a VDOM holds
its own and global certificates side by side; a VDOM's profile moves from a global group to one
of its VDOM and back; a group in use is not deleted (-23).

With virtual domains every name tells the place, in up to 63 characters: a certificate in a VDOM
is ``<short name>_<vdom>_<yyyymmdd>``, one in ``global`` ``g_<short name>-<yyyymmdd>`` (WP-4s); in
a VDOM groups end with ``_<vdom>_certgrp`` and ``_<vdom>_chaincagrp``, in ``global`` they start with
``g_`` (WP-4r), and intermediates are named like them. The intermediates are where the certificate
is, their group where the certificate group is: a VDOM's holds global intermediates too (WP-4s,
write probe 11 on 8.0.4, 2026-12-31). Objects made before keep their names, and are found, used
and cleaned up under those.

**Not verified on a device**: changing ``https-server-cert`` (its call is, by write probe 10), a
push under the names of WP-4s (its calls are, by the write probes) and an HA cluster (F-8). The
virtual server's field that names its client SSL profile is found by its value (confirmed in the
console on 7.6.8, 2026-12-26; its name was not recorded).

Objects without virtual domains: the certificate ``<short name>-<yyyymmdd>`` with the marker in
``comments`` (F-9); its intermediates ``<certificate>_chainca`` (``_chainca1``, ... when there
are several) and their group ``<certificate>_chaincagrp`` (M5 WP-4d; within 35
characters, the handbook's limit, see ``chain_base``). Before WP-4d, and still when such a
name is taken by something else, they are named after their content: ``crx-ca-<SHA-256>`` and
``crx-<SHA-256 of the chain>_chaincagrp``. An existing object is used again only when it is
ours and holds the same certificate, and is never overwritten.

- ``bind``: the member, or the GUI setting, gets the certificate and the group together, then is
  read again. The GUI may restart its HTTPS service: as for FortiWeb, the setting is read until
  it answers steadily.
- ``commit``: nothing (FortiADC applies configuration at once).
- ``rollback``: the previous certificate and group are still on the device: bind them again.
  Taking the GUI certificate off is a rollback to ``Factory`` (F-7). After a push that created
  the group, the profile gets its earlier group back and the created group is deleted (S-8, O-5).
- ``cleanup``: deletes marked certificates that nothing uses, then our groups and intermediates
  that nothing uses any more.
- ``inventory`` (F-6): the group members with the virtual servers that use each group, and the
  certificates with what uses them; GET only.
"""

import asyncio
import contextlib
import hashlib
import ipaddress
import json
import re
import secrets
from collections.abc import Collection, Mapping, Sequence
from dataclasses import dataclass, field
from typing import Any, ClassVar

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from app.agent.protocol import DEFAULT_INTERVALS
from app.certs.parse import public_key_pin
from app.connectors.base import (
    ADDRESSES_CUT,
    ADDRESSES_DETAIL,
    CLIENT_SNI_DETAIL,
    DEFAULT_FINGERPRINT_DETAIL,
    DEVICE_API_ERROR,
    DEVICE_AUTH_FAILED,
    DEVICE_INVALID_PARAMS,
    DEVICE_REJECTED,
    DEVICE_TIMEOUT,
    DEVICE_TRUST_FAILED,
    DEVICE_UNREACHABLE,
    DEVICE_UNSUPPORTED,
    EMPTY_DETAIL,
    FACTORY_KEY_DETAIL,
    INVENTORY_MAX,
    PUBLIC_KEY_DETAIL,
    REPLACED_DETAIL,
    SEGMENTS_MAX,
    SERIAL_DETAIL,
    SERVER_PROFILES_DETAIL,
    SERVES_DETAIL,
    SERVES_LISTED,
    SHA1_DETAIL,
    USED_BY_MAX,
    CertMaterial,
    ConnectorError,
    DeviceBinding,
    DeviceInventory,
    InventoryObject,
    ScopeOption,
    TargetInfo,
    UploadedObject,
)
from app.connectors.devices import DeviceDefinition, NoParams
from app.connectors.pinned_http import PinMismatch, PinnedTransport, url_host

KIND = "fortiadc"
MANAGEMENT = "management"
CERT_GROUP = "cert_group"
# Settings that name one certificate themselves (WP-4n): a real server SSL profile, and the DNS
# service's DNS over TLS and DNS over HTTPS, which share one.
SERVER_SSL = "server_ssl"
DNS_TLS = "dns_tls"
DIRECT = (SERVER_SSL, DNS_TLS)
SERVICES = (MANAGEMENT, CERT_GROUP, *DIRECT)
DEFAULT_PORT = 443
# The factory certificate of the administrative GUI.
FACTORY_CERT = "Factory"
# Its public key (``pin-sha256``) and SHA-256, the same on both lab units and versions
# (2026-12-25). The API reports no SHA-256, so the certificate a removal will bring back is
# recognised by the public key the device reports over the pinned connection.
FACTORY_SPKI = "AMt/qoVnNCLH+mCwpeuVgivU6fG+G5AD1seQIac+Ov4="
FACTORY_SHA256 = "c4c76487fb786710b11aa502ef98cd753e315b92ab53842738648e9027eb3c62"
# Written in ``comments`` of every certificate this Connector imports (F-9).
MARKER = "Managed by CertRoboX"
# The longest certificate name of the handbook; ``VDOM_NAME_MAX`` with virtual domains.
NAME_MAX = 35
CA_PREFIX = "crx-ca-"
GROUP_PREFIX = "crx-"
GROUP_SUFFIX = "_chaincagrp"
CA_SUFFIX = "_chainca"
# ``DeviceBinding.details`` key: the intermediate CA group bound with the certificate (F-10).
GROUP_DETAIL = "intermediate_group"
# The local certificate group created for a client SSL profile (WP-4b S-6): its name's end, and
# the number the device gives the only member.
PROFILE_GROUP_SUFFIX = "_certgrp"
_PROFILE_ROOM = NAME_MAX - len(GROUP_PREFIX) - len(PROFILE_GROUP_SUFFIX)
# With virtual domains every name tells its object's place (WP-4r, WP-4s): what it starts with in
# ``global``. Such names may be longer than the handbook says: both kinds of group keep 63
# characters and are cut without an error beyond, certificates and intermediates keep at least 64
# (8.0.4, write probes 8 and 11 of 2026-12-31). Without virtual domains names stay as they were.
GLOBAL_PREFIX = "g_"
VDOM_NAME_MAX = 63
# How much of a VDOM's name an intermediate's had before WP-4s.
PLACE_MAX = 10
CREATED_MEMBER = 1
ROOT_VDOM = "root"
# The place of the objects every VDOM sees, where the GUI's certificate must be; also the scope's
# VDOM of a certificate group created there (WP-4i). Named only by the uploads: any other call
# reaches it without ``?vdom=``.
GLOBAL = "global"
DETAIL_VALUE_MAX = 64
USED_BY_NAME_MAX = 130
PROFILES_MAX = 200
# How ``used_by`` names the GUI setting: its label in the GUI.
GUI_SETTING = "HTTPS Server Cert"
# How it names the settings of WP-4n.
SERVER_SSL_LABEL = "Real Server SSL Profile"
DNS_LABEL = "DNS over TLS/HTTPS"
DNS_OFF = "enable DNS over TLS or DNS over HTTPS on the device first: it keeps no certificate now"
# Why a scope option would be refused (``ScopeOption.unsupported``).
UNSUPPORTED_BUILT_IN = "built_in"
UNSUPPORTED_MULTIPLE = "multiple_certificates"
UNSUPPORTED_OCSP = "ocsp_stapling"
# Only of a group to create (WP-4u): more virtual servers use the client SSL profile than
# ``used_by`` can name. Reads from before WP-4u may have ``shared_profile``: more than one.
UNSUPPORTED_TOO_MANY = "too_many_servers"
_GLOBAL_GROUP_DETAIL = (
    "the certificate group belongs to every VDOM: bind it with the VDOM name global instead"
)
_UNSUPPORTED_DETAIL = {
    UNSUPPORTED_BUILT_IN: "the certificate group is built in and cannot be changed",
    UNSUPPORTED_MULTIPLE: "the group member uses a second certificate (RSA and ECDSA)",
    UNSUPPORTED_OCSP: "the group member uses OCSP stapling",
}

_GLOBAL_SETTINGS = "system_global"
_LOCAL = "system_certificate_local"
_LOCAL_GROUP = "system_certificate_local_cert_group"
_CA = "system_certificate_intermediate_ca"
_CA_GROUP = "system_certificate_intermediate_ca_group"
_MEMBER = "_child_group_member"
_LOCAL_UPLOAD = "upload/certificate_local"
_CA_UPLOAD = "upload/certificate_intmed_ca"
_PROFILE = "load_balance_client_ssl_profile"
# What a created group takes over of a member (WP-4p O-3); one with more is refused (F-3, F-4).
_CARRIED_FIELDS = ("local_cert", "intermediate_cag", "default")
_PROFILE_GROUP = "local_certificate_group"
_PROFILE_SNI = "client_sni_required"
_VIRTUAL_SERVER = "load_balance_virtual_server"
_SERVER_PROFILE = "load_balance_real_server_ssl_profile"
_SERVER_PROFILE_CERT = "local_cert"
_POOL = "load_balance_pool"
_POOL_MEMBER = "load_balance_pool_child_pool_member"
# The DNS service's settings: 7.6.8 has the certificate in the first, 8.0.4 in the second, where
# the first is there without it (write probe 9 of 2026-12-31).
_DNS_SETTINGS = ("global_dns_server_general", "global_dns_server_security")
_DNS_CERT = "certificate"
# There is one per VDOM, without a name; a PUT without this is refused (HTTP 400, write probe 10).
_DNS_KEY = "-1"
# What the binding form shows of the DNS service: the port of each protocol that is enabled.
_DNS_PORTS = {"dot": ("dot_status", "dot_port"), "dohs": ("dohs_status", "dohs_port")}

# FortiADC's answers in ``payload`` (``GET platform/errMsg``, 7.6.8 and 8.0.4).
_REFUSED = {
    -15: "an object with this name already exists",
    -23: "the object is in use",
    -37: "permission denied",
    -155: "the certificate group has a default certificate already",
    -156: "the certificate is in the certificate group already",
}
# The answer to adding or deleting a member that leaves the group without a default certificate:
# the change was made all the same (8.0.4, write probe 6 of 2026-12-29).
_NO_DEFAULT = -154
# ``local_state`` of a unit whose configuration can be changed; anything else is refused.
_WRITABLE_HA_STATES = frozenset({"standalone", "primary", "master"})

# The token goes into an HTTP header: printable, no spaces. FortiADC documents no format.
_TOKEN_RE = re.compile(r"^[!-~]{8,512}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$")
_OBJECT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9 _.()-]{0,62}$")
# A virtual server's ``port``: up to eight ports or ranges.
_PORTS_RE = re.compile(r"^\d{1,5}(-\d{1,5})?( \d{1,5}(-\d{1,5})?){0,7}$")
_VDOM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$")
# What a created group's name takes over from the profile's as it is.
_PLAIN_RE = re.compile(r"^[A-Za-z0-9_-]+$")
# ``content_group_name``, with and without the marks of its place.
_OUR_GROUP_RE = re.compile(
    rf"^({GLOBAL_PREFIX})?{GROUP_PREFIX}[0-9a-f]{{16}}(_[A-Za-z0-9._-]+)?{GROUP_SUFFIX}$"
)
MEMBER_ID_MAX = 1_000_000


class FortiADCCredential(BaseModel):
    """A REST API administrator's token. It never leaves the vault except into the job."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    api_token: SecretStr

    @field_validator("api_token")
    @classmethod
    def _token_chars(cls, value: SecretStr) -> SecretStr:
        if not _TOKEN_RE.fullmatch(value.get_secret_value()):
            raise ValueError("invalid API token")
        return value


class CertGroupScope(BaseModel):
    """Which member (its number) of which local certificate group (F-2), in which VDOM (F-5), or
    ``global`` for a group every VDOM shares (WP-4i). An empty VDOM means ``root``, so one place
    never has two bindings."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    group: str
    member: int = Field(ge=1, le=MEMBER_ID_MAX)
    vdom: str = ROOT_VDOM

    @field_validator("group")
    @classmethod
    def _group(cls, value: str) -> str:
        if not _OBJECT_RE.fullmatch(value):
            raise ValueError("invalid certificate group name")
        return value

    @field_validator("vdom")
    @classmethod
    def _vdom(cls, value: str) -> str:
        return _vdom_name(value)


def _vdom_name(value: str) -> str:
    value = value.strip() or ROOT_VDOM
    if not _VDOM_RE.fullmatch(value):
        raise ValueError("invalid VDOM name")
    return value


class DnsTlsScope(BaseModel):
    """The DNS service of a VDOM (WP-4n): ``global`` has none (8.0.4)."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    vdom: str = ROOT_VDOM

    @field_validator("vdom")
    @classmethod
    def _vdom(cls, value: str) -> str:
        value = _vdom_name(value)
        if value == GLOBAL:
            raise ValueError("this setting belongs to a VDOM")
        return value


class ServerSslScope(DnsTlsScope):
    """A real server SSL profile of a VDOM (WP-4n); ``global`` has none (8.0.4)."""

    profile: str

    @field_validator("profile")
    @classmethod
    def _profile(cls, value: str) -> str:
        if not _OBJECT_RE.fullmatch(value):
            raise ValueError("invalid real server SSL profile name")
        return value


_SCOPES: Mapping[str, type[CertGroupScope] | type[DnsTlsScope]] = {
    CERT_GROUP: CertGroupScope,
    SERVER_SSL: ServerSslScope,
    DNS_TLS: DnsTlsScope,
}

DEFINITION = DeviceDefinition(
    kind=KIND,
    default_port=DEFAULT_PORT,
    services=SERVICES,
    credential=FortiADCCredential,
    params=NoParams,
    postcheck_first_wait=5.0,
    postcheck_intervals=DEFAULT_INTERVALS,
    management_service=MANAGEMENT,
    # The previous certificate stays on the device and can be bound again.
    rollback_by_reupload=False,
    # F-7: the GUI certificate is taken off by binding the factory one again; a group member
    # has no factory certificate, so its certificate is deleted only when nothing uses it, after
    # the member (or the client SSL profile) got back what it used before the push (WP-4c T-5).
    factory_objects={MANAGEMENT: FACTORY_CERT},
    scopes=_SCOPES,
    inventory=True,
    remove_when_unused=(CERT_GROUP, *DIRECT),
    remove_restores=(CERT_GROUP, *DIRECT),
    checks_per_server=(CERT_GROUP,),
    adds_entry={CERT_GROUP: "member"},
    shared_places={service: ("vdom", GLOBAL) for service in (CERT_GROUP, *DIRECT)},
    # FortiADC is the client there: only the back end sees the certificate.
    unseen=(SERVER_SSL,),
)


# --- names and certificates -------------------------------------------------------------------


def object_name(material: CertMaterial) -> str:
    """``CertMaterial.object_name()`` within ``NAME_MAX``: the short name is cut, the
    ``-<yyyymmdd>`` suffix kept."""
    suffix = f"-{material.not_after:%Y%m%d}"
    short = material.short_name[: NAME_MAX - len(suffix)].rstrip("-._") or "cert"
    return short + suffix


def vdom_object_name(material: CertMaterial, store: str) -> str:
    """The certificate object with virtual domains enabled (WP-4s): ``g_<short name>-<yyyymmdd>``
    in ``global``, ``<short name>_<vdom>_<yyyymmdd>`` in a VDOM. A short name that does not fit is
    cut and gets an identifier, so two certificates never share one."""
    date = f"{material.not_after:%Y%m%d}"
    before, after = (GLOBAL_PREFIX, f"-{date}") if store == GLOBAL else ("", f"_{store}_{date}")
    short, room = material.short_name, VDOM_NAME_MAX - len(before) - len(after)
    if len(short) > room:
        digest = hashlib.sha256(f"{short}{after}".encode()).hexdigest()[:4]
        short = f"{short[: room - len(digest) - 1].rstrip('-._')}-{digest}"
    return f"{before}{short}{after}"


def _dashed_object_name(material: CertMaterial, vdom: str) -> str:
    """``vdom_object_name`` before WP-4s, for the certificates imported then: of every one in a
    VDOM, and with ``global`` when the plain name was taken elsewhere on the device."""
    date = f"{material.not_after:%Y%m%d}"
    name = f"{material.short_name}-{vdom}-{date}"
    if len(name) <= NAME_MAX:
        return name
    digest = hashlib.sha256(name.encode("utf-8")).hexdigest()[:4]
    room = NAME_MAX - len(digest) - len(date) - 3
    short = material.short_name[: max(room // 2, room - len(vdom))].rstrip("-._") or "cert"
    place = vdom[: room - len(short)].rstrip("-._")
    return f"{short}-{place}-{digest}-{date}"


def _marks(store: str) -> tuple[str, str]:
    """What the names of a place's groups start and end with (WP-4r): ``g_`` in ``global``,
    ``_<vdom>`` in a VDOM, nothing while virtual domains are off (``store`` empty)."""
    if store == GLOBAL:
        return GLOBAL_PREFIX, ""
    return "", f"_{store}" if store else ""


def _undashed(short: str, vdom: str) -> str:
    """The short name of an object ``_dashed_object_name`` named, with its identifier."""
    return re.sub(rf"-{re.escape(vdom)}(-[0-9a-f]{{4}})?$", r"\1", short)


def _short_of(name: str, store: str) -> str:
    """The short name in certificate object ``name``, without the mark of its place: the VDOM
    ``store`` (now, or before WP-4s) or ``global``."""
    short = name[:-9]  # Without "-<yyyymmdd>" or "_<yyyymmdd>".
    if store and (marked := short.removesuffix(f"_{store}")) != short:
        return marked
    if store and (marked := short.removeprefix(GLOBAL_PREFIX)) != short:
        return marked
    return short if store in ("", GLOBAL) else _undashed(short, store)


def chain_base(name: str, store: str = "") -> str:
    """What the intermediates of certificate object ``name`` and their group are named after
    (WP-4d N-2): the name itself when it fits; else with a two-digit year; else the short name
    is cut too and gets an identifier, so two certificates never share one.

    ``store``: the VDOM (or ``global``) they are in, empty while virtual domains are off. It
    marks the name (``_marks``), so the place in the certificate's own name is left out. The
    group of a VDOM may belong to a certificate in ``global`` (WP-4s S-6)."""
    before, after = _marks(store)
    longest = VDOM_NAME_MAX if store else NAME_MAX
    room = longest - len(GROUP_SUFFIX) - len(before) - len(after)
    short, date = _short_of(name, store), name[-8:]
    for day in (date, date[2:]):
        if len(short) + 1 + len(day) <= room:
            return f"{before}{short}-{day}{after}"
    return _cut_base(name, store, short, date, room)


def _former_ca_base(name: str, store: str) -> str:
    """``chain_base`` of the intermediates imported before WP-4s: within ``NAME_MAX``, with only
    the start of a long VDOM name."""
    short, date = name[:-9], name[-8:]
    if store != GLOBAL:
        short = _undashed(short, store)
    before, after = _marks(store if store == GLOBAL else store[:PLACE_MAX].rstrip("-._"))
    room = NAME_MAX - len(GROUP_SUFFIX) - len(before) - len(after)
    if store == GLOBAL or after == f"_{store}":
        for day in (date, date[2:]):
            if len(short) + 1 + len(day) <= room:
                return f"{before}{short}-{day}{after}"
    return _cut_base(name, store, short, date, room, marks=(before, after))


def _cut_base(
    name: str,
    store: str,
    short: str,
    date: str,
    room: int,
    *,
    marks: tuple[str, str] | None = None,
) -> str:
    before, after = marks or _marks(store)
    digest = hashlib.sha256((f"{store}:{name}" if store else name).encode()).hexdigest()[:4]
    cut = short[: room - len(digest) - len(date[2:]) - 2].rstrip("-._")
    return f"{before}{cut}-{digest}-{date[2:]}{after}"


def ca_names(name: str, count: int, store: str = "") -> list[str]:
    """The intermediates of certificate object ``name``, the leaf's issuer first."""
    ca = chain_base(name, store) + CA_SUFFIX
    return [ca] if count == 1 else [f"{ca}{number}" for number in range(1, count + 1)]


def group_name(name: str, store: str = "") -> str:
    """The intermediate CA group, in ``store``, of certificate object ``name``."""
    return chain_base(name, store) + GROUP_SUFFIX


def _ca_bases(name: str, store: str) -> set[str]:
    """What the intermediates of certificate object ``name`` may be named after, now or before
    WP-4s, when their group is in ``store``: they may be in ``global`` (S-6)."""
    places = {store, GLOBAL} if store else set()
    return {chain_base(name)} | {
        base(name, place) for place in places for base in (chain_base, _former_ca_base)
    }


def content_ca_name(cert: x509.Certificate, store: str = "") -> str:
    """``store``: the VDOM (or ``global``) when virtual domains are enabled, as two of them
    cannot share a name."""
    digest = _sha256(cert)
    if store:
        digest = hashlib.sha256(f"{store}:{digest}".encode()).hexdigest()
    return CA_PREFIX + digest[: NAME_MAX - len(CA_PREFIX)]


def content_group_name(chain: Sequence[x509.Certificate], store: str = "") -> str:
    """The group's name after the chain's content (before WP-4d, or when ``group_name`` is
    taken): one name never stands for two chains. ``store`` as in ``content_ca_name``."""
    content = "".join(_sha256(c) for c in chain)
    if store:
        content = f"{store}:{content}"
    before, after = _marks(store)
    digest = hashlib.sha256(content.encode()).hexdigest()
    return f"{before}{GROUP_PREFIX}{digest[:16]}{after}{GROUP_SUFFIX}"


def _our_ca(name: str, bases: Collection[str]) -> bool:
    """An intermediate this Connector imported, by its name: after its content, or after a
    certificate whose names start with one of ``bases``."""
    if name.startswith(CA_PREFIX):
        return True
    return any(re.fullmatch(rf"{re.escape(base + CA_SUFFIX)}\d*", name) for base in bases)


def profile_group_name(profile: str, vdom: str = "") -> str:
    """The local certificate group created for a client SSL profile. Derived from the profile's
    name, so the binding's scope finds the profile again without storing it. A name too long or
    with other characters is cut and gets an identifier, so two profiles never share one.

    ``vdom`` when virtual domains are enabled (WP-4p O-6): profiles of two VDOMs may have one
    name, certificate groups may not. It is at the end (WP-4r), always whole, and the name may be
    longer (``VDOM_NAME_MAX``). ``_created_names`` has the names of before."""
    if vdom:
        name = f"{profile}_{vdom}"
        room = VDOM_NAME_MAX - NAME_MAX + _PROFILE_ROOM
        if len(name) > room or not _PLAIN_RE.fullmatch(name):
            digest = hashlib.sha256(f"{vdom}:{profile}".encode()).hexdigest()[:4]
            cut = profile[: room - len(digest) - len(vdom) - 2].rstrip("-._ ")
            name = _plain(f"{cut}-{digest}_{vdom}")
        return f"{GROUP_PREFIX}{name}{PROFILE_GROUP_SUFFIX}"
    if len(profile) > _PROFILE_ROOM or not _PLAIN_RE.fullmatch(profile):
        digest = hashlib.sha256(profile.encode("utf-8")).hexdigest()[:8]
        profile = f"{_plain(profile)[: _PROFILE_ROOM - len(digest) - 1]}-{digest}"
    return f"{GROUP_PREFIX}{profile}{PROFILE_GROUP_SUFFIX}"


def _dashed_group_name(profile: str, vdom: str) -> str:
    """``profile_group_name`` with a VDOM as WP-4p had it, for the groups made then."""
    name = f"{profile}-{vdom}"
    if len(name) > _PROFILE_ROOM or not _PLAIN_RE.fullmatch(name):
        digest = hashlib.sha256(f"{vdom}:{profile}".encode()).hexdigest()[:4]
        left = _PROFILE_ROOM - len(digest) - 2
        cut = profile[: max(left // 2, left - len(vdom))].rstrip("-._ ")
        name = _plain(f"{cut}-{vdom[: left - len(cut)].rstrip('-._')}-{digest}")
    return f"{GROUP_PREFIX}{name}{PROFILE_GROUP_SUFFIX}"


def _plain(name: str) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "-", name)


def _load(pem: str) -> x509.Certificate | None:
    try:
        return x509.load_pem_x509_certificate(pem.encode("ascii"))
    except ValueError:
        return None


def _sha256(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _identity(entry: Mapping[str, Any]) -> dict[str, str]:
    """The values of the entry's certificate the device reports (WP-4t, T-14): serial number,
    SHA-1 and public key. Empty unless all three are there."""
    try:
        serial = f"{int(_text(entry.get('sn')).replace(':', ''), 16):x}"
    except ValueError:
        return {}
    sha1 = _text(entry.get("fingerprint")).replace(":", "").lower()
    key = _text(entry.get("pin-sha256"))
    if not re.fullmatch(r"[0-9a-f]{40}", sha1) or not key:
        return {}
    return {SERIAL_DETAIL: serial, SHA1_DETAIL: sha1, PUBLIC_KEY_DETAIL: key[:DETAIL_VALUE_MAX]}


def _holds(entry: Mapping[str, Any], cert: x509.Certificate) -> bool:
    """The device's entry holds ``cert``: the same serial number, SHA-1 and public key. The
    device reports no SHA-256; SHA-1 only identifies an object here, together with the
    SHA-256 of the key, and the agent's TLS check compares the full SHA-256 after a push."""
    return _identity(entry) == {
        SERIAL_DETAIL: f"{cert.serial_number:x}",
        SHA1_DETAIL: cert.fingerprint(hashes.SHA1()).hex(),  # noqa: S303
        PUBLIC_KEY_DETAIL: public_key_pin(cert),
    }


def _same_chain(entries: Sequence[Mapping[str, Any]], chain: Sequence[x509.Certificate]) -> bool:
    """The device's intermediates are those of ``chain``, no more and no less."""
    return len(entries) == len(chain) and all(any(_holds(e, c) for e in entries) for c in chain)


def _is_self_signed(cert: x509.Certificate) -> bool:
    return cert.subject == cert.issuer


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _encrypted_key(material: CertMaterial, password: bytes) -> bytes:
    """The private key as encrypted PKCS#8 PEM (PBES2, AES-256-CBC)."""
    key = serialization.load_der_private_key(material.key.reveal(), None)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password),
    )


# --- answers ----------------------------------------------------------------------------------


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _key(entry: Mapping[str, Any]) -> str:
    value = entry.get("mkey")
    return str(value) if isinstance(value, str | int) and not isinstance(value, bool) else ""


def _by_key(entries: Sequence[Mapping[str, Any]]) -> dict[str, Mapping[str, Any]]:
    return {key: e for e in entries if (key := _key(e))}


def _enabled(value: Any) -> bool:
    return _text(value).lower() == "enable"


def _built_in(entry: Mapping[str, Any]) -> bool:
    return entry.get("_noneditable") in (1, "1", True)


def _member_unsupported(group: Mapping[str, Any], member: Mapping[str, Any]) -> str | None:
    """Why this Connector leaves a group member alone (F-3, F-4), as a fixed code."""
    if _built_in(group) or _built_in(member):
        return UNSUPPORTED_BUILT_IN
    if _text(member.get("extra_local_cert")):
        return UNSUPPORTED_MULTIPLE
    if _text(member.get("OCSP_stapling")) or _text(member.get("extra_OCSP_stapling")):
        return UNSUPPORTED_OCSP
    return None


def _default_member(members: Sequence[Mapping[str, Any]]) -> Mapping[str, Any]:
    """The member a group serves without another match, else its first one."""
    return next((m for m in members if _enabled(m.get("default"))), members[0] if members else {})


def _created_names(profile: str, vdom: str | None) -> set[str]:
    """What the group created for a client SSL profile is called, before WP-4r and WP-4p too."""
    names = {profile_group_name(profile)}
    if vdom:
        names |= {profile_group_name(profile, vdom), _dashed_group_name(profile, vdom)}
    return names


def _profile_for(
    profiles: Mapping[str, Mapping[str, Any]], group: str, vdom: str | None
) -> str | None:
    """The client SSL profile whose created group is called ``group``; never a built-in one.
    None as well when two could be meant (``web`` in VDOM ``a`` and ``web-a``)."""
    names = [
        n for n, e in profiles.items() if not _built_in(e) and group in _created_names(n, vdom)
    ]
    return names[0] if len(names) == 1 else None


def _server_address(entry: Mapping[str, Any]) -> str:
    """Where a virtual server listens, as ``ADDRESSES_DETAIL`` has it; empty when it has no
    address of its own. ``port`` holds up to eight ports or ranges separated by spaces, with a
    space at the end (7.6.8)."""
    ports = " ".join(_text(entry.get("port")).split())
    if not _PORTS_RE.fullmatch(ports):
        return ""
    six = _text(entry.get("addr-type")).lower() == "ipv6"
    try:
        ip = ipaddress.ip_address(_text(entry.get("address6" if six else "address")).split("/")[0])
    except ValueError:
        return ""
    if ip.is_unspecified:
        return ""
    return f"[{ip}]:{ports}" if ip.version == 6 else f"{ip}:{ports}"


def _segments(segments: Sequence[str]) -> str:
    """One segment per virtual server (``ADDRESSES_DETAIL``, ``SERVER_PROFILES_DETAIL``,
    ``CLIENT_SNI_DETAIL``): as many as fit, then ``ADDRESSES_CUT``."""
    text = ";".join(segments)
    if len(text) <= SEGMENTS_MAX:
        return text
    kept: list[str] = []
    for segment in segments:
        if len(";".join([*kept, segment, ADDRESSES_CUT])) > SEGMENTS_MAX:
            break
        kept.append(segment)
    return ";".join([*kept, ADDRESSES_CUT])


def _client_sni(profile: Mapping[str, Any]) -> str:
    """The profile's "Client SNI Required" (WP-4l), empty for anything but its two values."""
    value = _text(profile.get(_PROFILE_SNI)).lower()
    return value if value in ("enable", "disable") else ""


def _certificate_details(
    certificate: str, local: Mapping[str, Mapping[str, Any]]
) -> dict[str, str]:
    """The certificate a place uses now and its public key, marked when it is ``Factory``."""
    details: dict[str, str] = {}
    if certificate:
        details["certificate"] = certificate[:DETAIL_VALUE_MAX]
        if pin := _text(local.get(certificate, {}).get("pin-sha256")):
            details[PUBLIC_KEY_DETAIL] = pin[:DETAIL_VALUE_MAX]
            if certificate == FACTORY_CERT:
                details[FACTORY_KEY_DETAIL] = "1"
    return details


def _dns_certificate(entry: Mapping[str, Any]) -> str | None:
    """The certificate DNS over TLS and DNS over HTTPS use; ``None`` while neither is enabled:
    the field may then still name one, which the device does not count as a use."""
    if not any(_enabled(entry.get(status)) for status, _ in _DNS_PORTS.values()):
        return None
    return _text(entry.get(_DNS_CERT))


def _named_in(
    entries: Sequence[Mapping[str, Any]], names: Mapping[str, Any], hint: str
) -> list[str]:
    """Those of ``names`` that a field of ``entries`` with ``hint`` in its name holds."""
    values = (_text(v) for e in entries for k, v in e.items() if hint in k.lower())
    return list(dict.fromkeys(v for v in values if v in names))


def _member_details(
    member: Mapping[str, Any],
    profiles: Sequence[str],
    local: Mapping[str, Mapping[str, Any]],
    addresses: Sequence[str],
    client_sni: Sequence[str],
) -> dict[str, str]:
    """What the binding form shows beside a member (WP-4b): the certificate it uses, whether it
    is the group's default one, and the client SSL profiles that use the group. For the SSL
    Check address (WP-4e): where its virtual servers listen and the certificate's public key,
    marked when it is ``Factory``, the same on every FortiADC (WP-4h). For the lists (WP-4l):
    whether each virtual server requires SNI."""
    details = _certificate_details(_text(member.get("local_cert")), local)
    if any(addresses):
        details[ADDRESSES_DETAIL] = _segments(addresses)
    if any(client_sni):
        details[CLIENT_SNI_DETAIL] = _segments(client_sni)
    if _enabled(member.get("default")):
        details["default"] = "enable"
    if profiles:
        details["profile"] = ", ".join(profiles)[:PROFILES_MAX]
    return details


def _names(values: Sequence[str]) -> tuple[str, ...]:
    unique = list(dict.fromkeys(v[:USED_BY_NAME_MAX] for v in values))
    return tuple(unique[:USED_BY_MAX])


@dataclass
class _GroupUse:
    """Who uses a certificate group."""

    profiles: list[str] = field(default_factory=list)
    # Virtual server, as ``used_by`` names it -> where it listens.
    servers: dict[str, str] = field(default_factory=dict)
    # Virtual server -> its client SSL profile, in the same order.
    profile_of: dict[str, str] = field(default_factory=dict)
    # Virtual server -> ``_client_sni`` of that profile, in the same order.
    client_sni: dict[str, str] = field(default_factory=dict)


def _add_users(
    users: dict[str, list[str]],
    prefix: str,
    members_of: Mapping[str, Sequence[Mapping[str, Any]]],
) -> None:
    """Certificate -> the group members using it, for ``InventoryObject.used_by``."""
    for group, members in members_of.items():
        for number, member in _by_key(members).items():
            for name in (_text(member.get("local_cert")), _text(member.get("extra_local_cert"))):
                if name:
                    users.setdefault(name, []).append(f"{prefix}{group} #{number}")


def _member_options(
    vdom: str,
    groups: Mapping[str, Mapping[str, Any]],
    members_of: Mapping[str, Sequence[Mapping[str, Any]]],
    use: Mapping[str, _GroupUse],
    local: Mapping[str, Mapping[str, Any]],
) -> list[ScopeOption]:
    """What the binding form offers for the members of ``groups``, all of one place."""
    options: list[ScopeOption] = []
    for group, entry in groups.items():
        by = use.get(group, _GroupUse())
        for number, member in _by_key(members_of[group]).items():
            if not _OBJECT_RE.fullmatch(group) or not number.isdigit():
                continue
            details = _member_details(
                member,
                by.profiles,
                local,
                list(by.servers.values()),
                list(by.client_sni.values()),
            )
            if len(by.profiles) > 1:
                details[SERVER_PROFILES_DETAIL] = _segments(list(by.profile_of.values()))
            options.append(
                ScopeOption(
                    scope={"group": group, "member": int(number), "vdom": vdom},
                    details=details,
                    used_by=_names(list(by.servers)),
                    unsupported=_member_unsupported(entry, member),
                )
            )
    return options


def _leaf(response: httpx.Response) -> str | None:
    """SHA-256 of the certificate the server presented on this response's connection."""
    stream = response.extensions.get("network_stream")
    sslobj = stream.get_extra_info("ssl_object") if stream is not None else None
    der = sslobj.getpeercert(binary_form=True) if sslobj is not None else None
    return hashlib.sha256(der).hexdigest() if der else None


@dataclass(frozen=True)
class _Place:
    """Where a ``cert_group`` binding changes the certificate."""

    scope: CertGroupScope
    # The member that serves now: the scope's, or the built-in group's while the scope's group
    # is still to be created; empty while the member itself is still to be added (WP-4k).
    member: Mapping[str, Any]
    # Only while the group is still to be created: the client SSL profile it is for, the group
    # that profile uses, the members to take over from it beside the scope's (number -> member,
    # WP-4p O-3), and whether an earlier attempt left the group behind.
    profile: str = ""
    replaces: str = ""
    carried: Mapping[str, Mapping[str, Any]] = field(default_factory=dict)
    leftover: bool = False


@dataclass(frozen=True)
class _Setting:
    """A setting that names one certificate itself (WP-4n), as it is now."""

    path: str
    query: Mapping[str, str]
    # The field that names the certificate; the only one ever written.
    field: str
    certificate: str
    # Whether the device keeps a certificate there now.
    active: bool = True


class _LostResponse(Exception):
    """The request was sent but the connection dropped before the answer."""


class FortiADCConnector:
    kind: ClassVar[str] = KIND

    def __init__(
        self,
        *,
        connect_timeout: float = 10.0,
        timeout: float = 30.0,
        gui_settle: float = 10.0,
        gui_poll: float = 2.0,
        gui_wait: float = 90.0,
    ) -> None:
        self._timeout = httpx.Timeout(timeout, connect=connect_timeout)
        # After the GUI certificate changes the HTTPS service may restart (as FortiWeb's does):
        # wait ``gui_settle``, then read every ``gui_poll`` until two reads in a row answer, for
        # at most ``gui_wait``.
        self._gui_settle = gui_settle
        self._gui_poll = gui_poll
        self._gui_wait = gui_wait

    # --- plumbing -----------------------------------------------------------------------------

    @staticmethod
    def _token(target: TargetInfo) -> str:
        try:
            token = json.loads(target.credential.reveal())["api_token"]
        except (ValueError, KeyError, TypeError):
            raise ConnectorError(DEVICE_AUTH_FAILED, "credential is not an API token") from None
        if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
            raise ConnectorError(DEVICE_AUTH_FAILED, "credential is not an API token")
        return token

    async def _call(
        self,
        target: TargetInfo,
        method: str,
        path: str,
        *,
        vdom: str | None = None,
        query: Mapping[str, str] | None = None,
        body: Mapping[str, Any] | None = None,
        form: Mapping[str, str] | None = None,
        files: Mapping[str, tuple[str, bytes, str]] | None = None,
        leaf: list[str] | None = None,
        accept: int | None = None,
    ) -> Any:
        """One API call; returns ``payload`` (and appends the presented certificate's SHA-256
        to ``leaf`` when given). ``vdom``: the view, ``None`` without virtual domains.
        ``accept``: a negative ``payload`` that is not a refusal here; the caller reads again.
        Errors never carry response text. Raises ``_LostResponse`` when the request went out but
        no answer came back."""
        if not target.tls_pins:
            raise ConnectorError(DEVICE_TRUST_FAILED, "no management certificate pinned")
        url = f"https://{url_host(target.host)}:{target.port}/api/{path}"
        params = {**(query or {}), **({} if vdom is None else {"vdom": vdom})}
        headers = {"APITOKEN": self._token(target), "Accept": "application/json"}
        transport = PinnedTransport(target.address, target.port, target.tls_pins)
        try:
            async with httpx.AsyncClient(
                transport=transport, timeout=self._timeout, trust_env=False
            ) as client:
                response = await client.request(
                    method,
                    url,
                    params=params or None,
                    json=dict(body) if body is not None else None,
                    data=dict(form) if form is not None else None,
                    files=dict(files) if files is not None else None,
                    headers=headers,
                )
                presented = _leaf(response)
                if leaf is not None and presented is not None:
                    leaf.append(presented)
        except PinMismatch:
            raise ConnectorError(
                DEVICE_TRUST_FAILED, "management certificate is not pinned"
            ) from None
        except httpx.ConnectTimeout:
            raise ConnectorError(DEVICE_TIMEOUT) from None
        except httpx.ConnectError:
            raise ConnectorError(DEVICE_UNREACHABLE) from None
        except (httpx.ReadError, httpx.RemoteProtocolError, httpx.ReadTimeout):
            raise _LostResponse from None
        except httpx.HTTPError:
            raise ConnectorError(DEVICE_API_ERROR, "connection failed during the request") from None
        finally:
            del headers
        return self._payload(response, method, path, accept)

    @staticmethod
    def _payload(
        response: httpx.Response, method: str, path: str, accept: int | None = None
    ) -> Any:
        where = f"{method} {path}"
        status = response.status_code
        if status == 401:
            raise ConnectorError(
                DEVICE_AUTH_FAILED, "API token rejected, or source not a trusted host"
            )
        if status == 403:
            raise ConnectorError(DEVICE_REJECTED, f"permission denied: {where}")
        if status == 404:
            raise ConnectorError(DEVICE_UNSUPPORTED, f"not available: {where}")
        if status == 429:
            raise ConnectorError(DEVICE_REJECTED, "locked out after failed logins")
        if status in (400, 405, 500):
            raise ConnectorError(DEVICE_REJECTED, f"request rejected (HTTP {status}): {where}")
        if status != 200:
            raise ConnectorError(DEVICE_API_ERROR, f"HTTP {status}: {where}")
        try:
            data = response.json()
        except ValueError:
            raise ConnectorError(DEVICE_API_ERROR, "response is not JSON") from None
        if not isinstance(data, Mapping) or "payload" not in data:
            raise ConnectorError(DEVICE_API_ERROR, f"unexpected response: {where}")
        payload = data["payload"]
        if accept is not None and payload == accept:
            return payload
        if isinstance(payload, int) and payload < 0:
            reason = _REFUSED.get(payload, f"error {payload}")
            raise ConnectorError(DEVICE_REJECTED, f"{reason}: {where}")
        if method != "GET" and payload != 0:
            raise ConnectorError(DEVICE_API_ERROR, f"unexpected response: {where}")
        return payload

    async def _request(self, target: TargetInfo, method: str, path: str, **kwargs: Any) -> Any:
        try:
            return await self._call(target, method, path, **kwargs)
        except _LostResponse:
            raise ConnectorError(DEVICE_API_ERROR, "connection dropped before the answer") from None

    async def _list(
        self,
        target: TargetInfo,
        path: str,
        vdom: str | None,
        query: Mapping[str, str] | None = None,
    ) -> list[Mapping[str, Any]]:
        payload = await self._request(target, "GET", path, vdom=vdom, query=query)
        if not isinstance(payload, list):
            raise ConnectorError(DEVICE_API_ERROR, f"unexpected response: GET {path}")
        return [e for e in payload if isinstance(e, Mapping)]

    async def _members(
        self, target: TargetInfo, path: str, vdom: str | None, group: str
    ) -> list[Mapping[str, Any]]:
        return await self._list(target, path + _MEMBER, vdom, {"pkey": group})

    # --- where the certificate is bound -------------------------------------------------------

    @staticmethod
    def _service(service: str) -> None:
        if service not in SERVICES:
            raise ConnectorError(DEVICE_UNSUPPORTED, "service not offered for FortiADC")

    @staticmethod
    def _scope_as[S: BaseModel](target: TargetInfo, model: type[S]) -> S:
        try:
            return model.model_validate(dict(target.scope))
        except ValueError:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "invalid scope") from None

    def _scope(self, target: TargetInfo) -> CertGroupScope:
        return self._scope_as(target, CertGroupScope)

    async def _settings(
        self, target: TargetInfo, leaf: list[str] | None = None
    ) -> Mapping[str, Any]:
        payload = await self._request(target, "GET", _GLOBAL_SETTINGS, leaf=leaf)
        if not isinstance(payload, Mapping) or not _text(payload.get("https-server-cert")):
            raise ConnectorError(DEVICE_API_ERROR, "https-server-cert not reported")
        return payload

    def _view(self, target: TargetInfo, service: str, settings: Mapping[str, Any]) -> str | None:
        """The ``vdom=`` of the service's calls (F-5): the scope's VDOM. ``None`` (left out)
        while virtual domains are off, and for the GUI's certificate and a global certificate
        group (WP-4i): that is the global view."""
        if service == MANAGEMENT:
            return None
        vdom = self._scope_as(target, _SCOPES[service]).vdom
        if _enabled(settings.get("vdom-admin")):
            return None if vdom == GLOBAL else vdom
        if vdom != ROOT_VDOM:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "virtual domains are not enabled")
        return None

    @staticmethod
    def _home(target: TargetInfo, vdom: str | None, settings: Mapping[str, Any]) -> str | None:
        """The view of the binding's certificate, intermediates and their group (O-7): the
        service's own, or the global one."""
        if not target.shared_store:
            return vdom
        if not _enabled(settings.get("vdom-admin")):
            raise ConnectorError(DEVICE_INVALID_PARAMS, "virtual domains are not enabled")
        return None

    async def _vdoms(self, target: TargetInfo) -> list[str]:
        names = _by_key(await self._list(target, "system_vdom", None))
        return [n for n in names if _VDOM_RE.fullmatch(n) and n != GLOBAL]

    async def _global(self, target: TargetInfo, path: str) -> set[str]:
        """The owner's global objects of a list (V-2), with virtual domains enabled: every VDOM
        sees them, but they are changed globally only, and for every VDOM at once."""
        entries = _by_key(await self._list(target, path, None))
        return {name for name, entry in entries.items() if not _built_in(entry)}

    async def _own(
        self, target: TargetInfo, path: str, vdom: str | None
    ) -> dict[str, Mapping[str, Any]]:
        """The objects that belong to the view: without the global ones a VDOM sees too."""
        entries = _by_key(await self._list(target, path, vdom))
        if vdom is None:
            return entries
        shared = _by_key(await self._list(target, path, None))
        return {name: entry for name, entry in entries.items() if name not in shared}

    async def _elsewhere(self, target: TargetInfo, path: str, vdom: str | None) -> set[str]:
        """The names of a list taken outside the view, with virtual domains enabled."""
        taken: set[str] = set()
        for view in (None, *await self._vdoms(target)):
            taken |= set(_by_key(await self._list(target, path, view)))
        return taken - set(await self._own(target, path, vdom))

    async def _vdom_exists(self, target: TargetInfo, vdom: str | None) -> None:
        # 8.0.4 answers for a VDOM it does not have with the global objects, not with an error.
        if vdom is not None and vdom not in await self._vdoms(target):
            raise ConnectorError(DEVICE_INVALID_PARAMS, f"VDOM {vdom!r} not found on the device")

    async def _setting(self, target: TargetInfo, service: str, vdom: str | None) -> _Setting:
        """The setting a WP-4n service names, if this Connector may change it."""
        await self._vdom_exists(target, vdom)
        if service == DNS_TLS:
            found = await self._dns(target, vdom)
            if found is None:
                raise ConnectorError(
                    DEVICE_UNSUPPORTED, "this FortiADC has no certificate for DNS over TLS/HTTPS"
                )
            path, entry = found
            certificate = _dns_certificate(entry)
            return _Setting(
                path, {"mkey": _DNS_KEY}, _DNS_CERT, certificate or "", certificate is not None
            )
        name = self._scope_as(target, ServerSslScope).profile
        profile = _by_key(await self._list(target, _SERVER_PROFILE, vdom)).get(name)
        if profile is None:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "real server SSL profile not found")
        if _built_in(profile):
            raise ConnectorError(
                DEVICE_UNSUPPORTED, "the real server SSL profile is built in and cannot be changed"
            )
        if vdom is not None and name in await self._global(target, _SERVER_PROFILE):
            raise ConnectorError(
                DEVICE_UNSUPPORTED, "the real server SSL profile belongs to every VDOM"
            )
        return _Setting(
            _SERVER_PROFILE,
            {"mkey": name},
            _SERVER_PROFILE_CERT,
            _text(profile.get(_SERVER_PROFILE_CERT)),
        )

    async def _dns(
        self, target: TargetInfo, vdom: str | None
    ) -> tuple[str, Mapping[str, Any]] | None:
        """(path, setting) of the DNS service's certificate; ``None`` on a version without."""
        for path in _DNS_SETTINGS:
            try:
                payload = await self._request(target, "GET", path, vdom=vdom)
            except ConnectorError as error:
                if error.code in (DEVICE_REJECTED, DEVICE_UNSUPPORTED):
                    continue
                raise
            entry = payload[0] if isinstance(payload, list) and payload else payload
            if isinstance(entry, Mapping) and _DNS_CERT in entry:
                return path, entry
        return None

    async def _set_direct(
        self, target: TargetInfo, service: str, vdom: str | None, certificate: str
    ) -> None:
        """WP-4n (N-2): the setting names ``certificate`` (empty: none). The answer may be lost;
        reading again tells. One that names neither the new nor the former certificate gets the
        former one back."""
        before = await self._setting(target, service, vdom)
        if not before.active:
            if not certificate:
                return
            raise ConnectorError(DEVICE_UNSUPPORTED, DNS_OFF)

        async def put(name: str) -> None:
            with contextlib.suppress(_LostResponse):
                await self._call(
                    target,
                    "PUT",
                    before.path,
                    vdom=vdom,
                    query=before.query,
                    body={before.field: name},
                )

        await put(certificate)
        now = (await self._setting(target, service, vdom)).certificate
        if now == certificate:
            return
        if now != before.certificate:
            with contextlib.suppress(ConnectorError):
                await put(before.certificate)
        raise ConnectorError(DEVICE_API_ERROR, "the device did not take the certificate")

    async def _place(self, target: TargetInfo, vdom: str | None) -> _Place:
        """The member the scope names, if this Connector may change it, or the group it will
        create there."""
        scope = self._scope(target)
        await self._vdom_exists(target, vdom)
        groups = _by_key(await self._list(target, _LOCAL_GROUP, vdom))
        shared = await self._global(target, _LOCAL_GROUP) if vdom is not None else set()
        if scope.group in shared:
            raise ConnectorError(DEVICE_UNSUPPORTED, _GLOBAL_GROUP_DETAIL)
        # A group is created only in the VDOM of its profile (V-3).
        if scope.group.endswith(PROFILE_GROUP_SUFFIX) and scope.vdom != GLOBAL:
            place = await self._to_create(target, vdom, scope, groups, shared)
            if place is not None:
                return place
        group = groups.get(scope.group)
        if group is None:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "certificate group not found")
        members = _by_key(await self._members(target, _LOCAL_GROUP, vdom, scope.group))
        member = members.get(str(scope.member))
        if member is None:
            if target.adds_entry is None:
                raise ConnectorError(DEVICE_INVALID_PARAMS, "group member not found")
            member = {}  # Still to be added (WP-4k).
        reason = _member_unsupported(group, member)
        if reason is not None:
            raise ConnectorError(DEVICE_UNSUPPORTED, _UNSUPPORTED_DETAIL[reason])
        return _Place(scope, member)

    async def _to_create(
        self,
        target: TargetInfo,
        vdom: str | None,
        scope: CertGroupScope,
        groups: Mapping[str, Mapping[str, Any]],
        shared: set[str],
    ) -> _Place | None:
        """S-6, O-1: the scope's group is the one to create for a client SSL profile that uses
        another group; ``None`` when it is not, or no longer."""
        profiles = _by_key(await self._list(target, _PROFILE, vdom))
        profile = _profile_for(profiles, scope.group, vdom)
        if profile is None:
            return None
        used = {name: _text(entry.get(_PROFILE_GROUP)) for name, entry in profiles.items()}
        now = used[profile]
        if scope.group in used.values() or now not in groups:
            return None
        if vdom is not None and profile in await self._global(target, _PROFILE):
            raise ConnectorError(
                DEVICE_UNSUPPORTED,
                "the client SSL profile belongs to every VDOM and is changed in global only",
            )
        servers = (await self._profile_users(target, vdom, profiles)).get(profile, {})
        if len(servers) > USED_BY_MAX:
            raise ConnectorError(
                DEVICE_UNSUPPORTED,
                f"{len(servers)} virtual servers use the client SSL profile, a certificate group"
                f" is created for {USED_BY_MAX} at most",
            )
        members = _by_key(await self._group_members(target, vdom, now, shared))
        if _built_in(groups[now]):
            # Nothing of the owner's to take over.
            if scope.member != CREATED_MEMBER or target.adds_entry is not None:
                raise ConnectorError(DEVICE_INVALID_PARAMS, "group member not found")
            member, carried = _default_member(list(members.values())), {}
        else:
            carried = dict(members)
            member = carried.pop(str(scope.member), {})
            if not member and target.adds_entry is None:
                raise ConnectorError(DEVICE_INVALID_PARAMS, "group member not found")
            for one in members.values():
                reason = _member_unsupported({}, one)
                if reason is not None:
                    raise ConnectorError(DEVICE_UNSUPPORTED, _UNSUPPORTED_DETAIL[reason])
        leftover = scope.group in groups
        if leftover:
            # Nobody uses it: left by an interrupted push when it holds only certificates of ours
            # and those it takes over.
            held = await self._members(target, _LOCAL_GROUP, vdom, scope.group)
            local = _by_key(await self._list(target, _LOCAL, vdom))
            names = {_text(m.get("local_cert")) for m in held}
            names -= {_text(m.get("local_cert")) for m in carried.values()}
            if any(_text(local.get(n, {}).get("comments")) != MARKER for n in names):
                raise ConnectorError(
                    DEVICE_REJECTED, "a certificate group with this name already exists"
                )
        return _Place(scope, member, profile, now, carried, leftover)

    async def _group_members(
        self, target: TargetInfo, vdom: str | None, group: str, shared: set[str]
    ) -> list[Mapping[str, Any]]:
        """The members of a certificate group a VDOM sees: those of a ``shared`` one, which is in
        ``global``, are read there."""
        view = None if group in shared else vdom
        return await self._members(target, _LOCAL_GROUP, view, group)

    async def _bound(self, target: TargetInfo, service: str, vdom: str | None) -> tuple[str, str]:
        """(certificate, intermediate CA group) the service uses now."""
        if service == MANAGEMENT:
            settings = await self._settings(target)
            return (
                _text(settings.get("https-server-cert")),
                _text(settings.get("default-intermediate-ca-group")),
            )
        if service in DIRECT:
            return (await self._setting(target, service, vdom)).certificate, ""
        member = (await self._place(target, vdom)).member
        return _text(member.get("local_cert")), _text(member.get("intermediate_cag"))

    async def _set(self, target: TargetInfo, service: str, certificate: str, group: str) -> None:
        if service == MANAGEMENT:
            await self._set_gui(target, certificate, group)
            return
        vdom = self._view(target, service, await self._settings(target))
        if service in DIRECT:
            await self._set_direct(target, service, vdom, certificate)
            return
        place = await self._place(target, vdom)
        if place.profile:
            await self._create_group(target, vdom, place, certificate, group)
            return
        scope = place.scope
        await self._not_taken(target, vdom, place)
        if not place.member:
            await self._add_member(target, vdom, scope, certificate, group)
            return
        # The answer may be lost; reading again tells.
        with contextlib.suppress(_LostResponse):
            await self._call(
                target,
                "PUT",
                _LOCAL_GROUP + _MEMBER,
                vdom=vdom,
                query={"pkey": scope.group, "mkey": str(scope.member)},
                body={"local_cert": certificate, "intermediate_cag": group},
            )
        if await self._bound(target, service, vdom) != (certificate, group):
            raise ConnectorError(DEVICE_API_ERROR, "the device did not take the certificate")

    async def _not_taken(self, target: TargetInfo, vdom: str | None, place: _Place) -> None:
        """K-3: a binding that adds its member never changes one with a certificate that is not
        ours: somebody else used the number meanwhile."""
        if target.adds_entry is None or not place.member:
            return
        local = _by_key(await self._list(target, _LOCAL, vdom))
        held = local.get(_text(place.member.get("local_cert")), {})
        if _text(held.get("comments")) != MARKER:
            raise ConnectorError(
                DEVICE_REJECTED,
                f"member {place.scope.member} of the certificate group is used by another"
                " certificate",
            )

    async def _add_member(
        self,
        target: TargetInfo,
        vdom: str | None,
        scope: CertGroupScope,
        certificate: str,
        group: str,
    ) -> None:
        """K-3: another member of the group, with the scope's number; the other members and the
        default certificate stay as they are. The device picks the certificate by the name the
        client asks for. The answer may be lost or ``_NO_DEFAULT``; reading again tells (K-4)."""
        with contextlib.suppress(_LostResponse):
            await self._call(
                target,
                "POST",
                _LOCAL_GROUP + _MEMBER,
                vdom=vdom,
                query={"pkey": scope.group},
                body={
                    "mkey": str(scope.member),
                    "local_cert": certificate,
                    "intermediate_cag": group,
                    "default": "disable",
                },
                accept=_NO_DEFAULT,
            )
        if await self._bound(target, CERT_GROUP, vdom) != (certificate, group):
            raise ConnectorError(DEVICE_API_ERROR, "the device did not add the group member")

    async def _drop_member(
        self, target: TargetInfo, vdom: str | None, group: str, number: str
    ) -> None:
        with contextlib.suppress(_LostResponse):
            await self._call(
                target,
                "DELETE",
                _LOCAL_GROUP + _MEMBER,
                vdom=vdom,
                query={"pkey": group, "mkey": number},
                accept=_NO_DEFAULT,
            )
        if number in _by_key(await self._members(target, _LOCAL_GROUP, vdom, group)):
            raise ConnectorError(DEVICE_API_ERROR, "the device did not delete the group member")

    async def _take_back(self, target: TargetInfo) -> None:
        """K-7: delete the member a push added; nothing to do when it is not there (any more)."""
        vdom = self._view(target, CERT_GROUP, await self._settings(target))
        place = await self._place(target, vdom)
        await self._not_taken(target, vdom, place)
        if place.member:
            await self._drop_member(target, vdom, place.scope.group, str(place.scope.member))

    async def _create_group(
        self, target: TargetInfo, vdom: str | None, place: _Place, certificate: str, group: str
    ) -> None:
        """S-6: a certificate group with the certificate and the members it takes over (O-3), then
        the client SSL profile pointed at it: until that last step nothing changes for the
        clients. What was created is deleted again when a step fails."""
        name = place.scope.group
        # The default member stays the default one; one added beside others is never that.
        default = _text(place.member.get("default")) or "disable"
        wanted = {
            number: {key: _text(member.get(key)) for key in _CARRIED_FIELDS}
            for number, member in place.carried.items()
        }
        wanted[str(place.scope.member)] = {
            "local_cert": certificate,
            "intermediate_cag": group,
            "default": default if place.carried else "enable",
        }
        if place.leftover:
            await self._drop_created(target, vdom, name)
        # Refused when the name is taken.
        await self._request(target, "POST", _LOCAL_GROUP, vdom=vdom, body={"mkey": name})
        try:
            # The default one last (write probe 7); the device numbers a single member 1.
            alone = set(wanted) == {str(CREATED_MEMBER)}
            for number in sorted(wanted, key=lambda n: (_enabled(wanted[n]["default"]), int(n))):
                await self._request(
                    target,
                    "POST",
                    _LOCAL_GROUP + _MEMBER,
                    vdom=vdom,
                    query={"pkey": name},
                    body=wanted[number] if alone else {"mkey": number, **wanted[number]},
                    accept=_NO_DEFAULT,
                )
            members = _by_key(await self._members(target, _LOCAL_GROUP, vdom, name))
            made = {
                number: {key: _text(member.get(key)) for key in _CARRIED_FIELDS}
                for number, member in members.items()
            }
            if made != wanted:
                raise ConnectorError(DEVICE_API_ERROR, "the created group has unexpected members")
            await self._point_profile(target, vdom, place.profile, name)
            if await self._bound(target, CERT_GROUP, vdom) != (certificate, group):
                raise ConnectorError(DEVICE_API_ERROR, "the device did not take the certificate")
        except ConnectorError:
            with contextlib.suppress(ConnectorError):
                await self._drop_created(target, vdom, name)
            raise

    async def _point_profile(
        self, target: TargetInfo, vdom: str | None, profile: str, group: str
    ) -> None:
        """Only the certificate group of the client SSL profile changes. The answer may be lost;
        reading again tells."""
        with contextlib.suppress(_LostResponse):
            await self._call(
                target,
                "PUT",
                _PROFILE,
                vdom=vdom,
                query={"mkey": profile},
                body={_PROFILE_GROUP: group},
            )
        entry = _by_key(await self._list(target, _PROFILE, vdom)).get(profile, {})
        if _text(entry.get(_PROFILE_GROUP)) != group:
            raise ConnectorError(DEVICE_API_ERROR, "the device did not change the profile")

    async def _drop_created(self, target: TargetInfo, vdom: str | None, group: str) -> None:
        """Delete a group this Connector created, unless a client SSL profile uses it: its
        members would go first, and with them what that profile serves."""
        profiles = await self._list(target, _PROFILE, vdom)
        if any(_text(entry.get(_PROFILE_GROUP)) == group for entry in profiles):
            return
        for number in _by_key(await self._members(target, _LOCAL_GROUP, vdom, group)):
            await self._drop_member(target, vdom, group, number)
        await self._request(target, "DELETE", _LOCAL_GROUP, vdom=vdom, query={"mkey": group})

    async def _restore_profile(self, target: TargetInfo, replaced: str) -> None:
        """S-8, O-5: the client SSL profile uses the group ``replaced`` again and the one created
        for it is deleted. A profile that uses neither was changed on the device since: it is
        left alone. A group that cannot be deleted is only untidy.

        The created group may hold certificates that ``replaced`` does not (SNI, added since):
        their clients would lose them. Then it is refused before any change (WP-4c T-5); a member
        that was added beside others goes alone (K-7)."""
        vdom = self._view(target, CERT_GROUP, await self._settings(target))
        scope = self._scope(target)
        group = scope.group
        profiles = _by_key(await self._list(target, _PROFILE, vdom))
        profile = _profile_for(profiles, group, vdom)
        if profile is None:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "client SSL profile not found")
        if _text(profiles[profile].get(_PROFILE_GROUP)) == group:
            groups = _by_key(await self._list(target, _LOCAL_GROUP, vdom))
            if replaced not in groups:
                raise ConnectorError(
                    DEVICE_REJECTED, "the certificate group used before the push is gone"
                )
            shared = await self._global(target, _LOCAL_GROUP) if vdom is not None else set()
            before = await self._group_members(target, vdom, replaced, shared)
            members = _by_key(await self._members(target, _LOCAL_GROUP, vdom, group))
            others = {
                _text(m.get("local_cert")) for n, m in members.items() if n != str(scope.member)
            }
            if not others <= {_text(m.get("local_cert")) for m in before}:
                if target.adds_entry is not None:
                    await self._take_back(target)
                    return
                raise ConnectorError(DEVICE_REJECTED, "the created group has other members")
            await self._point_profile(target, vdom, profile, replaced)
        with contextlib.suppress(ConnectorError):
            await self._drop_created(target, vdom, group)

    async def _set_gui(self, target: TargetInfo, certificate: str, group: str) -> None:
        with contextlib.suppress(_LostResponse):
            await self._put_gui(
                target, {"https-server-cert": certificate, "default-intermediate-ca-group": group}
            )
        try:
            now = await self._after_gui_restart(target)
        except ConnectorError as error:
            if error.code == DEVICE_TRUST_FAILED:
                # The GUI now presents a certificate the job does not pin: the setting changed,
                # to something the agent's TLS check will tell.
                return
            raise
        if now != (certificate, group):
            raise ConnectorError(DEVICE_API_ERROR, "the device did not take the certificate")

    async def _put_gui(self, target: TargetInfo, body: Mapping[str, str]) -> None:
        """The GUI setting change. A connection that cannot be opened sent nothing: the HTTPS
        service may still be restarting after an earlier change (a rollback right after a
        failed bind), so try again until ``gui_wait``."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._gui_wait
        while True:
            try:
                await self._call(target, "PUT", _GLOBAL_SETTINGS, body=body)
                return
            except ConnectorError as error:
                if error.code not in (DEVICE_UNREACHABLE, DEVICE_TIMEOUT):
                    raise
                if loop.time() >= deadline:
                    raise
            await asyncio.sleep(self._gui_poll)

    async def _after_gui_restart(self, target: TargetInfo) -> tuple[str, str]:
        """The GUI setting once the HTTPS service answers again after a certificate change:
        two reads in a row, after ``gui_settle``. A refused, timed-out or dropped connection
        means it is still restarting."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._gui_settle + self._gui_wait
        await asyncio.sleep(self._gui_settle)
        answered: tuple[str, str] | None = None
        while True:
            try:
                now = await self._bound(target, MANAGEMENT, None)
            except ConnectorError as error:
                if error.code not in (DEVICE_UNREACHABLE, DEVICE_TIMEOUT, DEVICE_API_ERROR):
                    raise
                answered = None
            else:
                if answered == now:
                    return now
                answered = now
            if loop.time() >= deadline:
                raise ConnectorError(
                    DEVICE_TIMEOUT, "management interface did not answer after the change"
                )
            await asyncio.sleep(self._gui_poll)

    # --- certificates -------------------------------------------------------------------------

    async def _chain(
        self,
        target: TargetInfo,
        home: str | None,
        store: str,
        view: str | None,
        place: str,
        certificate: str,
        chain: Sequence[x509.Certificate],
    ) -> str:
        """The intermediates of the certificate object and their group on the device; returns
        the group. A group of that name with the same intermediates is used as it is, whatever
        they are called. A name taken by something else (the chain was replaced since, or an
        object made by hand) is left alone: the content's name is used instead.

        ``home`` and ``store``: the view and the VDOM (or ``global``) of the certificate, which
        get the intermediates; ``view`` and ``place``: those of the group, which a VDOM fills
        with global intermediates too (WP-4s S-6, write probe 11). ``store`` and ``place`` are
        empty while virtual domains are off."""
        seen = _by_key(await self._list(target, _CA, view))
        groups = _by_key(await self._list(target, _CA_GROUP, view))
        group, by_content = group_name(certificate, place), content_group_name(chain, place)
        held: dict[str, set[str]] = {}
        for name in (group, by_content):
            if name in groups:
                members = await self._members(target, _CA_GROUP, view, name)
                held[name] = {_text(m.get("intmed_ca")) for m in members}
                if _same_chain([seen.get(m, {}) for m in held[name]], chain):
                    return name
        present = _by_key(await self._list(target, _CA, home))
        taken = await self._elsewhere(target, _CA, home) if store else set()

        def free(name: str, cert: x509.Certificate) -> bool:
            return _holds(present[name], cert) if name in present else name not in taken

        names = [
            name if free(name, cert) else content_ca_name(cert, store)
            for name, cert in zip(ca_names(certificate, len(chain), store), chain, strict=True)
        ]
        if group in groups:
            if not held[group] <= set(names):
                group = by_content
        elif place and group in await self._elsewhere(target, _CA_GROUP, view):
            group = by_content
        await self._intermediates(target, home, store, dict(zip(names, chain, strict=True)))
        await self._ensure_group(target, view, group, names)
        return group

    async def _intermediates(
        self,
        target: TargetInfo,
        vdom: str | None,
        store: str,
        wanted: Mapping[str, x509.Certificate],
    ) -> None:
        """Each certificate of ``wanted`` on the device under its name, added when missing."""
        present = _by_key(await self._list(target, _CA, vdom))
        for name, cert in wanted.items():
            entry = present.get(name)
            if entry is None:
                await self._request(
                    target,
                    "POST",
                    _CA_UPLOAD,
                    vdom=store or ROOT_VDOM,
                    form={"mkey": name, "passwd": "", "vdom": store or ROOT_VDOM},
                    files={"cert": (f"{name}.crt", _pem(cert), "application/octet-stream")},
                )
            elif not _holds(entry, cert):
                raise ConnectorError(DEVICE_REJECTED, "an object with this name already exists")
        after = _by_key(await self._list(target, _CA, vdom))
        for name, cert in wanted.items():
            if name not in after or not _holds(after[name], cert):
                raise ConnectorError(DEVICE_API_ERROR, "imported intermediate not found")

    async def _ensure_group(
        self, target: TargetInfo, vdom: str | None, group: str, wanted: Sequence[str]
    ) -> None:
        """The intermediate CA group ``group`` holds ``wanted``; completed, never emptied."""
        if group not in _by_key(await self._list(target, _CA_GROUP, vdom)):
            await self._request(target, "POST", _CA_GROUP, vdom=vdom, body={"mkey": group})

        async def held() -> set[str]:
            members = await self._members(target, _CA_GROUP, vdom, group)
            return {_text(m.get("intmed_ca")) for m in members}

        present = await held()
        for name in wanted:
            if name not in present:
                await self._request(
                    target,
                    "POST",
                    _CA_GROUP + _MEMBER,
                    vdom=vdom,
                    query={"pkey": group},
                    body={"intmed_ca": name},
                )
        if not set(wanted) <= await held():
            raise ConnectorError(DEVICE_API_ERROR, "intermediate group not complete")

    async def _import(
        self,
        target: TargetInfo,
        vdom: str | None,
        store: str,
        name: str,
        leaf: x509.Certificate,
        material: CertMaterial,
    ) -> None:
        """Import the certificate and key, check what the device holds, write the marker."""
        # One-time password for this import only; never stored or logged.
        password = secrets.token_hex(12)
        form = {
            "type": "CertKey",
            "mkey": name,
            "passwd": password,
            "vdom": store or ROOT_VDOM,
        }
        key = _encrypted_key(material, password.encode("ascii"))
        del password
        try:
            await self._request(
                target,
                "POST",
                _LOCAL_UPLOAD,
                vdom=store or ROOT_VDOM,
                form=form,
                files={
                    "cert": (f"{name}.crt", _pem(leaf), "application/octet-stream"),
                    "key": (f"{name}.key", key, "application/octet-stream"),
                },
            )
        finally:
            form.clear()
            del key
        entry = _by_key(await self._list(target, _LOCAL, vdom)).get(name)
        if entry is None:
            raise ConnectorError(DEVICE_API_ERROR, "imported certificate not found")
        if not _holds(entry, leaf):
            raise ConnectorError(DEVICE_API_ERROR, "the device reports another certificate")
        await self._request(
            target, "PUT", _LOCAL, vdom=vdom, query={"mkey": name}, body={"comments": MARKER}
        )

    async def _delete(self, target: TargetInfo, path: str, vdom: str | None, name: str) -> bool:
        """Delete an object of ours; ``False`` when the device refuses (still in use)."""
        try:
            await self._request(target, "DELETE", path, vdom=vdom, query={"mkey": name})
        except ConnectorError as error:
            if error.code == DEVICE_REJECTED:
                return False
            raise
        return True

    # --- the interface ------------------------------------------------------------------------

    async def services(self, target: TargetInfo) -> list[str]:
        return list(SERVICES)

    async def _ha_guard(self, target: TargetInfo) -> None:
        """Refuse a unit that is not standalone or the HA primary (F-8): only the primary's
        configuration, certificates included, is synchronized to the other members."""
        status = await self._request(target, "GET", "system_ha/status")
        state = _text(status.get("local_state")) if isinstance(status, Mapping) else ""
        if state.lower() not in _WRITABLE_HA_STATES:
            raise ConnectorError(
                DEVICE_REJECTED,
                "this FortiADC is not standalone or the HA primary: set the target to the"
                " primary's management address",
            )

    async def read_binding(self, target: TargetInfo, service: str) -> DeviceBinding:
        self._service(service)
        # Every job (push, remove, cleanup) reads the binding before it writes anything.
        await self._ha_guard(target)
        presented: list[str] = []
        settings = await self._settings(target, presented)
        vdom = self._view(target, service, settings)
        details: dict[str, str] = {}
        fingerprint: str | None = None
        if service == MANAGEMENT:
            certificate = _text(settings.get("https-server-cert"))
            group = _text(settings.get("default-intermediate-ca-group"))
            # What the API presents is the GUI certificate.
            fingerprint = presented[0] if presented else None
            default = await self._factory_fingerprint(target, vdom, certificate, fingerprint)
            if default is not None:
                details[DEFAULT_FINGERPRINT_DETAIL] = default
        elif service in DIRECT:
            certificate, group = await self._bound(target, service, vdom)
            if not certificate:
                details[EMPTY_DETAIL] = "1"
            if service not in DEFINITION.unseen:
                details[SERVES_DETAIL] = SERVES_LISTED
        else:
            # No SHA-256 from the device: the agent's TLS check tells what is served.
            place = await self._place(target, vdom)
            certificate = _text(place.member.get("local_cert"))
            group = _text(place.member.get("intermediate_cag"))
            if place.profile:
                details[REPLACED_DETAIL] = place.replaces
            details[SERVES_DETAIL] = SERVES_LISTED
        details[GROUP_DETAIL] = group
        if certificate and service != MANAGEMENT:
            # The values, not only the name: the agent judges by them (WP-4t, T-15).
            local = _by_key(await self._list(target, _LOCAL, vdom))
            details |= _identity(local.get(certificate, {}))
        return DeviceBinding(
            service=service,
            object_name=certificate or None,
            fingerprint=fingerprint,
            details=details,
        )

    async def _factory_fingerprint(
        self, target: TargetInfo, vdom: str | None, bound: str, presented: str | None
    ) -> str | None:
        """R-d: SHA-256 of the certificate a removal binds, so the cleanup after it can trust
        it: the one presented now when that is ``Factory``, else the known one if the device
        reports its public key."""
        if bound == FACTORY_CERT:
            return presented
        entry = _by_key(await self._list(target, _LOCAL, vdom)).get(FACTORY_CERT, {})
        return FACTORY_SHA256 if _text(entry.get("pin-sha256")) == FACTORY_SPKI else None

    async def _name(
        self,
        target: TargetInfo,
        vdom: str | None,
        store: str,
        material: CertMaterial,
        leaf: x509.Certificate,
    ) -> tuple[str, bool]:
        """(the certificate object's name, whether it is there already: ours, with the same
        certificate). With virtual domains the name tells the place (WP-4s S-4, S-5). Refused
        before anything is written when the name is taken, anywhere on the device."""
        name = vdom_object_name(material, store) if store else object_name(material)
        if not _NAME_RE.fullmatch(name):
            raise ConnectorError(DEVICE_REJECTED, "certificate name not accepted by FortiADC")
        own = await self._own(target, _LOCAL, vdom)
        # Under its names of before too: what is on the device is not renamed (S-8).
        former = [object_name(material), _dashed_object_name(material, store)] if store else []
        for known in (name, *former):
            entry = own.get(known, {})
            if _text(entry.get("comments")) == MARKER and _holds(entry, leaf):
                return known, True
        if name in own or (store and name in await self._elsewhere(target, _LOCAL, vdom)):
            raise ConnectorError(DEVICE_REJECTED, "an object with this name already exists")
        return name, False

    async def upload(
        self, target: TargetInfo, service: str, material: CertMaterial
    ) -> UploadedObject:
        self._service(service)
        settings = await self._settings(target)
        vdom = self._view(target, service, settings)
        home = self._home(target, vdom, settings)
        # The place that gets the objects; empty while virtual domains are off.
        store = (home or GLOBAL) if _enabled(settings.get("vdom-admin")) else ""
        # The scope must exist and be one this Connector handles before anything is written.
        if service == CERT_GROUP:
            await self._not_taken(target, vdom, await self._place(target, vdom))
        elif service in DIRECT:
            if not (await self._setting(target, service, vdom)).active:
                raise ConnectorError(DEVICE_UNSUPPORTED, DNS_OFF)
        else:
            await self._bound(target, service, vdom)
        leaf = _load(material.leaf_pem)
        if leaf is None or _sha256(leaf) != material.fingerprint:
            raise ConnectorError(DEVICE_API_ERROR, "certificate material is not consistent")
        chain = [
            c
            for pem in material.chain_pem
            if (c := _load(pem)) is not None and not _is_self_signed(c)
        ]
        if service in DIRECT:
            # Neither setting can name intermediates (N-13): the group field of the profile is
            # for C3D only, and is not kept without it (8.0.4, write probe 9).
            chain = []
        name, existing = await self._name(target, home, store, material, leaf)
        # S-6: the intermediates are where the certificate is, their group where it is used.
        place = (vdom or GLOBAL) if store else ""
        group = await self._chain(target, home, store, vdom, place, name, chain) if chain else ""
        if not existing:
            try:
                await self._import(target, home, store, name, leaf, material)
            except ConnectorError:
                # Without its marker the object would block every later push of this
                # certificate. The name was free before, so what is there now is ours.
                with contextlib.suppress(ConnectorError):
                    await self._delete(target, _LOCAL, home, name)
                raise
        return UploadedObject(object_name=name, details={GROUP_DETAIL: group})

    async def bind(self, target: TargetInfo, service: str, obj: UploadedObject) -> None:
        self._service(service)
        await self._set(target, service, obj.object_name, obj.details.get(GROUP_DETAIL, ""))

    async def commit(self, target: TargetInfo) -> None:
        return None

    async def rollback(self, target: TargetInfo, service: str, previous: DeviceBinding) -> None:
        self._service(service)
        if service == CERT_GROUP and (replaced := previous.details.get(REPLACED_DETAIL)):
            await self._restore_profile(target, replaced)
            return
        if target.adds_entry is not None and previous.object_name is None:
            await self._take_back(target)
            return
        if service in DIRECT and EMPTY_DETAIL in previous.details:
            await self._set(target, service, "", "")
            return
        if not previous.object_name:
            raise ConnectorError(DEVICE_UNSUPPORTED, "previous certificate unknown")
        await self._set(
            target, service, previous.object_name, previous.details.get(GROUP_DETAIL, "")
        )

    async def cleanup(
        self, target: TargetInfo, service: str, keep: Sequence[DeviceBinding]
    ) -> list[str]:
        self._service(service)
        settings = await self._settings(target)
        kept = {k.object_name for k in keep if k.object_name}
        groups = {k.details[GROUP_DETAIL] for k in keep if k.details.get(GROUP_DETAIL)}
        # One store serves both services: nothing the GUI uses either.
        kept.add(_text(settings.get("https-server-cert")))
        groups.add(_text(settings.get("default-intermediate-ca-group")))
        vdom = self._view(target, service, settings)
        try:
            certificate, group = await self._bound(target, service, vdom)
            kept.add(certificate)
            groups.add(group)
        except ConnectorError as error:
            # The group or member is gone: it uses nothing; the device refuses to delete what
            # something else uses.
            if error.code != DEVICE_INVALID_PARAMS:
                raise
        home = self._home(target, vdom, settings)
        ours = {
            name
            for name, entry in (await self._own(target, _LOCAL, home)).items()
            if _text(entry.get("comments")) == MARKER
        }
        if home is None and ours - kept and _enabled(settings.get("vdom-admin")):
            # A VDOM's group, real server SSL profile or DNS service may use a global certificate
            # (O-7, or put there by hand).
            certificates, used_groups = await self._used_by_vdoms(target)
            kept |= certificates
            groups |= used_groups
        deleted = [n for n in sorted(ours - kept) if await self._delete(target, _LOCAL, home, n)]
        # A kept certificate of ours whose group was not recorded: which group it needs for a
        # rollback is unknown, so leave the groups alone.
        unknown = any(k.object_name in ours and GROUP_DETAIL not in k.details for k in keep)
        if deleted and not unknown:
            # WP-4s S-6: a global certificate's groups may be in any VDOM that used it.
            divided = _enabled(settings.get("vdom-admin"))
            others = await self._vdoms(target) if divided and home is None else []
            for place in dict.fromkeys((home, vdom, *others)):
                store = (place or GLOBAL) if divided else ""
                await self._drop_groups(
                    target, place, store, groups, deleted, by_content=place in (home, vdom)
                )
        return deleted

    async def _used_by_vdoms(self, target: TargetInfo) -> tuple[set[str], set[str]]:
        """(certificates, intermediate CA groups) the certificate groups and the settings of
        WP-4n use in any VDOM."""
        certificates: set[str] = set()
        groups: set[str] = set()
        for view in await self._vdoms(target):
            for profile in await self._list(target, _SERVER_PROFILE, view):
                certificates.add(_text(profile.get(_SERVER_PROFILE_CERT)))
            if (dns := await self._dns(target, view)) is not None:
                certificates.add(_dns_certificate(dns[1]) or "")
            for group in _by_key(await self._list(target, _LOCAL_GROUP, view)):
                for member in await self._members(target, _LOCAL_GROUP, view, group):
                    for extra in ("", "extra_"):
                        certificates.add(_text(member.get(f"{extra}local_cert")))
                        groups.add(_text(member.get(f"{extra}intermediate_cag")))
        return certificates, groups

    async def _drop_groups(
        self,
        target: TargetInfo,
        vdom: str | None,
        store: str,
        kept: set[str],
        deleted: Sequence[str],
        *,
        by_content: bool,
    ) -> None:
        """Delete our intermediate CA groups of a place that are neither kept nor in use (the
        device refuses those), then their intermediates of ours that no other group holds.
        Neither has a comment to mark it: ours are the groups named after a certificate just
        ``deleted``, when they hold nothing but intermediates of ours (WP-4d N-4), and, with
        ``by_content``, those named after their content."""
        # As they are named now, and before WP-4r and WP-4s.
        bases: dict[str, set[str]] = {}
        for name in deleted:
            for place in ("", store):
                bases.setdefault(group_name(name, place), set()).update(_ca_bases(name, store))
        for group in await self._own(target, _CA_GROUP, vdom):
            named = bases.get(group)
            if group in kept or (
                named is None and not (by_content and _OUR_GROUP_RE.fullmatch(group))
            ):
                continue
            members = [
                _text(m.get("intmed_ca"))
                for m in await self._members(target, _CA_GROUP, vdom, group)
            ]
            ours = [n for n in members if _our_ca(n, named or ())]
            if named is not None and ours != members:
                continue
            if not await self._delete(target, _CA_GROUP, vdom, group):
                continue
            own = await self._own(target, _CA, vdom)
            for name in ours:
                await self._delete(target, _CA, vdom if name in own else None, name)

    # --- what the device offers (F-6) -----------------------------------------------------------

    async def _profile_users(
        self, target: TargetInfo, vdom: str | None, profiles: Mapping[str, Mapping[str, Any]]
    ) -> dict[str, dict[str, str]]:
        """Client SSL profile -> the virtual servers that use it and where they listen (WP-4b
        S-1, WP-4e); only profiles with a certificate group and at least one server."""
        users: dict[str, dict[str, str]] = {}
        for name, entry in _by_key(await self._list(target, _VIRTUAL_SERVER, vdom)).items():
            # The field naming the profile is not documented: any *ssl* field holding the name
            # of a client SSL profile.
            for profile in {_text(v) for k, v in entry.items() if "ssl" in k.lower()}:
                if _text(profiles.get(profile, {}).get(_PROFILE_GROUP)):
                    users.setdefault(profile, {})[name] = _server_address(entry)
        return dict(sorted(users.items()))

    async def _server_profiles(
        self, target: TargetInfo, vdom: str | None, local: Mapping[str, Mapping[str, Any]]
    ) -> list[ScopeOption]:
        """The administrator's own real server SSL profiles (N-4: the built-in ones cannot be
        changed), with the virtual servers that reach a real server through them and, in
        ``pools``, the real server pools that use them. A pool only content routing names is
        not traced to its virtual servers."""
        prefix = "" if vdom is None else f"{vdom}: "
        profiles = _by_key(await self._list(target, _SERVER_PROFILE, vdom))
        shared = await self._global(target, _SERVER_PROFILE) if vdom is not None else set()
        own = {
            name: entry
            for name, entry in profiles.items()
            if not _built_in(entry) and name not in shared and _OBJECT_RE.fullmatch(name)
        }
        if not own:
            return []
        # Profile -> pools; a profile is set on the pool or on one of its members. The fields are
        # found by their value.
        pools: dict[str, list[str]] = {}
        every = _by_key(await self._list(target, _POOL, vdom))
        for pool, entry in every.items():
            members = await self._list(target, _POOL_MEMBER, vdom, {"pkey": pool})
            for name in _named_in([entry, *members], own, "prof"):
                pools.setdefault(name, []).append(pool)
        servers: dict[str, list[str]] = {}
        for server, entry in _by_key(await self._list(target, _VIRTUAL_SERVER, vdom)).items():
            for pool in _named_in([entry], every, "pool"):
                servers.setdefault(pool, []).append(f"{prefix}{server}")
        options: list[ScopeOption] = []
        for name, entry in own.items():
            details = _certificate_details(_text(entry.get(_SERVER_PROFILE_CERT)), local)
            using = pools.get(name, [])
            if using:
                details["pools"] = ", ".join(using)[:PROFILES_MAX]
            options.append(
                ScopeOption(
                    scope={"profile": name, "vdom": vdom or ROOT_VDOM},
                    details=details,
                    used_by=_names([s for pool in using for s in servers.get(pool, [])]),
                )
            )
        return options

    async def _dns_option(
        self, target: TargetInfo, vdom: str | None, local: Mapping[str, Mapping[str, Any]]
    ) -> list[ScopeOption]:
        """The DNS service's certificate, with the port of each protocol that uses it now."""
        found = await self._dns(target, vdom)
        if found is None:
            return []
        entry = found[1]
        details = _certificate_details(_dns_certificate(entry) or "", local)
        for name, (status, port) in _DNS_PORTS.items():
            if _enabled(entry.get(status)) and _text(entry.get(port)).isdigit():
                details[name] = _text(entry.get(port))
        return [ScopeOption(scope={"vdom": vdom or ROOT_VDOM}, details=details)]

    async def inventory(self, target: TargetInfo) -> DeviceInventory:
        """The members of every local certificate group (with the virtual servers using the
        group) and the certificates with what uses them; in every VDOM when virtual domains are
        enabled, the names in ``used_by`` then prefixed with it. A global group is listed once,
        with the virtual servers of every VDOM (WP-4i). Also the group a push could create for
        each client SSL profile that virtual servers use with another group (S-6, O-1;
        ``REPLACED_DETAIL``), one option for each member it would have. Read-only; refused on a
        unit that is not standalone or the HA primary, like every job. The device tells no
        reference count: what this list cannot see still stops a deletion there (-23)."""
        await self._ha_guard(target)
        settings = await self._settings(target)
        views: list[str | None] = [None]
        shared: set[str] = set()
        shared_profiles: set[str] = set()
        if _enabled(settings.get("vdom-admin")):
            views = list(await self._vdoms(target))
            shared = await self._global(target, _LOCAL_GROUP)
            shared_profiles = await self._global(target, _PROFILE)
        global_members = {g: await self._members(target, _LOCAL_GROUP, None, g) for g in shared}
        options: list[ScopeOption] = []
        users: dict[str, list[str]] = {_text(settings.get("https-server-cert")): [GUI_SETTING]}
        store: dict[str, Mapping[str, Any]] = {}
        # Global group -> who uses it, in any VDOM.
        global_use: dict[str, _GroupUse] = {}
        direct: dict[str, list[ScopeOption]] = {service: [] for service in DIRECT}
        for view in views:
            prefix = "" if view is None else f"{view}: "
            groups = _by_key(await self._list(target, _LOCAL_GROUP, view))
            own = {name: entry for name, entry in groups.items() if name not in shared}
            members_of = {g: await self._members(target, _LOCAL_GROUP, view, g) for g in own}
            profiles = _by_key(await self._list(target, _PROFILE, view))
            local = _by_key(await self._list(target, _LOCAL, view))
            servers = await self._profile_users(target, view, profiles)
            use: dict[str, _GroupUse] = {}
            # The group to create -> the client SSL profile it is for and the group it replaces.
            to_create: dict[str, tuple[str, str]] = {}
            in_use = {_text(entry.get(_PROFILE_GROUP)) for entry in profiles.values()}
            for profile in servers:
                used = _text(profiles[profile].get(_PROFILE_GROUP))
                # The profiles of a global group are in several VDOMs: which one is told.
                place, label = (global_use, prefix) if used in shared else (use, "")
                entry = place.setdefault(used, _GroupUse())
                entry.profiles.append(f"{label}{profile}")
                # A server has one client SSL profile, so no name comes twice.
                entry.servers.update({f"{prefix}{s}": a for s, a in servers[profile].items()})
                entry.profile_of.update({f"{prefix}{s}": profile for s in servers[profile]})
                sni = _client_sni(profiles[profile])
                entry.client_sni.update({f"{prefix}{s}": sni for s in servers[profile]})
                name = profile_group_name(profile, view or "")
                if (
                    _profile_for(profiles, name, view) == profile
                    and profile not in shared_profiles
                    and used in groups
                    and in_use.isdisjoint(_created_names(profile, view))
                    and name not in shared
                ):
                    to_create[name] = (profile, used)
            for name, (profile, used) in to_create.items():
                held = global_members[used] if used in shared else members_of[used]
                members = _by_key(held)
                reasons = [_member_unsupported({}, member) for member in held]
                if _built_in(groups[used]):
                    # Nothing to take over: the created group has the new certificate only.
                    members, reasons = {str(CREATED_MEMBER): _default_member(held)}, []
                unsupported = next((r for r in reasons if r is not None), None)
                if len(servers[profile]) > USED_BY_MAX:
                    unsupported = UNSUPPORTED_TOO_MANY
                for number, member in members.items():
                    if not number.isdigit():
                        continue
                    details = _member_details(
                        member,
                        [profile],
                        local,
                        list(servers[profile].values()),
                        [_client_sni(profiles[profile])] * len(servers[profile]),
                    )
                    details[REPLACED_DETAIL] = used[:DETAIL_VALUE_MAX]
                    options.append(
                        ScopeOption(
                            scope={"group": name, "member": int(number), "vdom": view or ROOT_VDOM},
                            details=details,
                            used_by=_names([f"{prefix}{s}" for s in servers[profile]]),
                            unsupported=unsupported,
                        )
                    )
            _add_users(users, prefix, members_of)
            for service, found in (
                (SERVER_SSL, await self._server_profiles(target, view, local)),
                (DNS_TLS, await self._dns_option(target, view, local)),
            ):
                direct[service] += found
                for option in found:
                    named = option.scope.get("profile")
                    label = DNS_LABEL if named is None else f"{SERVER_SSL_LABEL}: {named}"
                    if held_there := option.details.get("certificate"):
                        users.setdefault(held_there, []).append(f"{prefix}{label}")
            # Left by an interrupted push: listed above as the group to create.
            own = {name: entry for name, entry in own.items() if name not in to_create}
            options += _member_options(view or ROOT_VDOM, own, members_of, use, local)
            for name, certificate in local.items():
                store.setdefault(name, certificate)
        if shared:
            groups = _by_key(await self._list(target, _LOCAL_GROUP, None))
            own = {name: entry for name, entry in groups.items() if name in shared}
            local = _by_key(await self._list(target, _LOCAL, None))
            _add_users(users, f"{GLOBAL}: ", global_members)
            options += _member_options(GLOBAL, own, global_members, global_use, local)
        objects = [
            InventoryObject(
                name=name,
                managed=_text(entry.get("comments")) == MARKER,
                used_by=_names(users.get(name, [])),
            )
            for name, entry in list(store.items())[:INVENTORY_MAX]
        ]
        scopes = {CERT_GROUP: options, **direct}
        return DeviceInventory(
            scopes={service: found[:INVENTORY_MAX] for service, found in scopes.items()},
            objects=objects,
            truncated=max(len(store), *map(len, scopes.values())) > INVENTORY_MAX,
        )
