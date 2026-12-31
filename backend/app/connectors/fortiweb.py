"""FortiWeb Connector (M5 WP-2, approved with AUTH-WP-2 on 2026-12-16).

Services (W2-b): ``management`` (the administrative GUI certificate, which the REST API also
presents), ``server_policy`` (the HTTPS certificate of one server policy, scope ``policy``) and
``sni`` (the certificate of one domain of an SNI configuration, scope ``sni`` + ``domain``).
The management service needs the ``admingrp`` write permission, which also manages
administrator accounts: accepted by the project owner for W2-j (2026-12-17).

FortiWeb's REST API (``/api/v2.0``) has no API token: every request carries
``Authorization: base64({"username", "password", "vdom": <ADOM>})`` (W2-a). The credential is
sent only to a pinned management certificate, like the FortiGate Connector. Every FortiWeb VM
presents the same factory management certificate (lab, 2026-12-16), so pinning it does not
tell two devices apart.

ADOMs (M5 WP-2i, AUTH-WP-2i 2026-12-25; from Fortinet's documentation, **not verified on a
device**): ``server_policy`` and ``sni`` take an optional scope ``adom``; every request of such a
binding logs in with ``vdom: <ADOM>``, the others (and the HA check) with ``root`` exactly as
before. The certificates are uploaded with the binding's login too, wherever the device keeps
them (the documentation lists X.509 certificates among the global settings). The target's
optional parameter ``adoms`` names the ADOMs that ``inventory`` reads besides ``root``: the API
has no call that lists them.

Read paths confirmed by the read-only lab diagnostics on FortiWeb 7.6.11 and 8.0.8
(2026-12-17); write paths are from Fortinet's configuration API specification (``/api/v2.0/cmdb``,
FortiWeb 7.6.0 and 8.0.0, supplied by the project owner on 2026-12-17) and are confirmed by the
lab test (``docs/connectors/fortiweb.md`` keeps the list):

- ``GET cmdb/server-policy/policy``: ``certificate``, ``intermediate-certificate-group``,
  ``ssl``, ``multi-certificate``, ``certificate-type`` (Let's Encrypt).
- ``GET cmdb/system/certificate.sni`` and ``.../certificate.sni/members?mkey=<sni>``:
  ``id``, ``domain``, ``local-cert``, ``inter-group``, ``multi-local-cert``,
  ``certificate-type``.
- ``GET cmdb/system/global``: ``https-certificate`` (an ``admin-certificate local``) and
  ``https-intermediate-certificate`` (an ``admin-certificate intermediate-ca-group``).
- ``GET system/certificate.local``: ``name``, ``serialNumber``, ``issuer``, ``subject``, and
  the PEM in ``certificate`` on 8.0.8 only; ``GET cmdb/system/certificate.local`` and
  ``cmdb/system/admin-certificate.local``: ``name``, ``comment``, ``q_ref`` (references).
- ``GET system/certificate.intermediateca``: the intermediate CA store (names assigned by
  FortiWeb, ``Inter_Cert_<n>``; serial number, issuer, subject, no PEM).

Two certificate stores, each with its own intermediates and groups (W2-c), listed, marked,
grouped and deleted the same way (imported differently, below):

- server policies and SNI: ``cmdb/system/certificate.local``,
  ``cmdb/system/certificate.intermediate-certificate`` and
  ``cmdb/system/certificate.intermediate-certificate-group``;
- the administrative GUI: ``cmdb/system/admin-certificate.local``,
  ``cmdb/system/admin-certificate.intermediate-ca`` and
  ``cmdb/system/admin-certificate.intermediate-ca-group``.

The key is encrypted with a random one-time password. The lab write probes (2026-12-18, 7.6.11
and 8.0.8) found every ``cmdb`` create of a certificate refused with errcode -7721 "This
certificate is invalid", in both stores; the calls below are the ones that work:

- Policy store: ``POST system/certificate.json_inter_ca {"name", "certificate"}`` and
  ``POST system/certificate.local.json_cert {"name", "certificate", "private-key",
  "password"}`` (key as PKCS#8, AES-256; ``passwd`` is refused). An intermediate is named
  ``crx-ca-<SHA-256>`` and added when missing (a known one is found by name, one already there
  under another name by serial number, issuer and subject).
- GUI store, as the GUI does it: ``POST system/admin.inter_cert`` (multipart ``type=localPC``,
  file ``uploadedFile``; FortiWeb names it ``Inter_Cert_<n>``, found as the one new name) and
  ``POST system/admin.certlocal`` (multipart ``type=PKCS12Certificate``, ``password``, file
  ``certificateWithKeyFile``: a PFX, AES-256; the object is named after the file,
  ``<name>.pfx``). This store tells nothing about an intermediate's content: each upload adds
  the chain again, except when our object of that name is reused with its group.

Then ``PUT ...?mkey=<name>`` writes the marker in ``comment``, and the group
``<name>_chaincagrp`` (M5 WP-2d; the object's own name before) gets the chain's
intermediates. An object of the same name is reused only when it carries the marker
and (where the device tells) holds the same certificate (W2-e); any other is refused,
never overwritten. Policy-store intermediates are never deleted afterwards; in the GUI
store the cleanup deletes the members of a group it deletes once nothing refers to them (they
were added for that object only).

- ``bind``: ``PUT cmdb/server-policy/policy?mkey=<policy>``,
  ``PUT .../certificate.sni/members?mkey=<sni>&sub_mkey=<id>`` or ``PUT cmdb/system/global``
  with the certificate and the group, then read again. The GUI may drop the connection while it
  switches certificates: the setting is read again over the job's pins (which include the new
  certificate).
- ``commit``: nothing (FortiWeb applies configuration at once).
- ``rollback``: the previous certificate and group are still on the device: bind them again.
  Taking the GUI certificate off (WP-7, W2-f) is a rollback to the factory
  ``defaulthttpscert``; a server policy or SNI entry has no factory certificate.
- ``cleanup``: deletes marked certificates (and their groups) that nothing references.
- ``inventory`` (optional method, M5 WP-2b): the server policies, the SNI entries with the
  policies that use each SNI configuration, and the policy store's certificates with
  ``q_ref``; GET only, on the paths above.

Which certificate a name holds: the PEM's SHA-256 where the device returns it (8.0.8); on
7.6.11, the serial number, issuer and subject. The GUI store tells nothing about its
certificates, but the management service's binding is what the API presents, read from the
pinned connection itself. The agent's TLS check after the push tells for sure either way.
"""

import asyncio
import base64
import contextlib
import hashlib
import json
import re
import secrets
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, replace
from typing import Any, ClassVar
from urllib.parse import quote

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import NameOID
from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SecretStr,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
)

from app.agent.protocol import DEFAULT_INTERVALS
from app.connectors.base import (
    DEFAULT_FINGERPRINT_DETAIL,
    DEVICE_API_ERROR,
    DEVICE_AUTH_FAILED,
    DEVICE_INVALID_PARAMS,
    DEVICE_REJECTED,
    DEVICE_TIMEOUT,
    DEVICE_TRUST_FAILED,
    DEVICE_UNREACHABLE,
    DEVICE_UNSUPPORTED,
    INVENTORY_MAX,
    SERIAL_DETAIL,
    SERVES_DETAIL,
    SERVES_ELSEWHERE,
    USED_BY_MAX,
    CertMaterial,
    ConnectorError,
    DeviceBinding,
    DeviceInventory,
    InventoryObject,
    ParamValue,
    ScopeOption,
    TargetInfo,
    UploadedObject,
)
from app.connectors.devices import DeviceDefinition
from app.connectors.pinned_http import PinMismatch, PinnedTransport, url_host

KIND = "fortiweb"
MANAGEMENT = "management"
SERVER_POLICY = "server_policy"
SNI = "sni"
SERVICES = (MANAGEMENT, SERVER_POLICY, SNI)
DEFAULT_PORT = 443
# The factory certificate of the administrative GUI: ``cmdb/system/global`` ``https-certificate``
# on FortiWeb 7.6.11 and 8.0.8 (lab diagnostics, 2026-12-16).
FACTORY_CERT = "defaulthttpscert"
# Written in ``comment`` of every certificate this Connector imports (W2-e).
MARKER = "Managed by CertRoboX"
# Kept short like FortiOS's 35 characters: FortiWeb's limit is not documented.
NAME_MAX = 35
# ``DeviceBinding.details`` key: the intermediate group bound with the certificate (W2-c).
GROUP_DETAIL = "intermediate_group"
# The intermediate group of a certificate object is named ``<object>_chaincagrp`` (M5 WP-2d,
# F-1), so it is told apart from the certificate in the CLI. Groups of earlier pushes carry the
# object's own name: still reused and cleaned up. The API's limit for a group name is 63
# characters (configuration API 7.6.0 / 8.0.0); ``NAME_MAX`` + the suffix stays below it.
GROUP_SUFFIX = "_chaincagrp"
# Names of the intermediates this Connector adds to either store: prefix + SHA-256 (start).
CA_PREFIX = "crx-ca-"
PASSWORD_MAX = 128
# Inventory (M5 WP-2b): longest detail value and ``used_by`` name returned.
DETAIL_VALUE_MAX = 64
USED_BY_NAME_MAX = 130
# Why a scope option would be refused (``ScopeOption.unsupported``).
UNSUPPORTED_NO_HTTPS = "no_https"
UNSUPPORTED_MULTIPLE = "multiple_certificates"
UNSUPPORTED_LETS_ENCRYPT = "lets_encrypt"

_USER_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._@-]{0,63}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,34}$")
# FortiWeb object names (server policies, SNI configurations): no quotes or control characters.
_OBJECT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9 _.()-]{0,62}$")
# A domain of an SNI entry, as configured: a host name, a wildcard or, with ``domain-type
# regular``, a regular expression (the lab has ``.*``). Only compared, exactly, with the
# configured domains; never sent to the device.
_DOMAIN_RE = re.compile(r"^[!-~]{1,64}$")
# ADOM names (M5 WP-2i): the FortiGate VDOM rule, at most 31 characters.
_ADOM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$")
ROOT_ADOM = "root"
ADOMS_MAX = 16
ADOMS_TEXT_MAX = 16 * 32


class FortiWebCredential(BaseModel):
    """A FortiWeb administrator (W2-a). The password never leaves the vault except into the
    job; the user name is public (shown and prefilled, WP-4c)."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    username: str
    password: SecretStr

    @field_validator("username")
    @classmethod
    def _user(cls, value: str) -> str:
        if not _USER_RE.fullmatch(value):
            raise ValueError("invalid user name")
        return value

    @field_validator("password")
    @classmethod
    def _password(cls, value: SecretStr) -> SecretStr:
        secret = value.get_secret_value()
        if not 1 <= len(secret) <= PASSWORD_MAX or not secret.isprintable():
            raise ValueError("invalid password")
        return value


def _adom_name(value: str) -> str:
    if not _ADOM_RE.fullmatch(value):
        raise ValueError("invalid ADOM name")
    return value


class _InAdom(BaseModel):
    """The optional ADOM of a server policy or SNI binding (M5 WP-2i, A-1). Empty and ``root``
    are left out of the stored scope, so a binding made before ADOMs and one naming ``root``
    are the same place (the binding's unique key compares the JSON). Each scope declares
    ``adom`` after its own fields, so forms list it last."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    @field_validator("adom", check_fields=False)
    @classmethod
    def _adom(cls, value: str) -> str:
        value = value.strip()
        if not value or value == ROOT_ADOM:
            return ""
        return _adom_name(value)

    @model_serializer(mode="wrap")
    def _without_root(self, handler: SerializerFunctionWrapHandler) -> dict[str, Any]:
        data: dict[str, Any] = handler(self)
        if not data.get("adom"):
            data.pop("adom", None)
        return data


class FortiWebParams(BaseModel):
    """Target parameters (M5 WP-2i, A-4): the ADOMs that "read from the device" lists,
    comma-separated (at most ``ADOMS_MAX`` besides ``root``). ``root`` is always read first
    whether listed or not. Kept as typed, without repeats and spaces (WP-2j: the owner sees
    what was set); empty is stored as ``root``, what is read then (WP-2k)."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    adoms: str = Field(default=ROOT_ADOM, max_length=ADOMS_TEXT_MAX)

    @field_validator("adoms")
    @classmethod
    def _adoms(cls, value: str) -> str:
        names: list[str] = []
        for part in value.split(","):
            name = part.strip()
            if name and name not in names:
                names.append(name if name == ROOT_ADOM else _adom_name(name))
        if sum(name != ROOT_ADOM for name in names) > ADOMS_MAX:
            raise ValueError("too many ADOMs")
        return ",".join(names) or ROOT_ADOM


def target_adoms(params: Mapping[str, Any]) -> list[str]:
    """The ADOMs "read from the device" lists: ``root``, then the target's other ``adoms``."""
    try:
        text = FortiWebParams.model_validate(dict(params)).adoms
    except ValueError:
        raise ConnectorError(DEVICE_INVALID_PARAMS, "invalid ADOM list") from None
    return [ROOT_ADOM, *(n for n in text.split(",") if n != ROOT_ADOM)]


class ServerPolicyScope(_InAdom):
    """Which server policy (W2-b), in which ADOM (WP-2i)."""

    policy: str
    adom: str = Field(default="", max_length=31)

    @field_validator("policy")
    @classmethod
    def _policy(cls, value: str) -> str:
        if not _OBJECT_RE.fullmatch(value):
            raise ValueError("invalid policy name")
        return value


class SniScope(_InAdom):
    """Which domain of which SNI configuration (W2-b), in which ADOM (WP-2i)."""

    sni: str
    domain: str
    adom: str = Field(default="", max_length=31)

    @field_validator("sni")
    @classmethod
    def _sni(cls, value: str) -> str:
        if not _OBJECT_RE.fullmatch(value):
            raise ValueError("invalid SNI configuration name")
        return value

    @field_validator("domain")
    @classmethod
    def _domain(cls, value: str) -> str:
        if not _DOMAIN_RE.fullmatch(value):
            raise ValueError("invalid domain")
        return value


DEFINITION = DeviceDefinition(
    kind=KIND,
    default_port=DEFAULT_PORT,
    services=SERVICES,
    credential=FortiWebCredential,
    params=FortiWebParams,
    # The GUI and the policy's HTTPS service may take a few seconds to present a new certificate.
    postcheck_first_wait=5.0,
    postcheck_intervals=DEFAULT_INTERVALS,
    management_service=MANAGEMENT,
    # The previous certificate stays on the device and can be bound again.
    rollback_by_reupload=False,
    # WP-7 / W2-f: the GUI certificate is taken off by binding the factory one again; a
    # server policy or an SNI entry has no factory certificate (see remove_when_unused).
    factory_objects={MANAGEMENT: FACTORY_CERT},
    scopes={SERVER_POLICY: ServerPolicyScope, SNI: SniScope},
    # M5 WP-2b (W2b-a, W2b-b, approved 2026-12-18): server policies and SNI entries can be
    # picked from the device, and a certificate no policy or SNI entry uses can be removed.
    inventory=True,
    remove_when_unused=(SERVER_POLICY, SNI),
)


@dataclass(frozen=True)
class _Store:
    """One of FortiWeb's two certificate stores."""

    # The cmdb tables: listed, marked, deleted and grouped there.
    local: str
    cas: str
    groups: str
    # Where an import is sent. ``json_import``: the JSON upload calls (we name the objects);
    # otherwise the GUI's multipart uploads (FortiWeb names intermediates, a PFX is named after
    # its file).
    local_import: str
    ca_import: str
    json_import: bool


_POLICY_STORE = _Store(
    local="cmdb/system/certificate.local",
    cas="cmdb/system/certificate.intermediate-certificate",
    groups="cmdb/system/certificate.intermediate-certificate-group",
    local_import="system/certificate.local.json_cert",
    ca_import="system/certificate.json_inter_ca",
    json_import=True,
)
_ADMIN_STORE = _Store(
    local="cmdb/system/admin-certificate.local",
    cas="cmdb/system/admin-certificate.intermediate-ca",
    groups="cmdb/system/admin-certificate.intermediate-ca-group",
    local_import="system/admin.certlocal",
    ca_import="system/admin.inter_cert",
    json_import=False,
)
# The policy store's intermediates with their serial number, issuer and subject (no PEM).
_POLICY_CA_INFOS = "system/certificate.intermediateca"


def _store(service: str) -> _Store:
    return _ADMIN_STORE if service == MANAGEMENT else _POLICY_STORE


def object_name(material: CertMaterial) -> str:
    """``CertMaterial.object_name()`` within ``NAME_MAX``: the short name is cut, the
    ``-<yyyymmdd>`` suffix kept."""
    suffix = f"-{material.not_after:%Y%m%d}"
    short = material.short_name[: NAME_MAX - len(suffix)].rstrip("-._") or "cert"
    return short + suffix


def group_name(name: str) -> str:
    """The intermediate group of certificate object ``name`` (F-1)."""
    return name + GROUP_SUFFIX


def _own_group(groups: Mapping[str, Any], name: str) -> str | None:
    """The group uploaded with certificate object ``name``: ``<name>_chaincagrp``, or the
    object's own name for pushes before WP-2d."""
    for candidate in (group_name(name), name):
        if candidate in groups:
            return candidate
    return None


def _load(pem: str) -> x509.Certificate | None:
    try:
        return x509.load_pem_x509_certificate(pem.encode("ascii"))
    except ValueError:
        return None


def _fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _fingerprint_pem(pem: object) -> str | None:
    if not isinstance(pem, str) or "BEGIN CERTIFICATE" not in pem:
        return None
    cert = _load(pem)
    return None if cert is None else _fingerprint(cert)


def _serial(value: object) -> int | None:
    """FortiWeb's ``serialNumber``: hex bytes with colons (``08:5c:...:35 ``)."""
    if not isinstance(value, str):
        return None
    digits = value.replace(":", "").strip()
    try:
        return int(digits, 16) if digits else None
    except ValueError:
        return None


def _common_name(name: x509.Name) -> str | None:
    values = name.get_attributes_for_oid(NameOID.COMMON_NAME)
    value = values[0].value if values else None
    return value if isinstance(value, str) else None


def _holds(entry: Mapping[str, Any], cert: x509.Certificate) -> bool:
    """The device's entry holds ``cert``: same SHA-256 when it returns the PEM; otherwise the
    same serial number, and the common names in ``issuer`` / ``subject`` where reported."""
    reported = _fingerprint_pem(entry.get("certificate"))
    if reported is not None:
        return reported == _fingerprint(cert)
    if _serial(entry.get("serialNumber")) != cert.serial_number:
        return False
    for key, name in (("issuer", cert.issuer), ("subject", cert.subject)):
        text, cn = entry.get(key), _common_name(name)
        if isinstance(text, str) and text and cn and cn not in text:
            return False
    return True


def _is_self_signed(cert: x509.Certificate) -> bool:
    return cert.subject == cert.issuer


def _pem(cert: x509.Certificate) -> str:
    return cert.public_bytes(serialization.Encoding.PEM).decode("ascii")


def _ca_name(cert: x509.Certificate) -> str:
    """``crx-ca-<SHA-256>``: the policy store's name of an intermediate (the GUI store's file
    name; FortiWeb names the object there itself)."""
    return CA_PREFIX + _fingerprint(cert)[: NAME_MAX - len(CA_PREFIX)]


def _pfx(material: CertMaterial, name: str, password: bytes) -> bytes:
    """The certificate and key as a PFX (PKCS#12, AES-256), for the GUI store's import."""
    key = serialization.load_der_private_key(material.key.reveal(), None)
    leaf = x509.load_pem_x509_certificate(material.leaf_pem.encode("ascii"))
    return pkcs12.serialize_key_and_certificates(
        name.encode("ascii"),
        key,  # type: ignore[arg-type]
        leaf,
        None,
        serialization.BestAvailableEncryption(password),
    )


def _encrypted_key(material: CertMaterial, password: bytes) -> str:
    """The private key as encrypted PKCS#8 PEM (PBES2, AES-256-CBC)."""
    key = serialization.load_der_private_key(material.key.reveal(), None)
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(password),
    ).decode("ascii")


def _results(body: Any) -> list[Mapping[str, Any]]:
    results = body.get("results") if isinstance(body, Mapping) else None
    if isinstance(results, Mapping):
        return [results]
    if isinstance(results, list):
        return [r for r in results if isinstance(r, Mapping)]
    raise ConnectorError(DEVICE_API_ERROR, "unexpected response")


def _by_name(entries: Sequence[Mapping[str, Any]]) -> dict[str, Mapping[str, Any]]:
    named = ((e.get("name") or e.get("_id"), e) for e in entries)
    return {name: e for name, e in named if isinstance(name, str) and name}


def _text(value: Any) -> str:
    return value.strip() if isinstance(value, str) else ""


def _enabled(value: Any) -> bool:
    return _text(value).lower() == "enable"


def _secondary(body: Any) -> bool:
    """Whether an HA status answer names this unit an HA secondary (``cfg_sync_state``
    ``Secondary``, wherever it sits in the answer)."""
    if isinstance(body, Mapping):
        state = body.get("cfg_sync_state")
        if isinstance(state, str) and state.strip().lower() == "secondary":
            return True
        return any(_secondary(value) for value in body.values())
    if isinstance(body, list):
        return any(_secondary(value) for value in body)
    return False


def _unreferenced(entry: Mapping[str, Any]) -> bool:
    return entry.get("q_ref") in (None, 0, "0")


def _count(value: Any) -> int | None:
    """FortiWeb's ``q_ref`` (an integer, sometimes as a string)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value if value >= 0 else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _names(values: Sequence[str]) -> tuple[str, ...]:
    return tuple(v[:USED_BY_NAME_MAX] for v in values[:USED_BY_MAX])


def _policy_unsupported(entry: Mapping[str, Any]) -> str | None:
    """Why ``_bound`` would refuse this server policy (W2-b), as a fixed code."""
    if not _enabled(entry.get("ssl")):
        return UNSUPPORTED_NO_HTTPS
    if _enabled(entry.get("multi-certificate")):
        return UNSUPPORTED_MULTIPLE
    if _enabled(entry.get("certificate-type")):
        return UNSUPPORTED_LETS_ENCRYPT
    return None


def _sni_unsupported(member: Mapping[str, Any]) -> str | None:
    """Why ``_bound`` would refuse this SNI entry (W2-b), as a fixed code."""
    if _enabled(member.get("multi-local-cert")):
        return UNSUPPORTED_MULTIPLE
    if _enabled(member.get("certificate-type")):
        return UNSUPPORTED_LETS_ENCRYPT
    return None


def _leaf(response: httpx.Response) -> str | None:
    """SHA-256 of the certificate the server presented on this response's connection."""
    stream = response.extensions.get("network_stream")
    sslobj = stream.get_extra_info("ssl_object") if stream is not None else None
    der = sslobj.getpeercert(binary_form=True) if sslobj is not None else None
    return hashlib.sha256(der).hexdigest() if der else None


class _LostResponse(Exception):
    """The request was sent but the connection dropped before the answer."""


class FortiWebConnector:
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
        # After the GUI certificate changes, FortiWeb restarts its HTTPS service: connections
        # are refused or dropped for a while (lab 2026-12-19, 8.0.8). Wait ``gui_settle``, then
        # read every ``gui_poll`` until two reads in a row answer, for at most ``gui_wait``.
        self._gui_settle = gui_settle
        self._gui_poll = gui_poll
        self._gui_wait = gui_wait

    # --- plumbing -----------------------------------------------------------------------------

    @staticmethod
    def _adom(target: TargetInfo) -> str:
        """The ADOM the target's scope names (WP-2i), ``root`` without one."""
        value = target.scope.get("adom") if target.scope else None
        if value is None or value in ("", ROOT_ADOM):
            return ROOT_ADOM
        if not isinstance(value, str) or not _ADOM_RE.fullmatch(value):
            raise ConnectorError(DEVICE_INVALID_PARAMS, "invalid scope")
        return value

    @staticmethod
    def _in_root(target: TargetInfo) -> TargetInfo:
        """The target with no scope: global calls (the HA status) log in to ``root``."""
        return replace(target, scope={}) if target.scope else target

    @staticmethod
    def _in_adom(target: TargetInfo, adom: str) -> TargetInfo:
        return replace(target, scope={} if adom == ROOT_ADOM else {"adom": adom})

    @classmethod
    def _authorization(cls, target: TargetInfo) -> str:
        try:
            data = json.loads(target.credential.reveal())
            user, password = data["username"], data["password"]
        except (ValueError, KeyError, TypeError):
            raise ConnectorError(DEVICE_AUTH_FAILED, "credential is not a FortiWeb login") from None
        if (
            not isinstance(user, str)
            or not _USER_RE.fullmatch(user)
            or not isinstance(password, str)
            or not 1 <= len(password) <= PASSWORD_MAX
        ):
            raise ConnectorError(DEVICE_AUTH_FAILED, "credential is not a FortiWeb login")
        login = json.dumps({"username": user, "password": password, "vdom": cls._adom(target)})
        return base64.b64encode(login.encode()).decode("ascii")

    async def _call(
        self,
        target: TargetInfo,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        form: Mapping[str, str] | None = None,
        files: Mapping[str, tuple[str, bytes, str]] | None = None,
        leaf: list[str] | None = None,
    ) -> Any:
        """One API call; returns the JSON body (and appends the presented certificate's
        SHA-256 to ``leaf`` when given). ``body`` is sent as JSON, ``form`` with ``files`` as
        a multipart upload (the GUI's import calls). Errors never carry response text. Raises
        ``_LostResponse`` when the request went out but no answer came back."""
        if not target.tls_pins:
            raise ConnectorError(DEVICE_TRUST_FAILED, "no management certificate pinned")
        url = f"https://{url_host(target.host)}:{target.port}/api/v2.0/{path}"
        transport = PinnedTransport(target.address, target.port, target.tls_pins)
        headers = {"Authorization": self._authorization(target), "Accept": "application/json"}
        try:
            async with httpx.AsyncClient(
                transport=transport, timeout=self._timeout, trust_env=False
            ) as client:
                response = await client.request(
                    method,
                    url,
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
        where = f"{method} {path.split('?')[0]}"
        status = response.status_code
        if status == 401:
            raise ConnectorError(DEVICE_AUTH_FAILED, "login rejected")
        # FortiWeb answers 421 to a call the administrator's profile does not allow (lab).
        if status in (403, 421):
            raise ConnectorError(
                DEVICE_REJECTED, f"permission denied or source not a trusted host: {where}"
            )
        if status == 404:
            raise ConnectorError(DEVICE_UNSUPPORTED, f"not available: {where}")
        if status in (400, 405, 500):
            raise ConnectorError(DEVICE_REJECTED, f"request rejected (HTTP {status}): {where}")
        if status != 200:
            raise ConnectorError(DEVICE_API_ERROR, f"HTTP {status}: {where}")
        try:
            data = response.json()
        except ValueError:
            raise ConnectorError(DEVICE_API_ERROR, "response is not JSON") from None
        results = data.get("results") if isinstance(data, Mapping) else None
        if isinstance(results, Mapping) and results.get("errcode") not in (None, 0, "0"):
            raise ConnectorError(DEVICE_REJECTED, f"request rejected: {where}")
        return data

    async def _request(self, target: TargetInfo, method: str, path: str, **kwargs: Any) -> Any:
        try:
            return await self._call(target, method, path, **kwargs)
        except _LostResponse:
            raise ConnectorError(DEVICE_API_ERROR, "connection dropped before the answer") from None

    async def _list(self, target: TargetInfo, path: str) -> list[Mapping[str, Any]]:
        return _results(await self._request(target, "GET", path))

    @staticmethod
    def _mkey(path: str, name: str) -> str:
        return f"{path}?mkey={quote(name, safe='')}"

    @staticmethod
    def _service(service: str) -> None:
        if service not in SERVICES:
            raise ConnectorError(DEVICE_UNSUPPORTED, "service not offered for FortiWeb")

    @staticmethod
    def _policy_scope(target: TargetInfo) -> ServerPolicyScope:
        try:
            return ServerPolicyScope.model_validate(dict(target.scope))
        except ValueError:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "invalid scope") from None

    @staticmethod
    def _sni_scope(target: TargetInfo) -> SniScope:
        try:
            return SniScope.model_validate(dict(target.scope))
        except ValueError:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "invalid scope") from None

    # --- where the certificate is bound -------------------------------------------------------

    async def _global(self, target: TargetInfo) -> tuple[str, str, str | None]:
        """(GUI certificate, its intermediate group, SHA-256 of what the API presents)."""
        presented: list[str] = []
        body = await self._request(target, "GET", "cmdb/system/global", leaf=presented)
        entries = _results(body)
        if not entries or not _text(entries[0].get("https-certificate")):
            raise ConnectorError(DEVICE_API_ERROR, "https-certificate not reported")
        entry = entries[0]
        return (
            _text(entry.get("https-certificate")),
            _text(entry.get("https-intermediate-certificate")),
            presented[0] if presented else None,
        )

    async def _policy(self, target: TargetInfo) -> Mapping[str, Any]:
        scope = self._policy_scope(target)
        for entry in await self._list(target, "cmdb/server-policy/policy"):
            if entry.get("name") == scope.policy:
                return entry
        raise ConnectorError(DEVICE_INVALID_PARAMS, "server policy not found")

    async def _sni_member(self, target: TargetInfo) -> tuple[str, Mapping[str, Any]]:
        scope = self._sni_scope(target)
        if scope.sni not in _by_name(await self._list(target, "cmdb/system/certificate.sni")):
            raise ConnectorError(DEVICE_INVALID_PARAMS, "SNI configuration not found")
        members = [
            m
            for m in await self._list(
                target, self._mkey("cmdb/system/certificate.sni/members", scope.sni)
            )
            if m.get("domain") == scope.domain
        ]
        if not members:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "domain not found in the SNI configuration")
        if len(members) > 1:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "domain appears more than once")
        return scope.sni, members[0]

    async def _bound(self, target: TargetInfo, service: str) -> tuple[str, str]:
        """(certificate, intermediate group) the service uses now. Refuses what this
        Connector does not handle (W2-b): Let's Encrypt, multiple certificates, no HTTPS."""
        if service == MANAGEMENT:
            certificate, group, _ = await self._global(target)
            return certificate, group
        if service == SERVER_POLICY:
            entry = await self._policy(target)
            if not _enabled(entry.get("ssl")):
                raise ConnectorError(DEVICE_UNSUPPORTED, "the server policy has no HTTPS")
            if _enabled(entry.get("multi-certificate")):
                raise ConnectorError(DEVICE_UNSUPPORTED, "the policy uses multiple certificates")
            if _enabled(entry.get("certificate-type")):
                raise ConnectorError(DEVICE_UNSUPPORTED, "the policy uses Let's Encrypt")
            return _text(entry.get("certificate")), _text(
                entry.get("intermediate-certificate-group")
            )
        _, member = await self._sni_member(target)
        if _enabled(member.get("multi-local-cert")):
            raise ConnectorError(DEVICE_UNSUPPORTED, "the SNI entry uses multiple certificates")
        if _enabled(member.get("certificate-type")):
            raise ConnectorError(DEVICE_UNSUPPORTED, "the SNI entry uses Let's Encrypt")
        return _text(member.get("local-cert")), _text(member.get("inter-group"))

    async def _set(self, target: TargetInfo, service: str, certificate: str, group: str) -> None:
        if service == MANAGEMENT:
            path = "cmdb/system/global"
            data = {"https-certificate": certificate, "https-intermediate-certificate": group}
        elif service == SERVER_POLICY:
            path = self._mkey("cmdb/server-policy/policy", self._policy_scope(target).policy)
            data = {"certificate": certificate, "intermediate-certificate-group": group}
        else:
            sni, member = await self._sni_member(target)
            member_id = member.get("id")
            if not isinstance(member_id, str | int) or not str(member_id).isdigit():
                raise ConnectorError(DEVICE_API_ERROR, "SNI entry id not reported")
            path = (
                self._mkey("cmdb/system/certificate.sni/members", sni)
                + f"&sub_mkey={quote(str(member_id), safe='')}"
            )
            data = {"local-cert": certificate, "inter-group": group}
        # The answer may be lost (the GUI switching certificates); reading again tells.
        with contextlib.suppress(_LostResponse):
            if service == MANAGEMENT:
                await self._put_gui(target, path, data)
            else:
                await self._call(target, "PUT", path, body={"data": data})
        try:
            now = (
                await self._after_gui_restart(target)
                if service == MANAGEMENT
                else await self._bound(target, service)
            )
        except ConnectorError as error:
            if service == MANAGEMENT and error.code == DEVICE_TRUST_FAILED:
                # The GUI now presents a certificate the job does not pin: the setting
                # changed, to something the agent's TLS check will tell.
                return
            raise
        if now != (certificate, group):
            raise ConnectorError(DEVICE_API_ERROR, "the device did not take the certificate")

    async def _put_gui(self, target: TargetInfo, path: str, data: Mapping[str, str]) -> None:
        """The GUI setting change. A connection that cannot be opened sent nothing: the HTTPS
        service may still be restarting after an earlier change (a rollback right after a
        failed bind), so try again until ``gui_wait``."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._gui_wait
        while True:
            try:
                await self._call(target, "PUT", path, body={"data": data})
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
                now = await self._bound(target, MANAGEMENT)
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

    async def _infos(self, target: TargetInfo, service: str) -> dict[str, Mapping[str, Any]]:
        """What the device tells about each certificate (serial, issuer, subject, PEM on 8.0.8);
        nothing for the GUI store."""
        if service == MANAGEMENT:
            return {}
        return _by_name(await self._list(target, "system/certificate.local"))

    async def _group_members(self, target: TargetInfo, store: _Store, group: str) -> list[str]:
        path = self._mkey(f"{store.groups}/members", group)
        return [_text(m.get("name")) for m in await self._list(target, path)]

    async def _intermediates(
        self, target: TargetInfo, service: str, chain: Sequence[x509.Certificate]
    ) -> list[str]:
        """The store's names of ``chain``. In the policy store an intermediate already there
        (imported by hand, say) is found by serial number, issuer and subject; otherwise each
        is ``crx-ca-<SHA-256>``, added when missing (W2-c). The GUI store uploads each."""
        store = _store(service)
        if not store.json_import:
            return await self._upload_intermediates(target, store, chain)
        present = _by_name(await self._list(target, store.cas))
        infos = (
            list(_by_name(await self._list(target, _POLICY_CA_INFOS)).items())
            if store is _POLICY_STORE
            else []
        )
        names: list[str] = []
        for cert in chain:
            known = next((n for n, e in infos if _holds(e, cert)), None)
            if known is not None:
                names.append(known)
                continue
            name = _ca_name(cert)
            if name not in present:
                await self._request(
                    target,
                    "POST",
                    store.ca_import,
                    body={"name": name, "certificate": _pem(cert)},
                )
            names.append(name)
        if not set(names) <= set(_by_name(await self._list(target, store.cas))):
            raise ConnectorError(DEVICE_API_ERROR, "imported intermediate not found")
        return names

    async def _upload_intermediates(
        self, target: TargetInfo, store: _Store, chain: Sequence[x509.Certificate]
    ) -> list[str]:
        """The GUI store's upload, one intermediate at a time: FortiWeb names each itself
        (``Inter_Cert_<n>``), so the one name that was not there before is the new one. Should a
        later one fail, those already added are deleted again (they are not in a group yet)."""
        names: list[str] = []
        try:
            for cert in chain:
                before = set(_by_name(await self._list(target, store.cas)))
                await self._request(
                    target,
                    "POST",
                    store.ca_import,
                    form={"type": "localPC"},
                    files={
                        "uploadedFile": (
                            f"{_ca_name(cert)}.crt",
                            _pem(cert).encode("ascii"),
                            "application/x-x509-ca-cert",
                        )
                    },
                )
                added = set(_by_name(await self._list(target, store.cas))) - before
                if len(added) != 1:
                    raise ConnectorError(DEVICE_API_ERROR, "imported intermediate not found")
                names.append(added.pop())
        except ConnectorError:
            await self._discard(target, store.cas, names)
            raise
        return names

    async def _discard(self, target: TargetInfo, path: str, names: Sequence[str]) -> None:
        """Best effort: delete objects this job has just added, after a later step failed."""
        for name in names:
            with contextlib.suppress(ConnectorError):
                await self._request(target, "DELETE", self._mkey(path, name))

    async def _ensure_group(
        self, target: TargetInfo, store: _Store, group: str, members: Sequence[str]
    ) -> None:
        """The intermediate group ``group`` holds ``members`` (W2-c). An existing group of that
        name is only completed, never emptied: it is reused with its marked certificate."""
        if group not in _by_name(await self._list(target, store.groups)):
            await self._request(target, "POST", store.groups, body={"data": {"name": group}})
        present = set(await self._group_members(target, store, group))
        for member in members:
            if member not in present:
                await self._request(
                    target,
                    "POST",
                    self._mkey(f"{store.groups}/members", group),
                    body={"data": {"name": member}},
                )
        if not set(members) <= set(await self._group_members(target, store, group)):
            raise ConnectorError(DEVICE_API_ERROR, "intermediate group not complete")

    async def _import(
        self, target: TargetInfo, service: str, name: str, material: CertMaterial
    ) -> None:
        # One-time password for this import only; never stored or logged.
        password = secrets.token_urlsafe(24)
        store = _store(service)
        if not store.json_import:
            # The GUI's upload: a PFX, named after its file.
            form = {"type": "PKCS12Certificate", "password": password}
            pfx = _pfx(material, name, password.encode("ascii"))
            del password
            try:
                await self._request(
                    target,
                    "POST",
                    store.local_import,
                    form=form,
                    files={"certificateWithKeyFile": (f"{name}.pfx", pfx, "application/x-pkcs12")},
                )
            finally:
                form.clear()
                del pfx
            return
        fields: dict[str, Any] = {
            "name": name,
            "certificate": material.leaf_pem,
            "private-key": _encrypted_key(material, password.encode("ascii")),
            "password": password,
        }
        del password
        try:
            await self._request(target, "POST", store.local_import, body=fields)
        finally:
            fields.clear()

    # --- the interface ------------------------------------------------------------------------

    async def services(self, target: TargetInfo) -> list[str]:
        return list(SERVICES)

    async def _ha_guard(self, target: TargetInfo) -> None:
        """Refuse an HA secondary (HA guard, 2026-12-17): only the primary takes configuration
        changes and syncs them, certificates included, to the other members. FortiWeb reports
        ``cfg_sync_state`` ``Secondary`` on a secondary. A FortiWeb without the status (404)
        is taken as a standalone unit."""
        try:
            body = await self._request(self._in_root(target), "GET", "system/status.hastatus")
        except ConnectorError as error:
            if error.code == DEVICE_UNSUPPORTED:
                return
            raise
        if _secondary(body):
            raise ConnectorError(
                DEVICE_REJECTED,
                "this FortiWeb is an HA secondary: set the target to the primary's management"
                " address",
            )

    async def read_binding(self, target: TargetInfo, service: str) -> DeviceBinding:
        self._service(service)
        # Every job (push, remove, cleanup) reads the binding before it writes anything.
        await self._ha_guard(target)
        details = {}
        if service == MANAGEMENT:
            certificate, group, fingerprint = await self._global(target)
            # What the API presents is the GUI certificate. R-d: when it is the factory one,
            # report it, so the cleanup after a removal can trust it.
            if certificate == FACTORY_CERT and fingerprint is not None:
                details[DEFAULT_FINGERPRINT_DETAIL] = fingerprint
        else:
            certificate, group = await self._bound(target, service)
            info = (await self._infos(target, service)).get(certificate) if certificate else None
            fingerprint = None if info is None else _fingerprint_pem(info.get("certificate"))
            serial = None if info is None else _serial(info.get("serialNumber"))
            if fingerprint is None and serial is not None:
                # 7.6.11 returns no PEM: the serial number is all it tells (M5 WP-4t, T-14).
                details[SERIAL_DETAIL] = f"{serial:x}"
            if service == SNI:
                # A domain new to the entry is served with the policy's certificate until now.
                details[SERVES_DETAIL] = SERVES_ELSEWHERE
        details[GROUP_DETAIL] = group
        return DeviceBinding(
            service=service,
            object_name=certificate or None,
            fingerprint=fingerprint,
            details=details,
        )

    async def upload(
        self, target: TargetInfo, service: str, material: CertMaterial
    ) -> UploadedObject:
        self._service(service)
        # The scope must exist and be one this Connector handles before anything is written.
        await self._bound(target, service)
        leaf = _load(material.leaf_pem)
        if leaf is None or _fingerprint(leaf) != material.fingerprint:
            raise ConnectorError(DEVICE_API_ERROR, "certificate material is not consistent")
        name = object_name(material)
        if not _NAME_RE.fullmatch(name):
            raise ConnectorError(DEVICE_REJECTED, "certificate name not accepted by FortiWeb")
        store = _store(service)
        config = _by_name(await self._list(target, store.local)).get(name)
        if config is not None:
            # W2-e: reuse only our own object holding this very certificate (where the device
            # tells; the GUI store does not, and the agent's TLS check decides).
            info = (await self._infos(target, service)).get(name)
            if _text(config.get("comment")) != MARKER or (
                service != MANAGEMENT and (info is None or not _holds(info, leaf))
            ):
                raise ConnectorError(DEVICE_REJECTED, "an object with this name already exists")
        chain = [
            c
            for pem in material.chain_pem
            if (c := _load(pem)) is not None and not _is_self_signed(c)
        ]
        reused: list[str] = []
        # A reused object keeps the group it was uploaded with (named before or after WP-2d).
        own_group = (
            _own_group(_by_name(await self._list(target, store.groups)), name)
            if config is not None and chain
            else None
        )
        # The GUI store cannot tell an intermediate's content: our object's group already holds
        # the ones uploaded with it.
        if own_group is not None and not store.json_import:
            reused = await self._group_members(target, store, own_group)
        intermediates = reused or await self._intermediates(target, service, chain)
        # GUI-store intermediates just uploaded belong to this object only: dropped again when a
        # later step fails (one a group already holds is refused by the device, and stays).
        fresh = [] if store.json_import or reused else intermediates
        try:
            if config is None:
                await self._import(target, service, name, material)
                if name not in _by_name(await self._list(target, store.local)):
                    raise ConnectorError(DEVICE_API_ERROR, "imported certificate not found")
                info = (await self._infos(target, service)).get(name)
                if service != MANAGEMENT and (info is None or not _holds(info, leaf)):
                    raise ConnectorError(DEVICE_API_ERROR, "the device reports another certificate")
                await self._request(
                    target,
                    "PUT",
                    self._mkey(store.local, name),
                    body={"data": {"comment": MARKER}},
                )
            group = ""
            if intermediates:
                group = own_group or group_name(name)
                await self._ensure_group(target, store, group, intermediates)
        except ConnectorError:
            await self._discard(target, store.cas, fresh)
            raise
        return UploadedObject(object_name=name, details={GROUP_DETAIL: group})

    async def bind(self, target: TargetInfo, service: str, obj: UploadedObject) -> None:
        self._service(service)
        await self._set(target, service, obj.object_name, obj.details.get(GROUP_DETAIL, ""))

    async def commit(self, target: TargetInfo) -> None:
        return None

    async def rollback(self, target: TargetInfo, service: str, previous: DeviceBinding) -> None:
        self._service(service)
        if not previous.object_name:
            raise ConnectorError(DEVICE_UNSUPPORTED, "previous certificate unknown")
        await self._set(
            target, service, previous.object_name, previous.details.get(GROUP_DETAIL, "")
        )

    async def cleanup(
        self, target: TargetInfo, service: str, keep: Sequence[DeviceBinding]
    ) -> list[str]:
        self._service(service)
        store = _store(service)
        kept = {k.object_name for k in keep if k.object_name}
        try:
            kept.add((await self._bound(target, service))[0])
        except ConnectorError as error:
            # The policy or SNI entry is gone (M5 WP-2b removal): it uses nothing; whatever
            # else uses a certificate still shows in its references. (Since M5 WP-3c a removal
            # keeps the objects of the target's other bindings, so ``keep`` is not empty then;
            # a delayed cleanup reads the binding back first and never gets here without it.)
            if error.code != DEVICE_INVALID_PARAMS:
                raise
        groups = _by_name(await self._list(target, store.groups))
        deleted: list[str] = []
        for name, entry in _by_name(await self._list(target, store.local)).items():
            if name in kept or _text(entry.get("comment")) != MARKER or not _unreferenced(entry):
                # Not ours, kept, or still used by some policy, SNI entry or setting.
                continue
            try:
                await self._request(target, "DELETE", self._mkey(store.local, name))
            except ConnectorError as error:
                if error.code == DEVICE_REJECTED:
                    continue
                raise
            deleted.append(name)
            own = _own_group(groups, name)
            group = None if own is None else groups[own]
            if own is not None and group is not None and _unreferenced(group):
                # GUI store: its members were uploaded for this object only (no dedupe there).
                members = [] if store.json_import else await self._group_members(target, store, own)
                try:
                    await self._request(target, "DELETE", self._mkey(store.groups, own))
                except ConnectorError as error:
                    if error.code != DEVICE_REJECTED:
                        raise
                    continue
                if members:
                    await self._drop_orphans(target, store, members)
        return deleted

    async def _drop_orphans(
        self, target: TargetInfo, store: _Store, members: Sequence[str]
    ) -> None:
        """Delete the GUI-store intermediates of a group just deleted that nothing else uses
        (``q_ref`` 0 where the device tells; one still in use is refused and stays)."""
        cas = _by_name(await self._list(target, store.cas))
        for member in members:
            entry = cas.get(member)
            if entry is None or (_count(entry.get("q_ref")) or 0) > 0:
                continue
            try:
                await self._request(target, "DELETE", self._mkey(store.cas, member))
            except ConnectorError as error:
                if error.code != DEVICE_REJECTED:
                    raise

    # --- what the device offers (M5 WP-2b, W2b-a) ----------------------------------------------

    async def inventory(self, target: TargetInfo) -> DeviceInventory:
        """The server policies, the SNI entries (with the policies using each SNI
        configuration) and the policy store's certificates with their references. Read-only;
        refused on an HA secondary like every job.

        ADOMs (WP-2i): ``root``, then each ADOM of the target's ``adoms`` parameter, logged in
        to that ADOM; its options carry ``adom`` in their scope and the names in ``used_by``
        are prefixed with it. The certificates of every ADOM's store are merged by name (one
        store, if the device keeps them globally); the first answer gives the references.
        With ``root`` only, the requests are the ones of WP-2b. A removal reads for a binding
        (its scope set): that binding's ADOM is read too when the list leaves it out, so what
        uses the certificate there is seen (A-5)."""
        await self._ha_guard(target)
        truncated = False
        cert_users: dict[str, list[str]] = {}
        policies: list[ScopeOption] = []
        snis: list[ScopeOption] = []
        store: dict[str, Mapping[str, Any]] = {}
        adoms = target_adoms(target.params)
        if (own := self._adom(target)) not in adoms:
            adoms.append(own)

        for adom in adoms:
            here = self._in_adom(target, adom)
            prefix = "" if adom == ROOT_ADOM else f"{adom}: "
            where: dict[str, ParamValue] = {} if adom == ROOT_ADOM else {"adom": adom}
            sni_users: dict[str, list[str]] = {}

            for entry in await self._list(here, "cmdb/server-policy/policy"):
                name = _text(entry.get("name"))
                if not _OBJECT_RE.fullmatch(name):
                    continue
                certificate = _text(entry.get("certificate"))
                sni = _text(entry.get("sni-certificate")) if _enabled(entry.get("sni")) else ""
                if sni:
                    sni_users.setdefault(sni, []).append(f"{prefix}{name}")
                if certificate:
                    cert_users.setdefault(certificate, []).append(f"{prefix}{name}")
                if len(policies) >= INVENTORY_MAX:
                    truncated = True
                    continue
                details = {"certificate": certificate[:DETAIL_VALUE_MAX]} if certificate else {}
                if sni:
                    details["sni"] = sni[:DETAIL_VALUE_MAX]
                policies.append(
                    ScopeOption(
                        scope={"policy": name, **where},
                        details=details,
                        unsupported=_policy_unsupported(entry),
                    )
                )

            for sni_entry in await self._list(here, "cmdb/system/certificate.sni"):
                sni = _text(sni_entry.get("name"))
                if not _OBJECT_RE.fullmatch(sni):
                    continue
                if len(snis) >= INVENTORY_MAX:
                    truncated = True
                    break
                members = await self._list(
                    here, self._mkey("cmdb/system/certificate.sni/members", sni)
                )
                domains = Counter(_text(m.get("domain")) for m in members)
                for member in members:
                    domain = _text(member.get("domain"))
                    if not _DOMAIN_RE.fullmatch(domain):
                        continue
                    certificate = _text(member.get("local-cert"))
                    if certificate:
                        cert_users.setdefault(certificate, []).append(f"{prefix}{sni} / {domain}")
                    if len(snis) >= INVENTORY_MAX:
                        truncated = True
                        continue
                    snis.append(
                        ScopeOption(
                            scope={"sni": sni, "domain": domain, **where},
                            details={"certificate": certificate[:DETAIL_VALUE_MAX]}
                            if certificate
                            else {},
                            used_by=_names(sni_users.get(sni, [])),
                            unsupported="duplicate_domain"
                            if domains[domain] > 1
                            else _sni_unsupported(member),
                        )
                    )

            for name, entry in _by_name(await self._list(here, _POLICY_STORE.local)).items():
                store.setdefault(name, entry)

        objects: list[InventoryObject] = []
        for name, entry in store.items():
            if len(objects) >= INVENTORY_MAX:
                truncated = True
                break
            objects.append(
                InventoryObject(
                    name=name,
                    managed=_text(entry.get("comment")) == MARKER,
                    references=_count(entry.get("q_ref")),
                    used_by=_names(cert_users.get(name, [])),
                )
            )
        return DeviceInventory(
            scopes={SERVER_POLICY: policies, SNI: snis}, objects=objects, truncated=truncated
        )
