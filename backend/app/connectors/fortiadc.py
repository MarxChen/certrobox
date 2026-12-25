"""FortiADC Connector (M5 WP-4, approved with AUTH-WP-4 on 2026-12-25).

Services: ``management`` (the certificate of the administrative GUI, which the REST API also
presents) and ``cert_group`` (one member of a local certificate group, scope ``group`` +
``member``, optional ``vdom``; F-2). A business certificate reaches the clients as virtual
server -> client SSL profile -> local certificate group -> member: only the member changes, so
one push takes effect on every virtual server whose profile uses the group.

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
- a name in use is refused (-15), an object in use is not deleted (-23).

**Not verified on a device**: changing ``https-server-cert`` (from the documentation), virtual
domains (``?vdom=<name>``, ``global`` for the GUI's certificate; F-5), an HA cluster (F-8) and
the virtual server's field that names its client SSL profile (the lab has no virtual server
yet; it is found by its value).

Objects on the device: the certificate ``<short name>-<yyyymmdd>`` with the marker in
``comments`` (F-9); the intermediates ``crx-ca-<SHA-256>``; and the chain's group
``crx-<SHA-256 of the chain>_chaincagrp``, shared by the certificates of that chain (names
stay within 35 characters, the only limit documented). An existing object is used again only
when it is ours and holds the same certificate, and is never overwritten.

- ``bind``: the member, or the GUI setting, gets the certificate and the group together, then is
  read again. The GUI may restart its HTTPS service: as for FortiWeb, the setting is read until
  it answers steadily.
- ``commit``: nothing (FortiADC applies configuration at once).
- ``rollback``: the previous certificate and group are still on the device: bind them again.
  Taking the GUI certificate off is a rollback to ``Factory`` (F-7).
- ``cleanup``: deletes marked certificates that nothing uses, then our groups and intermediates
  that nothing uses any more.
- ``inventory`` (F-6): the group members with the virtual servers that use each group, and the
  certificates with what uses them; GET only.
"""

import asyncio
import base64
import contextlib
import hashlib
import json
import re
import secrets
from collections.abc import Mapping, Sequence
from typing import Any, ClassVar

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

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
SERVICES = (MANAGEMENT, CERT_GROUP)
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
# The longest certificate name FortiADC accepts (handbook; confirmed by the probe).
NAME_MAX = 35
CA_PREFIX = "crx-ca-"
GROUP_PREFIX = "crx-"
GROUP_SUFFIX = "_chaincagrp"
# ``DeviceBinding.details`` key: the intermediate CA group bound with the certificate (F-10).
GROUP_DETAIL = "intermediate_group"
ROOT_VDOM = "root"
# The view of the objects every VDOM sees, where the GUI's certificate must be.
GLOBAL = "global"
DETAIL_VALUE_MAX = 64
USED_BY_NAME_MAX = 130
PROFILES_MAX = 200
# How ``used_by`` names the GUI setting: its label in the GUI.
GUI_SETTING = "HTTPS Server Cert"
# Why a scope option would be refused (``ScopeOption.unsupported``).
UNSUPPORTED_BUILT_IN = "built_in"
UNSUPPORTED_MULTIPLE = "multiple_certificates"
UNSUPPORTED_OCSP = "ocsp_stapling"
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
_VIRTUAL_SERVER = "load_balance_virtual_server"

# FortiADC's answers in ``payload`` (``GET platform/errMsg``, 7.6.8 and 8.0.4).
_REFUSED = {
    -15: "an object with this name already exists",
    -23: "the object is in use",
    -37: "permission denied",
}
# ``local_state`` of a unit whose configuration can be changed; anything else is refused.
_WRITABLE_HA_STATES = frozenset({"standalone", "primary", "master"})

# The token goes into an HTTP header: printable, no spaces. FortiADC documents no format.
_TOKEN_RE = re.compile(r"^[!-~]{8,512}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,34}$")
_OBJECT_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9 _.()-]{0,62}$")
_VDOM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$")
_OUR_GROUP_RE = re.compile(rf"^{GROUP_PREFIX}[0-9a-f]{{16}}{GROUP_SUFFIX}$")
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
    """Which member (its number) of which local certificate group (F-2), in which VDOM (F-5).
    An empty VDOM means ``root``, so one place never has two bindings."""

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
        value = value.strip() or ROOT_VDOM
        if not _VDOM_RE.fullmatch(value) or value == GLOBAL:
            raise ValueError("invalid VDOM name")
        return value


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
    # has no factory certificate, so its certificate is deleted only when nothing uses it.
    factory_objects={MANAGEMENT: FACTORY_CERT},
    scopes={CERT_GROUP: CertGroupScope},
    inventory=True,
    remove_when_unused=(CERT_GROUP,),
)


# --- names and certificates -------------------------------------------------------------------


def object_name(material: CertMaterial) -> str:
    """``CertMaterial.object_name()`` within ``NAME_MAX``: the short name is cut, the
    ``-<yyyymmdd>`` suffix kept."""
    suffix = f"-{material.not_after:%Y%m%d}"
    short = material.short_name[: NAME_MAX - len(suffix)].rstrip("-._") or "cert"
    return short + suffix


def ca_name(cert: x509.Certificate) -> str:
    return CA_PREFIX + _sha256(cert)[: NAME_MAX - len(CA_PREFIX)]


def group_name(chain: Sequence[x509.Certificate]) -> str:
    """The intermediate CA group of a chain. Named after the chain's content, so certificates
    of one chain share it and one name never stands for two chains."""
    digest = hashlib.sha256("".join(_sha256(c) for c in chain).encode("ascii")).hexdigest()
    return f"{GROUP_PREFIX}{digest[:16]}{GROUP_SUFFIX}"


def _load(pem: str) -> x509.Certificate | None:
    try:
        return x509.load_pem_x509_certificate(pem.encode("ascii"))
    except ValueError:
        return None


def _sha256(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex()


def _spki(cert: x509.Certificate) -> str:
    """FortiADC's ``pin-sha256``: Base64 of the SHA-256 of the public key."""
    der = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(der).digest()).decode("ascii")


def _holds(entry: Mapping[str, Any], cert: x509.Certificate) -> bool:
    """The device's entry holds ``cert``: the same serial number, SHA-1 and public key. The
    device reports no SHA-256; SHA-1 only identifies an object here, together with the
    SHA-256 of the key, and the agent's TLS check compares the full SHA-256 after a push."""
    try:
        serial = int(_text(entry.get("sn")).replace(":", ""), 16)
    except ValueError:
        return False
    sha1 = _text(entry.get("fingerprint")).replace(":", "").lower()
    return (
        serial == cert.serial_number
        and sha1 == cert.fingerprint(hashes.SHA1()).hex()  # noqa: S303
        and _text(entry.get("pin-sha256")) == _spki(cert)
    )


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


def _member_details(member: Mapping[str, Any], profiles: Sequence[str]) -> dict[str, str]:
    """What the binding form shows beside a member (WP-4b): the certificate it uses, whether it
    is the group's default one, and the client SSL profiles that use the group."""
    details: dict[str, str] = {}
    if certificate := _text(member.get("local_cert")):
        details["certificate"] = certificate[:DETAIL_VALUE_MAX]
    if _enabled(member.get("default")):
        details["default"] = "enable"
    if profiles:
        details["profile"] = ", ".join(profiles)[:PROFILES_MAX]
    return details


def _names(values: Sequence[str]) -> tuple[str, ...]:
    unique = list(dict.fromkeys(v[:USED_BY_NAME_MAX] for v in values))
    return tuple(unique[:USED_BY_MAX])


def _leaf(response: httpx.Response) -> str | None:
    """SHA-256 of the certificate the server presented on this response's connection."""
    stream = response.extensions.get("network_stream")
    sslobj = stream.get_extra_info("ssl_object") if stream is not None else None
    der = sslobj.getpeercert(binary_form=True) if sslobj is not None else None
    return hashlib.sha256(der).hexdigest() if der else None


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
    ) -> Any:
        """One API call; returns ``payload`` (and appends the presented certificate's SHA-256
        to ``leaf`` when given). ``vdom``: the view, ``None`` without virtual domains. Errors
        never carry response text. Raises ``_LostResponse`` when the request went out but no
        answer came back."""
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
        return self._payload(response, method, path)

    @staticmethod
    def _payload(response: httpx.Response, method: str, path: str) -> Any:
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
    def _scope(target: TargetInfo) -> CertGroupScope:
        try:
            return CertGroupScope.model_validate(dict(target.scope))
        except ValueError:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "invalid scope") from None

    async def _settings(
        self, target: TargetInfo, leaf: list[str] | None = None
    ) -> Mapping[str, Any]:
        payload = await self._request(target, "GET", _GLOBAL_SETTINGS, leaf=leaf)
        if not isinstance(payload, Mapping) or not _text(payload.get("https-server-cert")):
            raise ConnectorError(DEVICE_API_ERROR, "https-server-cert not reported")
        return payload

    def _view(self, target: TargetInfo, service: str, settings: Mapping[str, Any]) -> str | None:
        """The ``vdom=`` of the service's calls (F-5): none while virtual domains are off (as
        probed in the lab), else the scope's VDOM, or ``global`` for the GUI's certificate."""
        enabled = _enabled(settings.get("vdom-admin"))
        if service == MANAGEMENT:
            return GLOBAL if enabled else None
        vdom = self._scope(target).vdom
        if enabled:
            return vdom
        if vdom != ROOT_VDOM:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "virtual domains are not enabled")
        return None

    async def _member(
        self, target: TargetInfo, vdom: str | None
    ) -> tuple[CertGroupScope, Mapping[str, Any]]:
        """The member the scope names, if this Connector may change it."""
        scope = self._scope(target)
        group = _by_key(await self._list(target, _LOCAL_GROUP, vdom)).get(scope.group)
        if group is None:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "certificate group not found")
        members = _by_key(await self._members(target, _LOCAL_GROUP, vdom, scope.group))
        member = members.get(str(scope.member))
        if member is None:
            raise ConnectorError(DEVICE_INVALID_PARAMS, "group member not found")
        reason = _member_unsupported(group, member)
        if reason is not None:
            raise ConnectorError(DEVICE_UNSUPPORTED, _UNSUPPORTED_DETAIL[reason])
        return scope, member

    async def _bound(self, target: TargetInfo, service: str, vdom: str | None) -> tuple[str, str]:
        """(certificate, intermediate CA group) the service uses now."""
        if service == MANAGEMENT:
            settings = await self._settings(target)
            return (
                _text(settings.get("https-server-cert")),
                _text(settings.get("default-intermediate-ca-group")),
            )
        _, member = await self._member(target, vdom)
        return _text(member.get("local_cert")), _text(member.get("intermediate_cag"))

    async def _set(self, target: TargetInfo, service: str, certificate: str, group: str) -> None:
        if service == MANAGEMENT:
            await self._set_gui(target, certificate, group)
            return
        vdom = self._view(target, service, await self._settings(target))
        scope, _ = await self._member(target, vdom)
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

    async def _intermediates(
        self, target: TargetInfo, vdom: str | None, chain: Sequence[x509.Certificate]
    ) -> list[str]:
        """``chain`` on the device as ``crx-ca-<SHA-256>``, each added when missing."""
        present = _by_key(await self._list(target, _CA, vdom))
        names: list[str] = []
        for cert in chain:
            name = ca_name(cert)
            names.append(name)
            entry = present.get(name)
            if entry is None:
                await self._request(
                    target,
                    "POST",
                    _CA_UPLOAD,
                    vdom=vdom or ROOT_VDOM,
                    form={"mkey": name, "passwd": "", "vdom": vdom or ROOT_VDOM},
                    files={"cert": (f"{name}.crt", _pem(cert), "application/octet-stream")},
                )
            elif not _holds(entry, cert):
                raise ConnectorError(DEVICE_REJECTED, "an object with this name already exists")
        after = _by_key(await self._list(target, _CA, vdom))
        for name, cert in zip(names, chain, strict=True):
            if name not in after or not _holds(after[name], cert):
                raise ConnectorError(DEVICE_API_ERROR, "imported intermediate not found")
        return names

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
            "vdom": vdom or ROOT_VDOM,
        }
        key = _encrypted_key(material, password.encode("ascii"))
        del password
        try:
            await self._request(
                target,
                "POST",
                _LOCAL_UPLOAD,
                vdom=vdom or ROOT_VDOM,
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
        else:
            # No SHA-256 from the device: the agent's TLS check tells what is served.
            certificate, group = await self._bound(target, service, vdom)
        details[GROUP_DETAIL] = group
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

    async def upload(
        self, target: TargetInfo, service: str, material: CertMaterial
    ) -> UploadedObject:
        self._service(service)
        vdom = self._view(target, service, await self._settings(target))
        # The scope must exist and be one this Connector handles before anything is written.
        await self._bound(target, service, vdom)
        leaf = _load(material.leaf_pem)
        if leaf is None or _sha256(leaf) != material.fingerprint:
            raise ConnectorError(DEVICE_API_ERROR, "certificate material is not consistent")
        name = object_name(material)
        if not _NAME_RE.fullmatch(name):
            raise ConnectorError(DEVICE_REJECTED, "certificate name not accepted by FortiADC")
        existing = _by_key(await self._list(target, _LOCAL, vdom)).get(name)
        if existing is not None and (
            _text(existing.get("comments")) != MARKER or not _holds(existing, leaf)
        ):
            raise ConnectorError(DEVICE_REJECTED, "an object with this name already exists")
        chain = [
            c
            for pem in material.chain_pem
            if (c := _load(pem)) is not None and not _is_self_signed(c)
        ]
        group = ""
        if chain:
            group = group_name(chain)
            await self._ensure_group(
                target, vdom, group, await self._intermediates(target, vdom, chain)
            )
        if existing is None:
            try:
                await self._import(target, vdom, name, leaf, material)
            except ConnectorError:
                # Without its marker the object would block every later push of this
                # certificate. The name was free before, so what is there now is ours.
                with contextlib.suppress(ConnectorError):
                    await self._delete(target, _LOCAL, vdom, name)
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
        ours = {
            name
            for name, entry in _by_key(await self._list(target, _LOCAL, vdom)).items()
            if _text(entry.get("comments")) == MARKER
        }
        deleted = [n for n in sorted(ours - kept) if await self._delete(target, _LOCAL, vdom, n)]
        # A kept certificate of ours whose group was not recorded: which group it needs for a
        # rollback is unknown, so leave the groups alone.
        unknown = any(k.object_name in ours and GROUP_DETAIL not in k.details for k in keep)
        if deleted and not unknown:
            await self._drop_groups(target, vdom, groups)
        return deleted

    async def _drop_groups(self, target: TargetInfo, vdom: str | None, kept: set[str]) -> None:
        """Delete our intermediate CA groups that are neither kept nor in use (the device
        refuses those), then their intermediates of ours that no other group holds."""
        for group in _by_key(await self._list(target, _CA_GROUP, vdom)):
            if group in kept or not _OUR_GROUP_RE.fullmatch(group):
                continue
            members = await self._members(target, _CA_GROUP, vdom, group)
            if not await self._delete(target, _CA_GROUP, vdom, group):
                continue
            for member in members:
                name = _text(member.get("intmed_ca"))
                if name.startswith(CA_PREFIX):
                    await self._delete(target, _CA, vdom, name)

    # --- what the device offers (F-6) -----------------------------------------------------------

    async def _group_users(
        self, target: TargetInfo, vdom: str | None
    ) -> tuple[dict[str, list[str]], dict[str, list[str]]]:
        """Local certificate group -> the virtual servers whose client SSL profile uses it, and
        -> those profiles (WP-4b S-1)."""
        group_of = {
            name: _text(entry.get("local_certificate_group"))
            for name, entry in _by_key(await self._list(target, _PROFILE, vdom)).items()
        }
        users: dict[str, list[str]] = {}
        through: dict[str, list[str]] = {}
        for name, entry in _by_key(await self._list(target, _VIRTUAL_SERVER, vdom)).items():
            # The field naming the profile is not documented: any *ssl* field holding the name
            # of a client SSL profile.
            profiles = {_text(v) for k, v in entry.items() if "ssl" in k.lower()}
            for profile in sorted(p for p in profiles if group_of.get(p)):
                group = group_of[profile]
                if name not in users.setdefault(group, []):
                    users[group].append(name)
                if profile not in through.setdefault(group, []):
                    through[group].append(profile)
        return users, through

    async def inventory(self, target: TargetInfo) -> DeviceInventory:
        """The members of every local certificate group (with the virtual servers using the
        group) and the certificates with what uses them; in every VDOM when virtual domains are
        enabled, the names in ``used_by`` then prefixed with it. Read-only; refused on a unit
        that is not standalone or the HA primary, like every job. The device tells no
        reference count: what this list cannot see still stops a deletion there (-23)."""
        await self._ha_guard(target)
        settings = await self._settings(target)
        views: list[str | None] = [None]
        if _enabled(settings.get("vdom-admin")):
            names = _by_key(await self._list(target, "system_vdom", None))
            views = [n for n in names if _VDOM_RE.fullmatch(n) and n != GLOBAL]
        truncated = False
        options: list[ScopeOption] = []
        users: dict[str, list[str]] = {_text(settings.get("https-server-cert")): [GUI_SETTING]}
        store: dict[str, Mapping[str, Any]] = {}
        for view in views:
            prefix = "" if view is None else f"{view}: "
            servers, profiles = await self._group_users(target, view)
            for group, entry in _by_key(await self._list(target, _LOCAL_GROUP, view)).items():
                members = await self._members(target, _LOCAL_GROUP, view, group)
                for number, member in _by_key(members).items():
                    certificate = _text(member.get("local_cert"))
                    for used in (certificate, _text(member.get("extra_local_cert"))):
                        if used:
                            users.setdefault(used, []).append(f"{prefix}{group} #{number}")
                    if not _OBJECT_RE.fullmatch(group) or not number.isdigit():
                        continue
                    if len(options) >= INVENTORY_MAX:
                        truncated = True
                        continue
                    options.append(
                        ScopeOption(
                            scope={
                                "group": group,
                                "member": int(number),
                                "vdom": view or ROOT_VDOM,
                            },
                            details=_member_details(member, profiles.get(group, [])),
                            used_by=_names([f"{prefix}{s}" for s in servers.get(group, [])]),
                            unsupported=_member_unsupported(entry, member),
                        )
                    )
            for name, entry in _by_key(await self._list(target, _LOCAL, view)).items():
                store.setdefault(name, entry)
        objects = [
            InventoryObject(
                name=name,
                managed=_text(entry.get("comments")) == MARKER,
                used_by=_names(users.get(name, [])),
            )
            for name, entry in list(store.items())[:INVENTORY_MAX]
        ]
        return DeviceInventory(
            scopes={CERT_GROUP: options},
            objects=objects,
            truncated=truncated or len(store) > INVENTORY_MAX,
        )
