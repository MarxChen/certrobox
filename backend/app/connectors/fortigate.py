"""FortiGate Connector (M4 WP-6, approved with AUTH-WP-6 on 2026-12-09; M5 WP-3, approved with
AUTH-WP-3 on 2026-12-22).

Services. One target is one FortiGate (no HA cluster):

- ``management``: the certificate of the HTTPS administrative access (``config system global``
  / ``admin-server-cert``). A global setting: no scope (W6-c).
- ``sslvpn`` (M5 WP-3, W3-a): ``config vpn ssl settings`` / ``servercert``.
- ``auth`` (W3-a): ``config user setting`` / ``auth-cert``, the HTTPS certificate of firewall
  authentication and the captive portal.

``sslvpn`` and ``auth`` are per VDOM: their scope is ``vdom`` (``root`` when left empty, which
is also what a FortiGate without multiple VDOMs has). For ``root`` the calls are exactly those of
M4 (no ``vdom`` parameter, certificates imported with ``scope=global``); for any other VDOM
every call carries ``?vdom=<name>`` and certificates are imported into that VDOM
(``scope=vdom``, W3-b), so one VDOM's certificates and keys stay out of the others.

REST API (``/api/v2``, ``Authorization: Bearer <token>``; never the ``access_token`` query
parameter, which would put the token in URLs and logs, W6-g). Written from the FortiOS 7.2
documentation, then corrected after the first lab run on FortiOS 7.2.14 (2026-12-10):
``docs/connectors/fortigate.md`` records what the lab runs confirm. The VDOM calls are written
from the documentation only (no lab FortiGate with multiple VDOMs yet, W3-j).

FortiOS 7.2.14 returns the ``ca`` / ``certificate`` fields of ``cmdb/vpn.certificate/ca`` and
``.../local`` empty, so certificates are read with ``GET monitor/system/certificate/download``
(``mkey``, ``type=ca|local``; the PEM, not JSON). The built-in ``self-sign`` cannot be
downloaded (404).

- ``services``: all three. A FortiGate without SSL VPN (FortiOS 7.6.3 dropped it on some
  models) answers 404 for ``vpn.ssl settings``: reading the ``sslvpn`` binding then fails with
  ``device_unsupported`` before anything is written (W3-f). Listing the services does not ask
  the device, so a management push sends the same requests as in M4.
- ``read_binding``: the setting (``GET cmdb/system/global``, ``cmdb/vpn.ssl/settings``,
  ``cmdb/user/setting``), then the bound certificate's PEM from the download call for its
  fingerprint (when the device does not give it, the fingerprint stays unknown and the agent
  relies on its TLS check). For ``management`` it also downloads the factory
  ``Fortinet_GUI_Server`` and reports its fingerprint in ``details``
  (``DEFAULT_FINGERPRINT_DETAIL``): after a removal binds it, the agent trusts that one
  certificate for the cleanup (R-d), so the imported object and its key do not stay behind.
- ``upload`` (W6-a, W6-b, W6-d, W3-b, W3-c):
  1. an object of the same name that carries the marker and holds this very certificate is
     reused (the same certificate bound to two services, M5-Q07 / W2-e); any other object of
     that name is refused, never overwritten;
  2. intermediates: ``POST monitor/vpn-certificate/ca/import``, skipped when the CA store
     already holds the same certificate (the CAs not from the bundle are downloaded and
     compared by fingerprint; importing a duplicate fails with HTTP 500); never deleted
     afterwards;
  3. the certificate and key as PKCS#12 with a random one-time password, built in memory:
     ``POST monitor/vpn-certificate/local/import`` (``type=pkcs12``);
  4. ``PUT cmdb/vpn.certificate/local/{name}`` writes a marker in ``comments``: cleanup only
     ever deletes marked objects.
- ``bind``: ``PUT`` the setting. When the HTTPS daemon switches certificates it may drop the
  connection before answering (W6-e): the setting is read again and the call succeeds only when
  it names the new object.
- ``commit``: nothing (FortiOS applies configuration at once).
- ``rollback``: the previous object is still on the device: set it back. Taking the certificate
  off (WP-7) is a rollback to the factory certificate: ``Fortinet_GUI_Server`` for
  ``management`` (W6-f), ``Fortinet_Factory`` for ``sslvpn`` and ``auth`` (W3-e). An ``auth``
  that named no certificate before is set back to none.
- ``cleanup``: deletes marked local certificates that are neither kept nor bound (W3-h: for
  ``sslvpn`` and ``auth`` also not bound to any of the three services of that VDOM); FortiOS
  refuses to delete a certificate some other setting uses, and that one is skipped.
- ``inventory`` (optional, M5 WP-2b; W3-g): the VDOMs (``GET cmdb/system/vdom``) with the
  certificate each one's SSL VPN and authentication use now, for the binding form.

The management API's certificate is pinned (M4-Q16) through ``app.connectors.pinned_http``:
the token is sent only to a pinned certificate. While a push replaces the management
certificate the job also pins the new one, so the calls after ``bind`` still connect.

Permissions (``docs/connectors/fortigate.md``): a REST API administrator whose profile has
read-write on what the bound services change, global scope (one token serves the management
service and every VDOM, W3-i), trusted hosts limited to the console.
"""

import base64
import hashlib
import json
import re
import secrets
from collections.abc import Mapping, Sequence
from typing import Any, ClassVar
from urllib.parse import parse_qs, quote

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric.types import PrivateKeyTypes
from cryptography.hazmat.primitives.serialization import pkcs12
from pydantic import BaseModel, ConfigDict, SecretStr, field_validator

from app.agent.protocol import DEFAULT_INTERVALS
from app.connectors.base import (
    DEFAULT_FINGERPRINT_DETAIL,
    DEVICE_API_ERROR,
    DEVICE_AUTH_FAILED,
    DEVICE_REJECTED,
    DEVICE_TIMEOUT,
    DEVICE_TRUST_FAILED,
    DEVICE_UNREACHABLE,
    DEVICE_UNSUPPORTED,
    INVENTORY_MAX,
    CertMaterial,
    ConnectorError,
    DeviceBinding,
    DeviceInventory,
    ScopeOption,
    TargetInfo,
    UploadedObject,
)
from app.connectors.devices import DeviceDefinition, NoParams
from app.connectors.pinned_http import PinMismatch, PinnedTransport, url_host

KIND = "fortigate"
MANAGEMENT = "management"
SSLVPN = "sslvpn"
AUTH = "auth"
SERVICES = (MANAGEMENT, SSLVPN, AUTH)
# Kept for M4 callers and tests: the management service.
SERVICE = MANAGEMENT
DEFAULT_PORT = 443
# The factory certificate of HTTPS administrative access (FortiOS 7.2 and later).
FACTORY_CERT = "Fortinet_GUI_Server"
# The factory certificate SSL VPN and authentication use out of the box (W3-e).
FACTORY_SERVICE_CERT = "Fortinet_Factory"
# Written in ``comments`` of every certificate this Connector imports (W6-d).
MARKER = "Managed by CertRoboX"
# FortiOS limits local certificate names to 35 characters.
NAME_MAX = 35
# The VDOM every FortiGate has; the only one without multiple VDOMs.
ROOT_VDOM = "root"
# Shown values in an inventory option are cut to this length.
DETAIL_VALUE_MAX = 64
# Why a VDOM cannot take an ``sslvpn`` binding (``ScopeOption.unsupported``).
SSLVPN_UNAVAILABLE = "sslvpn_unavailable"

# Where each service's certificate is set: the CMDB path and the field.
_SETTINGS: Mapping[str, tuple[str, str]] = {
    MANAGEMENT: ("cmdb/system/global", "admin-server-cert"),
    SSLVPN: ("cmdb/vpn.ssl/settings", "servercert"),
    AUTH: ("cmdb/user/setting", "auth-cert"),
}

_TOKEN_RE = re.compile(r"^[A-Za-z0-9]{16,64}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,34}$")
# FortiOS VDOM names: up to 31 letters, digits, ``_``, ``-`` and ``.``.
_VDOM_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,30}$")


class FortiGateCredential(BaseModel):
    """A REST API administrator's token. It never leaves the vault except into the job."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    api_token: SecretStr

    @field_validator("api_token")
    @classmethod
    def _token_chars(cls, value: SecretStr) -> SecretStr:
        # Goes into an HTTP header: letters and digits only (FortiOS tokens are 30 of them).
        if not _TOKEN_RE.fullmatch(value.get_secret_value()):
            raise ValueError("invalid API token")
        return value


class VdomScope(BaseModel):
    """Which VDOM (W3-a). Empty means ``root``, so one place never has two bindings."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    vdom: str = ROOT_VDOM

    @field_validator("vdom")
    @classmethod
    def _vdom(cls, value: str) -> str:
        value = value.strip() or ROOT_VDOM
        if not _VDOM_RE.fullmatch(value):
            raise ValueError("invalid VDOM name")
        return value


# The HTTPS daemon restarts its workers when the certificate changes: give it a few seconds.
DEFINITION = DeviceDefinition(
    kind=KIND,
    default_port=DEFAULT_PORT,
    services=SERVICES,
    credential=FortiGateCredential,
    params=NoParams,
    postcheck_first_wait=5.0,
    postcheck_intervals=DEFAULT_INTERVALS,
    management_service=MANAGEMENT,
    # The previous object stays on the device and can be bound again.
    rollback_by_reupload=False,
    # WP-7: removing the certificate = ``rollback`` to the factory certificate (W6-f, W3-e).
    factory_objects={
        MANAGEMENT: FACTORY_CERT,
        SSLVPN: FACTORY_SERVICE_CERT,
        AUTH: FACTORY_SERVICE_CERT,
    },
    scopes={SSLVPN: VdomScope, AUTH: VdomScope},
    # W3-g: the VDOMs can be picked from the device.
    inventory=True,
)


def object_name(material: CertMaterial) -> str:
    """``CertMaterial.object_name()`` shortened to FortiOS's 35 characters: the short name is
    cut, the ``-<yyyymmdd>`` suffix kept."""
    suffix = f"-{material.not_after:%Y%m%d}"
    short = material.short_name[: NAME_MAX - len(suffix)].rstrip("-._") or "cert"
    return short + suffix


def _fingerprint_pem(pem: object) -> str | None:
    if not isinstance(pem, str):
        return None
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    except ValueError:
        return None
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _is_self_signed(pem: str) -> bool:
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    except ValueError:
        return False
    return cert.subject == cert.issuer


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _pkcs12(material: CertMaterial, name: str, password: bytes) -> bytes:
    """The leaf and its key, encrypted with ``password`` (PBES2, AES-256, SHA-256)."""
    key: PrivateKeyTypes = serialization.load_der_private_key(material.key.reveal(), None)
    leaf = x509.load_pem_x509_certificate(material.leaf_pem.encode("ascii"))
    encryption = (
        serialization.PrivateFormat.PKCS12.encryption_builder()
        .kdf_rounds(50000)
        .key_cert_algorithm(pkcs12.PBES.PBESv2SHA256AndAES256CBC)
        .hmac_hash(hashes.SHA256())
        .build(password)
    )
    return pkcs12.serialize_key_and_certificates(
        name.encode("ascii"),
        key,  # type: ignore[arg-type]
        leaf,
        None,
        encryption,
    )


def _results(body: Any) -> list[Mapping[str, Any]]:
    results = body.get("results") if isinstance(body, Mapping) else None
    if isinstance(results, Mapping):
        return [results]
    if isinstance(results, list):
        return [r for r in results if isinstance(r, Mapping)]
    raise ConnectorError(DEVICE_API_ERROR, "unexpected response")


def _name(value: Any) -> str | None:
    """A FortiOS reference: a plain string, or ``{"name": ...}`` / ``{"q_origin_key": ...}``."""
    if isinstance(value, Mapping):
        value = value.get("name", value.get("q_origin_key"))
    return value if isinstance(value, str) and value else None


def _vdom_of(path: str) -> str | None:
    """The VDOM a request path names with ``vdom=`` (``_in``), or None."""
    query = path.split("?", 1)[1] if "?" in path else ""
    values = parse_qs(query).get("vdom")
    return values[0] if values else None


def _in(path: str, vdom: str | None) -> str:
    """``path`` in ``vdom`` (``None``: as in M4, the administrator's own VDOM, ``root``)."""
    if vdom is None:
        return path
    return f"{path}{'&' if '?' in path else '?'}vdom={quote(vdom, safe='')}"


class _LostResponse(Exception):
    """The request was sent but the connection dropped before the answer."""


class FortiGateConnector:
    kind: ClassVar[str] = KIND

    def __init__(self, *, connect_timeout: float = 10.0, timeout: float = 30.0) -> None:
        self._timeout = httpx.Timeout(timeout, connect=connect_timeout)

    # --- plumbing -----------------------------------------------------------------------------

    @staticmethod
    def _authorization(target: TargetInfo) -> str:
        try:
            token = json.loads(target.credential.reveal())["api_token"]
        except (ValueError, KeyError, TypeError):
            raise ConnectorError(DEVICE_AUTH_FAILED, "credential is not an API token") from None
        if not isinstance(token, str) or not _TOKEN_RE.fullmatch(token):
            raise ConnectorError(DEVICE_AUTH_FAILED, "credential is not an API token")
        return f"Bearer {token}"

    async def _call(
        self,
        target: TargetInfo,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        missing_ok: bool = False,
        raw: bool = False,
    ) -> Any:
        """One API call; returns the JSON body, or the text when ``raw`` (``None`` for a 404
        when ``missing_ok``). Errors never carry response text. Raises ``_LostResponse`` when
        the request went out but no answer came back."""
        if not target.tls_pins:
            raise ConnectorError(DEVICE_TRUST_FAILED, "no management certificate pinned")
        url = f"https://{url_host(target.host)}:{target.port}/api/v2/{path}"
        transport = PinnedTransport(target.address, target.port, target.tls_pins)
        try:
            async with httpx.AsyncClient(
                transport=transport, timeout=self._timeout, trust_env=False
            ) as client:
                response = await client.request(
                    method,
                    url,
                    json=dict(body) if body is not None else None,
                    headers={"Authorization": self._authorization(target)},
                )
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
        where = f"{method} {path.split('?')[0]}"
        status = response.status_code
        if status == 401:
            raise ConnectorError(DEVICE_AUTH_FAILED, "API token rejected")
        if status == 403:
            # M5 WP-3d (V-3): in another VDOM, a 403 also means the API administrator is not
            # assigned to it (``config system api-user`` → ``set vdom``). The VDOM name is
            # ours (checked before anything is sent), not the device's answer.
            vdom = _vdom_of(path)
            raise ConnectorError(
                DEVICE_REJECTED,
                f"permission denied, source not a trusted host, or the API administrator "
                f"is not assigned to VDOM {vdom}: {where}"
                if vdom
                else f"permission denied or source not a trusted host: {where}",
            )
        if status == 404:
            if missing_ok:
                return None
            raise ConnectorError(DEVICE_UNSUPPORTED, f"not available: {where}")
        if status in (400, 405, 424, 500):
            raise ConnectorError(DEVICE_REJECTED, f"request rejected (HTTP {status}): {where}")
        if status != 200:
            raise ConnectorError(DEVICE_API_ERROR, f"HTTP {status}: {where}")
        if raw:
            return response.text
        try:
            data = response.json()
        except ValueError:
            raise ConnectorError(DEVICE_API_ERROR, "response is not JSON") from None
        if isinstance(data, Mapping) and data.get("status") not in (None, "success"):
            raise ConnectorError(DEVICE_REJECTED, f"request rejected: {where}")
        return data

    async def _request(
        self,
        target: TargetInfo,
        method: str,
        path: str,
        *,
        body: Mapping[str, Any] | None = None,
        missing_ok: bool = False,
        raw: bool = False,
    ) -> Any:
        try:
            return await self._call(target, method, path, body=body, missing_ok=missing_ok, raw=raw)
        except _LostResponse:
            raise ConnectorError(DEVICE_API_ERROR, "connection dropped before the answer") from None

    async def _download_fingerprint(
        self, target: TargetInfo, kind: str, name: str, vdom: str | None = None
    ) -> str | None:
        """SHA-256 of a certificate on the device (``kind`` ``ca`` or ``local``); ``None`` when
        the device does not hand it out (the built-in ``self-sign``) or it is not a PEM."""
        text = await self._request(
            target,
            "GET",
            _in(
                f"monitor/system/certificate/download?mkey={quote(name, safe='')}&type={kind}",
                vdom,
            ),
            missing_ok=True,
            raw=True,
        )
        return None if text is None else _fingerprint_pem(text)

    @staticmethod
    def _service(service: str) -> None:
        if service not in _SETTINGS:
            raise ConnectorError(DEVICE_UNSUPPORTED, f"unknown service {service}")

    @staticmethod
    def _vdom(target: TargetInfo, service: str) -> str | None:
        """The VDOM the service's calls go to: ``None`` for ``management`` (global) and for
        ``root`` (the calls of M4), else the scope's VDOM (checked again: it goes into URLs)."""
        if service == MANAGEMENT:
            return None
        value = target.scope.get("vdom", ROOT_VDOM)
        vdom = value.strip() if isinstance(value, str) else ""
        vdom = vdom or ROOT_VDOM
        if not _VDOM_RE.fullmatch(vdom):
            raise ConnectorError(DEVICE_REJECTED, "invalid VDOM name")
        return None if vdom == ROOT_VDOM else vdom

    @staticmethod
    def _local(name: str, vdom: str | None = None) -> str:
        return _in(f"cmdb/vpn.certificate/local/{quote(name, safe='')}", vdom)

    async def _bound(self, target: TargetInfo, service: str, vdom: str | None) -> str | None:
        """The object the service uses now (``None``: none set). A FortiGate without SSL VPN
        answers 404 for its settings: ``device_unsupported`` (W3-f)."""
        path, field = _SETTINGS[service]
        results = _results(await self._request(target, "GET", _in(path, vdom)))
        name = _name(results[0].get(field)) if results else None
        if name is None and service == MANAGEMENT:
            raise ConnectorError(DEVICE_API_ERROR, "admin-server-cert not reported")
        return name

    async def _admin_cert(self, target: TargetInfo) -> str:
        name = await self._bound(target, MANAGEMENT, None)
        if name is None:  # _bound already refuses a management setting without one
            raise ConnectorError(DEVICE_API_ERROR, "admin-server-cert not reported")
        return name

    async def _local_entry(
        self, target: TargetInfo, name: str, vdom: str | None = None
    ) -> Mapping[str, Any] | None:
        body = await self._request(target, "GET", self._local(name, vdom), missing_ok=True)
        if body is None:
            return None
        results = _results(body)
        return results[0] if results else None

    async def _set(self, target: TargetInfo, service: str, vdom: str | None, name: str) -> None:
        """Bind ``name`` (``""``: none); when the answer is lost (the HTTPS daemon switching
        certificates), read the setting again (W6-e)."""
        path, field = _SETTINGS[service]
        try:
            await self._call(target, "PUT", _in(path, vdom), body={field: name})
            return
        except _LostResponse:
            pass
        try:
            current = await self._bound(target, service, vdom)
        except ConnectorError as error:
            if error.code == DEVICE_TRUST_FAILED and service == MANAGEMENT:
                # The device now presents a certificate the job does not pin: the setting
                # changed, to something the agent's TLS check will tell.
                return
            raise ConnectorError(
                DEVICE_API_ERROR, "connection dropped; the setting could not be read again"
            ) from None
        if (current or "") != name:
            raise ConnectorError(DEVICE_API_ERROR, "connection dropped; the setting is unchanged")

    async def _import_cas(
        self, target: TargetInfo, chain: Sequence[str], vdom: str | None = None
    ) -> None:
        wanted = [pem for pem in chain if not _is_self_signed(pem)]
        if not wanted:
            return
        missing = {fp for pem in wanted if (fp := _fingerprint_pem(pem)) is not None}
        listed = await self._request(target, "GET", _in("cmdb/vpn.certificate/ca", vdom))
        for entry in _results(listed):
            if not missing:
                break
            name = _name(entry.get("name"))
            if name is None or entry.get("source") == "bundle":
                # The bundle holds public roots; intermediates are never in it.
                continue
            # FortiOS 7.2.14 leaves ``ca`` empty in the list: download the certificate.
            fp = _fingerprint_pem(entry.get("ca")) or await self._download_fingerprint(
                target, "ca", name, vdom
            )
            missing.discard(fp or "")
        for pem in wanted:
            if _fingerprint_pem(pem) not in missing:
                continue
            await self._request(
                target,
                "POST",
                _in("monitor/vpn-certificate/ca/import", vdom),
                body={
                    "import_method": "file",
                    "scope": "global" if vdom is None else "vdom",
                    "file_content": _b64(pem.encode("ascii")),
                },
            )

    # --- the interface ------------------------------------------------------------------------

    async def services(self, target: TargetInfo) -> list[str]:
        # Not asked from the device (W3-f): see ``_bound`` for a FortiGate without SSL VPN.
        return list(SERVICES)

    async def read_binding(self, target: TargetInfo, service: str) -> DeviceBinding:
        self._service(service)
        vdom = self._vdom(target, service)
        name = await self._bound(target, service, vdom)
        fingerprint = (
            None if name is None else await self._download_fingerprint(target, "local", name, vdom)
        )
        details: dict[str, str] = {}
        if service == MANAGEMENT:
            # R-d: the factory certificate a removal binds, read over this pinned connection.
            factory = (
                fingerprint
                if name == FACTORY_CERT
                else await self._download_fingerprint(target, "local", FACTORY_CERT)
            )
            if factory is not None:
                details[DEFAULT_FINGERPRINT_DETAIL] = factory
        return DeviceBinding(
            service=service, object_name=name, fingerprint=fingerprint, details=details
        )

    async def upload(
        self, target: TargetInfo, service: str, material: CertMaterial
    ) -> UploadedObject:
        self._service(service)
        vdom = self._vdom(target, service)
        name = object_name(material)
        if not _NAME_RE.fullmatch(name):
            raise ConnectorError(DEVICE_REJECTED, "certificate name not accepted by FortiOS")
        existing = await self._local_entry(target, name, vdom)
        if existing is not None:
            # W3-c (M5-Q07, as W2-e): our own object holding this very certificate, already
            # imported for another service, is used again; anything else is never overwritten.
            if existing.get("comments") == MARKER and (
                await self._download_fingerprint(target, "local", name, vdom)
                == material.fingerprint
            ):
                return UploadedObject(object_name=name)
            raise ConnectorError(DEVICE_REJECTED, "an object with this name already exists")
        await self._import_cas(target, material.chain_pem, vdom)
        # One-time password for this import only; never stored or logged.
        password = secrets.token_urlsafe(24)
        bundle = _pkcs12(material, name, password.encode("ascii"))
        await self._request(
            target,
            "POST",
            _in("monitor/vpn-certificate/local/import", vdom),
            body={
                "type": "pkcs12",
                "certname": name,
                "password": password,
                "file_content": _b64(bundle),
                "scope": "global" if vdom is None else "vdom",
            },
        )
        if await self._local_entry(target, name, vdom) is None:
            raise ConnectorError(DEVICE_API_ERROR, "imported certificate not found")
        written = await self._download_fingerprint(target, "local", name, vdom)
        if written is not None and written != material.fingerprint:
            raise ConnectorError(DEVICE_API_ERROR, "the device reports another certificate")
        await self._request(target, "PUT", self._local(name, vdom), body={"comments": MARKER})
        return UploadedObject(object_name=name)

    async def bind(self, target: TargetInfo, service: str, obj: UploadedObject) -> None:
        self._service(service)
        await self._set(target, service, self._vdom(target, service), obj.object_name)

    async def commit(self, target: TargetInfo) -> None:
        return None

    async def rollback(self, target: TargetInfo, service: str, previous: DeviceBinding) -> None:
        self._service(service)
        if not previous.object_name:
            if service != AUTH:
                raise ConnectorError(DEVICE_UNSUPPORTED, "previous certificate unknown")
            # Authentication had no certificate set: set it back to none.
            await self._set(target, service, self._vdom(target, service), "")
            return
        await self._set(target, service, self._vdom(target, service), previous.object_name)

    async def cleanup(
        self, target: TargetInfo, service: str, keep: Sequence[DeviceBinding]
    ) -> list[str]:
        self._service(service)
        vdom = self._vdom(target, service)
        kept = {k.object_name for k in keep if k.object_name}
        kept.add(await self._admin_cert(target))
        if service != MANAGEMENT:
            # W3-h: nothing the VDOM's services use now. (A management cleanup sends the
            # requests of M4; FortiOS refuses to delete a certificate in use either way.)
            for other in (SSLVPN, AUTH):
                try:
                    bound = await self._bound(target, other, vdom)
                except ConnectorError as error:
                    if error.code == DEVICE_UNSUPPORTED:  # no SSL VPN on this FortiGate
                        continue
                    raise
                if bound is not None:
                    kept.add(bound)
        deleted: list[str] = []
        listed = await self._request(target, "GET", _in("cmdb/vpn.certificate/local", vdom))
        for entry in _results(listed):
            name = _name(entry.get("name"))
            if name is None or name in kept or entry.get("comments") != MARKER:
                continue
            try:
                await self._request(target, "DELETE", self._local(name, vdom))
            except ConnectorError as error:
                if error.code == DEVICE_REJECTED:
                    # Still used by some other setting: FortiOS refuses, and that is fine.
                    continue
                raise
            deleted.append(name)
        return deleted

    # --- reading the device (M5 WP-2b's optional method; W3-g) ---------------------------------

    async def inventory(self, target: TargetInfo) -> DeviceInventory:
        """The VDOMs with the certificate their SSL VPN and authentication use now. A FortiGate
        without multiple VDOMs lists ``root`` only. Read-only."""
        listed = await self._request(target, "GET", "cmdb/system/vdom", missing_ok=True)
        names: list[str] = []
        for entry in [] if listed is None else _results(listed):
            name = _name(entry.get("name"))
            if name is not None and _VDOM_RE.fullmatch(name) and name not in names:
                names.append(name)
        if not names:
            names = [ROOT_VDOM]
        truncated = len(names) > INVENTORY_MAX
        sslvpn: list[ScopeOption] = []
        auth: list[ScopeOption] = []
        for name in names[:INVENTORY_MAX]:
            vdom = None if name == ROOT_VDOM else name
            scope = {"vdom": name}
            try:
                server = await self._bound(target, SSLVPN, vdom)
            except ConnectorError as error:
                if error.code != DEVICE_UNSUPPORTED:
                    raise
                sslvpn.append(ScopeOption(scope=scope, unsupported=SSLVPN_UNAVAILABLE))
            else:
                sslvpn.append(ScopeOption(scope=scope, details=_certificate_detail(server)))
            auth.append(
                ScopeOption(
                    scope=scope, details=_certificate_detail(await self._bound(target, AUTH, vdom))
                )
            )
        return DeviceInventory(scopes={SSLVPN: sslvpn, AUTH: auth}, truncated=truncated)


def _certificate_detail(name: str | None) -> dict[str, str]:
    return {} if name is None else {"certificate": name[:DETAIL_VALUE_MAX]}
