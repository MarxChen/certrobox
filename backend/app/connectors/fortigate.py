"""FortiGate management Connector (M4 WP-6, approved with AUTH-WP-6 on 2026-12-09).

Replaces the certificate of the FortiGate's HTTPS administrative access (``config system
global`` / ``admin-server-cert``). One target is one FortiGate (no HA cluster in M4); its only
service is ``management``. SSL VPN and captive portal are M5.

REST API (``/api/v2``, ``Authorization: Bearer <token>``; never the ``access_token`` query
parameter, which would put the token in URLs and logs, W6-g). Written from the FortiOS 7.2
documentation, then corrected after the first lab run on FortiOS 7.2.14 (2026-12-10):
``docs/connectors/fortigate.md`` records what the lab run confirms.

FortiOS 7.2.14 returns the ``ca`` / ``certificate`` fields of ``cmdb/vpn.certificate/ca`` and
``.../local`` empty, so certificates are read with ``GET monitor/system/certificate/download``
(``mkey``, ``type=ca|local``; the PEM, not JSON). The built-in ``self-sign`` cannot be
downloaded (404).

- ``read_binding``: ``GET cmdb/system/global`` (``admin-server-cert``), then the bound
  certificate's PEM from the download call for its fingerprint (when the device does not give
  it, the fingerprint stays unknown and the agent relies on its TLS check). Also downloads the
  factory ``Fortinet_GUI_Server`` and reports its fingerprint in ``details``
  (``DEFAULT_FINGERPRINT_DETAIL``): after a removal binds it, the agent trusts that one
  certificate for the cleanup (R-d), so the imported object and its key do not stay behind.
- ``upload`` (W6-a, W6-b, W6-d):
  1. intermediates: ``POST monitor/vpn-certificate/ca/import`` (``scope=global``), skipped
     when the CA store already holds the same certificate (the CAs not from the bundle are
     downloaded and compared by fingerprint; importing a duplicate fails with HTTP 500); never
     deleted afterwards;
  2. the certificate and key as PKCS#12 with a random one-time password, built in memory:
     ``POST monitor/vpn-certificate/local/import`` (``type=pkcs12``, ``scope=global``); an
     existing object of the same name is refused, never overwritten;
  3. ``PUT cmdb/vpn.certificate/local/{name}`` writes a marker in ``comments``: cleanup only
     ever deletes marked objects.
- ``bind``: ``PUT cmdb/system/global`` ``{"admin-server-cert": name}``. The HTTPS daemon then
  switches certificates and may drop the connection before answering (W6-e): the binding is
  read again and the call succeeds only when it names the new object.
- ``commit``: nothing (FortiOS applies configuration at once).
- ``rollback``: the previous object is still on the device: set ``admin-server-cert`` back.
  Taking the certificate off (WP-7) is a rollback to the factory ``Fortinet_GUI_Server`` (W6-f).
- ``cleanup``: deletes marked local certificates that are neither kept nor bound.

The management API's certificate is pinned (M4-Q16) through ``app.connectors.pinned_http``:
the token is sent only to a pinned certificate. While a push replaces the management
certificate the job also pins the new one, so the calls after ``bind`` still connect.

Permissions (``docs/connectors/fortigate.md``): a REST API administrator whose profile has
read-write on system configuration only, global scope, trusted hosts limited to the console.
"""

import base64
import hashlib
import json
import re
import secrets
from collections.abc import Mapping, Sequence
from typing import Any, ClassVar
from urllib.parse import quote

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
    CertMaterial,
    ConnectorError,
    DeviceBinding,
    TargetInfo,
    UploadedObject,
)
from app.connectors.devices import DeviceDefinition, NoParams
from app.connectors.pinned_http import PinMismatch, PinnedTransport, url_host

KIND = "fortigate"
SERVICE = "management"
DEFAULT_PORT = 443
# The factory certificate of HTTPS administrative access (FortiOS 7.2 and later).
FACTORY_CERT = "Fortinet_GUI_Server"
# Written in ``comments`` of every certificate this Connector imports (W6-d).
MARKER = "Managed by CertRoboX"
# FortiOS limits local certificate names to 35 characters.
NAME_MAX = 35

_TOKEN_RE = re.compile(r"^[A-Za-z0-9]{16,64}$")
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,34}$")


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


# The HTTPS daemon restarts its workers when the certificate changes: give it a few seconds.
DEFINITION = DeviceDefinition(
    kind=KIND,
    default_port=DEFAULT_PORT,
    services=(SERVICE,),
    credential=FortiGateCredential,
    params=NoParams,
    postcheck_first_wait=5.0,
    postcheck_intervals=DEFAULT_INTERVALS,
    management_service=SERVICE,
    # The previous object stays on the device and can be bound again.
    rollback_by_reupload=False,
    # WP-7: removing the certificate = ``rollback`` to the factory certificate (W6-f).
    factory_objects={SERVICE: FACTORY_CERT},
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
            raise ConnectorError(
                DEVICE_REJECTED, f"permission denied or source not a trusted host: {where}"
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

    async def _download_fingerprint(self, target: TargetInfo, kind: str, name: str) -> str | None:
        """SHA-256 of a certificate on the device (``kind`` ``ca`` or ``local``); ``None`` when
        the device does not hand it out (the built-in ``self-sign``) or it is not a PEM."""
        text = await self._request(
            target,
            "GET",
            f"monitor/system/certificate/download?mkey={quote(name, safe='')}&type={kind}",
            missing_ok=True,
            raw=True,
        )
        return None if text is None else _fingerprint_pem(text)

    @staticmethod
    def _service(service: str) -> None:
        if service != SERVICE:
            raise ConnectorError(DEVICE_UNSUPPORTED, "only the management service in M4")

    @staticmethod
    def _local(name: str) -> str:
        return f"cmdb/vpn.certificate/local/{quote(name, safe='')}"

    async def _admin_cert(self, target: TargetInfo) -> str:
        results = _results(await self._request(target, "GET", "cmdb/system/global"))
        name = _name(results[0].get("admin-server-cert")) if results else None
        if name is None:
            raise ConnectorError(DEVICE_API_ERROR, "admin-server-cert not reported")
        return name

    async def _local_entry(self, target: TargetInfo, name: str) -> Mapping[str, Any] | None:
        body = await self._request(target, "GET", self._local(name), missing_ok=True)
        if body is None:
            return None
        results = _results(body)
        return results[0] if results else None

    async def _set_admin_cert(self, target: TargetInfo, name: str) -> None:
        """Bind ``name``; when the answer is lost (the HTTPS daemon switching certificates),
        read the setting again (W6-e)."""
        try:
            await self._call(target, "PUT", "cmdb/system/global", body={"admin-server-cert": name})
            return
        except _LostResponse:
            pass
        try:
            current = await self._admin_cert(target)
        except ConnectorError as error:
            if error.code == DEVICE_TRUST_FAILED:
                # The device now presents a certificate the job does not pin: the setting
                # changed, to something the agent's TLS check will tell.
                return
            raise ConnectorError(
                DEVICE_API_ERROR, "connection dropped; the setting could not be read again"
            ) from None
        if current != name:
            raise ConnectorError(DEVICE_API_ERROR, "connection dropped; the setting is unchanged")

    async def _import_cas(self, target: TargetInfo, chain: Sequence[str]) -> None:
        wanted = [pem for pem in chain if not _is_self_signed(pem)]
        if not wanted:
            return
        missing = {fp for pem in wanted if (fp := _fingerprint_pem(pem)) is not None}
        for entry in _results(await self._request(target, "GET", "cmdb/vpn.certificate/ca")):
            if not missing:
                break
            name = _name(entry.get("name"))
            if name is None or entry.get("source") == "bundle":
                # The bundle holds public roots; intermediates are never in it.
                continue
            # FortiOS 7.2.14 leaves ``ca`` empty in the list: download the certificate.
            fp = _fingerprint_pem(entry.get("ca")) or await self._download_fingerprint(
                target, "ca", name
            )
            missing.discard(fp or "")
        for pem in wanted:
            if _fingerprint_pem(pem) not in missing:
                continue
            await self._request(
                target,
                "POST",
                "monitor/vpn-certificate/ca/import",
                body={
                    "import_method": "file",
                    "scope": "global",
                    "file_content": _b64(pem.encode("ascii")),
                },
            )

    # --- the interface ------------------------------------------------------------------------

    async def services(self, target: TargetInfo) -> list[str]:
        return [SERVICE]

    async def read_binding(self, target: TargetInfo, service: str) -> DeviceBinding:
        self._service(service)
        name = await self._admin_cert(target)
        fingerprint = await self._download_fingerprint(target, "local", name)
        # R-d: the factory certificate a removal binds, read over this pinned connection.
        factory = (
            fingerprint
            if name == FACTORY_CERT
            else await self._download_fingerprint(target, "local", FACTORY_CERT)
        )
        details = {} if factory is None else {DEFAULT_FINGERPRINT_DETAIL: factory}
        return DeviceBinding(
            service=service, object_name=name, fingerprint=fingerprint, details=details
        )

    async def upload(
        self, target: TargetInfo, service: str, material: CertMaterial
    ) -> UploadedObject:
        self._service(service)
        name = object_name(material)
        if not _NAME_RE.fullmatch(name):
            raise ConnectorError(DEVICE_REJECTED, "certificate name not accepted by FortiOS")
        if await self._local_entry(target, name) is not None:
            raise ConnectorError(DEVICE_REJECTED, "an object with this name already exists")
        await self._import_cas(target, material.chain_pem)
        # One-time password for this import only; never stored or logged.
        password = secrets.token_urlsafe(24)
        bundle = _pkcs12(material, name, password.encode("ascii"))
        await self._request(
            target,
            "POST",
            "monitor/vpn-certificate/local/import",
            body={
                "type": "pkcs12",
                "certname": name,
                "password": password,
                "file_content": _b64(bundle),
                "scope": "global",
            },
        )
        if await self._local_entry(target, name) is None:
            raise ConnectorError(DEVICE_API_ERROR, "imported certificate not found")
        written = await self._download_fingerprint(target, "local", name)
        if written is not None and written != material.fingerprint:
            raise ConnectorError(DEVICE_API_ERROR, "the device reports another certificate")
        await self._request(target, "PUT", self._local(name), body={"comments": MARKER})
        return UploadedObject(object_name=name)

    async def bind(self, target: TargetInfo, service: str, obj: UploadedObject) -> None:
        self._service(service)
        await self._set_admin_cert(target, obj.object_name)

    async def commit(self, target: TargetInfo) -> None:
        return None

    async def rollback(self, target: TargetInfo, service: str, previous: DeviceBinding) -> None:
        self._service(service)
        if not previous.object_name:
            raise ConnectorError(DEVICE_UNSUPPORTED, "previous certificate unknown")
        await self._set_admin_cert(target, previous.object_name)

    async def cleanup(
        self, target: TargetInfo, service: str, keep: Sequence[DeviceBinding]
    ) -> list[str]:
        self._service(service)
        kept = {k.object_name for k in keep if k.object_name}
        kept.add(await self._admin_cert(target))
        deleted: list[str] = []
        for entry in _results(await self._request(target, "GET", "cmdb/vpn.certificate/local")):
            name = _name(entry.get("name"))
            if name is None or name in kept or entry.get("comments") != MARKER:
                continue
            try:
                await self._request(target, "DELETE", self._local(name))
            except ConnectorError as error:
                if error.code == DEVICE_REJECTED:
                    # Still used by some other setting: FortiOS refuses, and that is fine.
                    continue
                raise
            deleted.append(name)
        return deleted
