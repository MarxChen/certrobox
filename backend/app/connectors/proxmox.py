"""Proxmox VE Connector (M4 WP-5, approved with AUTH-WP-5 on 2026-12-08).

Replaces the certificate of one node's management interface (pveproxy, port 8006). One target
is one node (W5-f); its only service is ``management``.

API (``/api2/json``, API token ``PVEAPIToken=<user@realm!name>=<secret>``):

- ``read_binding``: ``GET /nodes/{node}/certificates/info``. ``pveproxy-ssl.pem`` (a custom
  certificate) is what pveproxy uses when it exists, else the node's own ``pve-ssl.pem``.
- ``upload``: ``POST /nodes/{node}/certificates/custom`` with ``force=1``, ``restart=0``: writes
  the files, pveproxy keeps serving the old certificate (W5-g).
- ``bind``: ``POST /nodes/{node}/services/pveproxy/reload``: pveproxy picks up the new files.
  The reload is a task; the agent's postcheck (first wait 5 seconds) checks the result.
- ``commit``: nothing.
- ``rollback``: only when the previous certificate was ``pve-ssl.pem`` (W5-c):
  ``DELETE /nodes/{node}/certificates/custom`` and reload. A custom certificate cannot be bound
  again once overwritten: ``read_binding`` marks it ``ROLLBACK_REUPLOAD`` and the agent rolls
  back by uploading the console's copy (M4-Q15).
- ``cleanup``: the node keeps one certificate, nothing to delete.

The management API's certificate is pinned (M4-Q16): every connection compares the leaf the
server sends with ``TargetInfo.tls_pins`` right after the TLS handshake, before any byte of the
HTTP request (and so the token) is sent, and closes the connection when it is not pinned. The
connection goes to ``TargetInfo.address`` only; the URL keeps the host name for SNI and Host.

Permissions (W5-a, ``docs/connectors/proxmox.md``): a dedicated user with ``Sys.Audit`` and
``Sys.Modify`` on ``/nodes/<node>``, through a privilege-separated token.
"""

import base64
import hashlib
import json
import re
import ssl
from collections.abc import Iterable, Mapping, Sequence
from typing import Any, ClassVar
from urllib.parse import quote

import httpcore
import httpx
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from app.agent.protocol import DEFAULT_INTERVALS
from app.connectors.base import (
    DEVICE_API_ERROR,
    DEVICE_AUTH_FAILED,
    DEVICE_INVALID_PARAMS,
    DEVICE_REJECTED,
    DEVICE_TIMEOUT,
    DEVICE_TRUST_FAILED,
    DEVICE_UNREACHABLE,
    DEVICE_UNSUPPORTED,
    ROLLBACK_DETAIL,
    ROLLBACK_REUPLOAD,
    CertMaterial,
    ConnectorError,
    DeviceBinding,
    TargetInfo,
    UploadedObject,
)
from app.connectors.devices import DeviceDefinition

KIND = "proxmox"
SERVICE = "management"
DEFAULT_PORT = 8006
CUSTOM_FILE = "pveproxy-ssl.pem"
DEFAULT_FILE = "pve-ssl.pem"

NODE_PATTERN = r"^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
# user@realm!tokenname
TOKEN_ID_PATTERN = r"^[A-Za-z0-9._-]{1,64}@[A-Za-z0-9._-]{1,32}![A-Za-z][A-Za-z0-9._-]{0,63}$"  # noqa: S105 - a pattern
_SECRET_RE = re.compile(r"^[A-Za-z0-9-]{8,128}$")
_NODE_RE = re.compile(NODE_PATTERN)


class ProxmoxParams(BaseModel):
    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    # The node's name in the cluster (``pvecm nodes`` / the name in the web interface).
    node: str = Field(pattern=NODE_PATTERN)


class ProxmoxCredential(BaseModel):
    """An API token. The secret is a UUID; it never leaves the vault except into the job."""

    model_config = ConfigDict(extra="forbid", hide_input_in_errors=True)

    token_id: str = Field(pattern=TOKEN_ID_PATTERN)
    token_secret: SecretStr = Field(min_length=8, max_length=128)

    @field_validator("token_secret")
    @classmethod
    def _secret_chars(cls, value: SecretStr) -> SecretStr:
        # Goes into an HTTP header: letters, digits and dashes only.
        if not _SECRET_RE.fullmatch(value.get_secret_value()):
            raise ValueError("invalid token secret")
        return value


# pveproxy restarts its workers on reload: give it a few seconds before the first check.
DEFINITION = DeviceDefinition(
    kind=KIND,
    default_port=DEFAULT_PORT,
    services=(SERVICE,),
    credential=ProxmoxCredential,
    params=ProxmoxParams,
    postcheck_first_wait=5.0,
    postcheck_intervals=DEFAULT_INTERVALS,
    management_service=SERVICE,
    rollback_by_reupload=True,
    # WP-7: removing the certificate = ``rollback`` to the node's own pve-ssl.pem (DELETE the
    # custom certificate and reload).
    factory_objects={SERVICE: DEFAULT_FILE},
)


# --- pinned connections -----------------------------------------------------------------------


class PinMismatch(Exception):
    """The server's certificate is not pinned; nothing was sent."""


def _leaf_fingerprint(stream: httpcore.AsyncNetworkStream) -> str | None:
    sslobj = stream.get_extra_info("ssl_object")
    if sslobj is None:
        return None
    der = sslobj.getpeercert(binary_form=True)
    return None if der is None else hashlib.sha256(der).hexdigest()


class _PinnedStream(httpcore.AsyncNetworkStream):
    # The ``timeout`` parameters are httpcore's interface (ASYNC109 is disabled per method).

    def __init__(self, inner: httpcore.AsyncNetworkStream, pins: frozenset[str]) -> None:
        self._inner = inner
        self._pins = pins

    async def read(self, max_bytes: int, timeout: float | None = None) -> bytes:  # noqa: ASYNC109
        return await self._inner.read(max_bytes, timeout)

    async def write(self, buffer: bytes, timeout: float | None = None) -> None:  # noqa: ASYNC109
        await self._inner.write(buffer, timeout)

    async def aclose(self) -> None:
        await self._inner.aclose()

    async def start_tls(
        self,
        ssl_context: ssl.SSLContext,
        server_hostname: str | None = None,
        timeout: float | None = None,  # noqa: ASYNC109
    ) -> httpcore.AsyncNetworkStream:
        stream = await self._inner.start_tls(ssl_context, server_hostname, timeout)
        if _leaf_fingerprint(stream) not in self._pins:
            await stream.aclose()
            raise PinMismatch
        return stream

    def get_extra_info(self, info: str) -> Any:
        return self._inner.get_extra_info(info)


class _PinnedBackend(httpcore.AsyncNetworkBackend):
    """Connects to one address whatever the URL's host, and checks the pins after TLS."""

    def __init__(self, address: str, port: int, pins: frozenset[str]) -> None:
        self._inner = httpcore.AnyIOBackend()
        self._address = address
        self._port = port
        self._pins = pins

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,  # noqa: ASYNC109
        local_address: str | None = None,
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        if port != self._port:
            raise PinMismatch
        stream = await self._inner.connect_tcp(
            self._address, self._port, timeout, local_address, socket_options
        )
        return _PinnedStream(stream, self._pins)

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,  # noqa: ASYNC109
        socket_options: Iterable[Any] | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise PinMismatch

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


def _unverified_context() -> ssl.SSLContext:
    # The pins replace certificate verification: a device's management certificate is often
    # self-signed or issued by a private CA.
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    return ctx


class PinnedTransport(httpx.AsyncHTTPTransport):
    """httpx transport whose connections go to ``address`` and must present a pinned leaf.

    httpx has no hook between the TLS handshake and the request, so the connection pool is
    replaced by one with a checking network backend (httpx 0.28 / httpcore 1.x)."""

    def __init__(self, address: str, port: int, pins: Iterable[str]) -> None:
        super().__init__(retries=0)
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=_unverified_context(),
            max_connections=2,
            http1=True,
            http2=False,
            network_backend=_PinnedBackend(address, port, frozenset(pins)),
        )


# --- the Connector ----------------------------------------------------------------------------


def _url_host(host: str) -> str:
    return f"[{host}]" if ":" in host else host


def _normalize_fingerprint(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = value.replace(":", "").strip().lower()
    return text if re.fullmatch(r"[0-9a-f]{64}", text) else None


def _info_fingerprint(entry: Mapping[str, Any]) -> str | None:
    """SHA-256 of the file's leaf: from its PEM when given, else the reported fingerprint."""
    pem = entry.get("pem")
    if isinstance(pem, str):
        try:
            cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
        except ValueError:
            cert = None
        if cert is not None:
            return hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    return _normalize_fingerprint(entry.get("fingerprint"))


def _key_pem(der: bytes) -> str:
    body = base64.encodebytes(der).decode("ascii").replace("\n", "")
    lines = [body[i : i + 64] for i in range(0, len(body), 64)]
    return "-----BEGIN PRIVATE KEY-----\n" + "\n".join(lines) + "\n-----END PRIVATE KEY-----\n"


def _is_self_signed(pem: str) -> bool:
    try:
        cert = x509.load_pem_x509_certificate(pem.encode("ascii"))
    except ValueError:
        return False
    return cert.subject == cert.issuer


class ProxmoxConnector:
    kind: ClassVar[str] = KIND

    def __init__(self, *, connect_timeout: float = 10.0, timeout: float = 30.0) -> None:
        self._timeout = httpx.Timeout(timeout, connect=connect_timeout)

    # --- plumbing -----------------------------------------------------------------------------

    @staticmethod
    def _node(target: TargetInfo) -> str:
        node = target.params.get("node")
        if not isinstance(node, str) or not _NODE_RE.fullmatch(node):
            raise ConnectorError(DEVICE_INVALID_PARAMS, "node name missing or invalid")
        return node

    @staticmethod
    def _authorization(target: TargetInfo) -> str:
        try:
            data = json.loads(target.credential.reveal())
            token_id, secret = data["token_id"], data["token_secret"]
        except (ValueError, KeyError, TypeError):
            raise ConnectorError(DEVICE_AUTH_FAILED, "credential is not an API token") from None
        if not (
            isinstance(token_id, str)
            and isinstance(secret, str)
            and re.fullmatch(TOKEN_ID_PATTERN, token_id)
            and _SECRET_RE.fullmatch(secret)
        ):
            raise ConnectorError(DEVICE_AUTH_FAILED, "credential is not an API token")
        return f"PVEAPIToken={token_id}={secret}"

    async def _call(
        self,
        target: TargetInfo,
        method: str,
        path: str,
        *,
        form: Mapping[str, str] | None = None,
        query: Mapping[str, str] | None = None,
    ) -> Any:
        """One API call; returns the response's ``data``. Errors never carry response text."""
        if not target.tls_pins:
            raise ConnectorError(DEVICE_TRUST_FAILED, "no management certificate pinned")
        node = self._node(target)
        url = (
            f"https://{_url_host(target.host)}:{target.port}/api2/json"
            f"/nodes/{quote(node, safe='')}{path}"
        )
        transport = PinnedTransport(target.address, target.port, target.tls_pins)
        try:
            async with httpx.AsyncClient(
                transport=transport, timeout=self._timeout, trust_env=False
            ) as client:
                response = await client.request(
                    method,
                    url,
                    data=dict(form) if form is not None else None,
                    params=dict(query) if query is not None else None,
                    headers={"Authorization": self._authorization(target)},
                )
        except PinMismatch:
            raise ConnectorError(
                DEVICE_TRUST_FAILED, "management certificate is not pinned"
            ) from None
        except httpx.TimeoutException:
            raise ConnectorError(DEVICE_TIMEOUT) from None
        except httpx.ConnectError:
            raise ConnectorError(DEVICE_UNREACHABLE) from None
        except httpx.HTTPError:
            raise ConnectorError(DEVICE_API_ERROR, "connection failed during the request") from None
        status = response.status_code
        if status == 401:
            raise ConnectorError(DEVICE_AUTH_FAILED, "API token rejected")
        if status == 403:
            raise ConnectorError(DEVICE_REJECTED, f"permission denied: {method} {path}")
        if status == 400:
            raise ConnectorError(DEVICE_REJECTED, f"request rejected: {method} {path}")
        if status in (404, 501):
            raise ConnectorError(DEVICE_UNSUPPORTED, f"not available: {method} {path}")
        if status != 200:
            raise ConnectorError(DEVICE_API_ERROR, f"HTTP {status}: {method} {path}")
        try:
            return response.json().get("data")
        except (ValueError, AttributeError):
            raise ConnectorError(DEVICE_API_ERROR, "response is not JSON") from None

    @staticmethod
    def _service(service: str) -> None:
        if service != SERVICE:
            raise ConnectorError(DEVICE_UNSUPPORTED, "Proxmox VE only has the management service")

    async def _reload(self, target: TargetInfo) -> None:
        await self._call(target, "POST", "/services/pveproxy/reload")

    # --- the interface ------------------------------------------------------------------------

    async def services(self, target: TargetInfo) -> list[str]:
        return [SERVICE]

    async def read_binding(self, target: TargetInfo, service: str) -> DeviceBinding:
        self._service(service)
        data = await self._call(target, "GET", "/certificates/info")
        if not isinstance(data, list):
            raise ConnectorError(DEVICE_API_ERROR, "unexpected certificate list")
        files = {entry.get("filename"): entry for entry in data if isinstance(entry, Mapping)}
        if CUSTOM_FILE in files:
            return DeviceBinding(
                service=service,
                object_name=CUSTOM_FILE,
                fingerprint=_info_fingerprint(files[CUSTOM_FILE]),
                details={ROLLBACK_DETAIL: ROLLBACK_REUPLOAD},
            )
        if DEFAULT_FILE in files:
            return DeviceBinding(
                service=service,
                object_name=DEFAULT_FILE,
                fingerprint=_info_fingerprint(files[DEFAULT_FILE]),
            )
        raise ConnectorError(DEVICE_API_ERROR, "no pveproxy certificate reported")

    async def upload(
        self, target: TargetInfo, service: str, material: CertMaterial
    ) -> UploadedObject:
        self._service(service)
        chain = [material.leaf_pem, *(p for p in material.chain_pem if not _is_self_signed(p))]
        data = await self._call(
            target,
            "POST",
            "/certificates/custom",
            form={
                "certificates": "".join(chain),
                "key": _key_pem(material.key.reveal()),
                "force": "1",
                "restart": "0",
            },
        )
        written = _info_fingerprint(data) if isinstance(data, Mapping) else None
        if written is not None and written != material.fingerprint:
            raise ConnectorError(DEVICE_API_ERROR, "the node reports another certificate")
        return UploadedObject(object_name=CUSTOM_FILE, details={"version": material.object_name()})

    async def bind(self, target: TargetInfo, service: str, obj: UploadedObject) -> None:
        self._service(service)
        await self._reload(target)

    async def commit(self, target: TargetInfo) -> None:
        return None

    async def rollback(self, target: TargetInfo, service: str, previous: DeviceBinding) -> None:
        self._service(service)
        if previous.object_name != DEFAULT_FILE:
            # Overwritten: the agent re-uploads its copy instead (ROLLBACK_REUPLOAD).
            raise ConnectorError(DEVICE_UNSUPPORTED, "previous custom certificate is overwritten")
        await self._call(target, "DELETE", "/certificates/custom", query={"restart": "0"})
        await self._reload(target)

    async def cleanup(
        self, target: TargetInfo, service: str, keep: Sequence[DeviceBinding]
    ) -> list[str]:
        self._service(service)
        return []
