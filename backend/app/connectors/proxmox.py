"""Proxmox VE Connector (M4 WP-5, approved with AUTH-WP-5 on 2026-12-08).

Replaces the certificate of one node's management interface (pveproxy, port 8006). One target
is one node (W5-f); its only service is ``management``.

API (``/api2/json``, API token ``PVEAPIToken=<user@realm!name>=<secret>``):

- ``read_binding``: ``GET /nodes/{node}/certificates/info``. ``pveproxy-ssl.pem`` (a custom
  certificate) is what pveproxy uses when it exists, else the node's own ``pve-ssl.pem``.
- ``upload``: ``POST /nodes/{node}/certificates/custom`` with ``force=1``, ``restart=0``: writes
  the files, pveproxy keeps serving the old certificate (W5-g).
- ``bind``: ``POST /nodes/{node}/services/pveproxy/reload``: pveproxy picks up the new files.
  The reload is a task: the Connector waits until ``GET /nodes/{node}/tasks/{upid}/status``
  reports it stopped, then 10 more seconds, before it returns (see "Reloads" below). The agent's
  postcheck then checks the result.
- ``commit``: nothing.
- ``rollback``: only when the previous certificate was ``pve-ssl.pem`` (W5-c):
  ``DELETE /nodes/{node}/certificates/custom`` and reload. A custom certificate cannot be bound
  again once overwritten: ``read_binding`` marks it ``ROLLBACK_REUPLOAD`` and the agent rolls
  back by uploading the console's copy (M4-Q15).
- ``cleanup``: the node keeps one certificate, nothing to delete.

Reloads: the reload task ends once ``pveproxy restart`` has sent HUP; the pveproxy master then
re-executes itself for about two seconds. A second HUP in that window stops the service
(lab run 2026-12-10 on PVE 9.1: two reloads three seconds apart left pveproxy inactive and the
web interface down). The new workers start about two seconds after HUP, and the old workers
keep serving the old certificate for about five seconds more (journal: "worker exit" five
seconds after "worker … started"; a precheck in that window recorded the old certificate in
the next lab run). So every reload waits for its task to stop and then 10 seconds for the
restart to settle; while it waits for the task, a dropped connection is expected, and a pin
mismatch means pveproxy already presents another certificate (it has restarted), so the task
wait ends there.

The management API's certificate is pinned (M4-Q16): every connection compares the leaf the
server sends with ``TargetInfo.tls_pins`` right after the TLS handshake, before any byte of the
HTTP request (and so the token) is sent, and closes the connection when it is not pinned. The
connection goes to ``TargetInfo.address`` only; the URL keeps the host name for SNI and Host.
(``app.connectors.pinned_http``, shared with the FortiGate Connector since WP-6.)

Permissions (W5-a, ``docs/connectors/proxmox.md``): a dedicated user with ``Sys.Audit`` and
``Sys.Modify`` on ``/nodes/<node>``, through a privilege-separated token.
"""

import asyncio
import base64
import hashlib
import json
import re
from collections.abc import Mapping, Sequence
from typing import Any, ClassVar
from urllib.parse import quote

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
from app.connectors.pinned_http import PinMismatch, PinnedTransport
from app.connectors.pinned_http import url_host as _url_host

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


# --- the Connector ----------------------------------------------------------------------------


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

    def __init__(
        self,
        *,
        connect_timeout: float = 10.0,
        timeout: float = 30.0,
        reload_poll: float = 1.0,
        reload_wait: float = 60.0,
        reload_settle: float = 10.0,
    ) -> None:
        self._timeout = httpx.Timeout(timeout, connect=connect_timeout)
        self._reload_poll = reload_poll
        self._reload_wait = reload_wait
        self._reload_settle = reload_settle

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
        """Reload pveproxy and return only once it can take the next reload (see the module)."""
        upid = await self._call(target, "POST", "/services/pveproxy/reload")
        if not isinstance(upid, str) or not upid.startswith("UPID:"):
            raise ConnectorError(DEVICE_API_ERROR, "pveproxy reload returned no task")
        await self._wait_task(target, upid)
        await asyncio.sleep(self._reload_settle)

    async def _wait_task(self, target: TargetInfo, upid: str) -> None:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + self._reload_wait
        path = f"/tasks/{quote(upid, safe='')}/status"
        while True:
            status: Any = None
            try:
                status = await self._call(target, "GET", path)
            except ConnectorError as exc:
                if exc.code == DEVICE_TRUST_FAILED:
                    # Another certificate is presented already: pveproxy has restarted.
                    return
                if exc.code not in (DEVICE_UNREACHABLE, DEVICE_TIMEOUT, DEVICE_API_ERROR):
                    raise
                # pveproxy is restarting: try again.
            if isinstance(status, Mapping) and status.get("status") == "stopped":
                if status.get("exitstatus") != "OK":
                    raise ConnectorError(DEVICE_API_ERROR, "pveproxy reload task failed")
                return
            if loop.time() >= deadline:
                raise ConnectorError(DEVICE_TIMEOUT, "pveproxy reload task did not finish")
            await asyncio.sleep(self._reload_poll)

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
