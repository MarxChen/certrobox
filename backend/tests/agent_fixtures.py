"""Test doubles for the crx-agent (M4 WP-1).

``Device``: a TLS service on 127.0.0.1 whose certificate is the object currently bound, like a
device's management port. ``FakeConnector`` uploads objects to it and binds them, with switches
for the failures the agent must handle. Neither leaves the test process.
"""

import asyncio
import contextlib
import ipaddress
import ssl
import uuid
from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import ClassVar

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from app.agent.confirm import CheckTools
from app.agent.policy import AgentPolicy, IPAddress
from app.agent.protocol import Fault, JobMessage, Material, PostcheckPlan, PushPayload, TargetSpec
from app.agent.runner import Agent, AgentDeps
from app.agent.secrets import Secret
from app.certs.parse import fingerprint, public_key_pin
from app.connectors.base import (
    DEVICE_UNSUPPORTED,
    PUBLIC_KEY_DETAIL,
    ROLLBACK_DETAIL,
    ROLLBACK_REUPLOAD,
    SERIAL_DETAIL,
    SHA1_DETAIL,
    CertMaterial,
    ConnectorError,
    ConnectorRegistry,
    DeviceBinding,
    TargetInfo,
    UploadedObject,
)
from tests import cert_fixtures as cf

SERVICE = "management"
# Markers that must never show up in results, logs or errors.
CREDENTIAL_CANARY = "crx-canary-credential-7f3a"


def _pem(*certs: x509.Certificate) -> str:
    return cf.pem(*certs).decode("ascii")


def _key_der(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.DER,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def identity(cert: x509.Certificate) -> dict[str, str]:
    """The values a device without SHA-256 tells of ``cert`` (FortiADC; M5 WP-4t)."""
    return {
        SERIAL_DETAIL: f"{cert.serial_number:x}",
        SHA1_DETAIL: cert.fingerprint(hashes.SHA1()).hex(),  # noqa: S303
        PUBLIC_KEY_DETAIL: public_key_pin(cert),
    }


@dataclass
class Versions:
    """Two versions of one certificate (old on the device, new to push) and a stranger."""

    pki: cf.Hierarchy
    old_key: ec.EllipticCurvePrivateKey
    old: x509.Certificate
    new_key: ec.EllipticCurvePrivateKey
    new: x509.Certificate
    other_key: ec.EllipticCurvePrivateKey
    other: x509.Certificate

    @classmethod
    def make(cls) -> "Versions":
        pki = cf.hierarchy()

        def leaf(days: int) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
            key = cf.ec_key()
            cert = cf.make_cert(
                "www.example.com",
                key.public_key(),
                issuer=pki.inter,
                issuer_key=pki.inter_key,
                not_after=cf.NOW + timedelta(days=days),
            )
            return key, cert

        new_key, new = leaf(400)
        other_key, other = leaf(200)
        return cls(pki, pki.leaf_key, pki.leaf, new_key, new, other_key, other)

    def material(self, *, cert: x509.Certificate | None = None) -> Material:
        cert = cert or self.new
        key = self.new_key if cert is self.new else self.old_key
        return Material(
            leaf_pem=_pem(cert),
            chain_pem=[_pem(self.pki.inter), _pem(self.pki.root)],
            key=Secret(_key_der(key)),
            fingerprint=fingerprint(cert),
            short_name="www-example",
            not_after=cert.not_valid_after_utc,
        )


class Device:
    """A TLS server serving the bound object's certificate; ``up=False`` fails handshakes."""

    def __init__(self, tmp: Path, versions: Versions) -> None:
        self._tmp = tmp
        self.objects: dict[str, ssl.SSLContext] = {}
        # Leaf, and its fingerprint, of each object.
        self.leaves: dict[str, x509.Certificate] = {}
        self.fingerprints: dict[str, str] = {}
        self.add("old-object", [versions.old, versions.pki.inter], versions.old_key)
        self.add("stranger", [versions.other, versions.pki.inter], versions.other_key)
        self.bound = "old-object"
        self.up = True
        self.port = 0

    def add(
        self, name: str, chain: Sequence[x509.Certificate], key: ec.EllipticCurvePrivateKey
    ) -> None:
        self.add_pem(name, _pem(*chain), _key_der(key))

    def add_pem(self, name: str, chain_pem: str, key_der: bytes) -> None:
        stem = self._tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        cert_file.write_text(chain_pem)
        key = serialization.load_der_private_key(key_der, password=None)
        key_file.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert_file, key_file)
        self.objects[name] = ctx
        self.leaves[name] = x509.load_pem_x509_certificates(chain_pem.encode("ascii"))[0]
        self.fingerprints[name] = fingerprint(self.leaves[name])

    def _select(self, sslobj: ssl.SSLObject, name: str | None, _: ssl.SSLContext) -> int | None:
        if not self.up:
            return ssl.ALERT_DESCRIPTION_HANDSHAKE_FAILURE
        sslobj.context = self.objects[self.bound]
        return None

    @contextlib.asynccontextmanager
    async def serve(self) -> AsyncIterator["Device"]:
        front = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        # The front context needs an identity of its own; the callback swaps in the bound one.
        front.load_cert_chain(*self._identity_files())
        front.sni_callback = self._select

        async def handle(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
            with contextlib.suppress(Exception):
                await asyncio.wait_for(reader.read(1024), 1)
            writer.close()

        server = await asyncio.start_server(handle, "127.0.0.1", 0, ssl=front)
        self.port = server.sockets[0].getsockname()[1]
        try:
            yield self
        finally:
            server.close()
            with contextlib.suppress(TimeoutError):
                await asyncio.wait_for(server.wait_closed(), 2)

    def _identity_files(self) -> tuple[Path, Path]:
        # Any valid pair will do for the front context.
        key = cf.ec_key()
        cert = cf.make_cert("front", key.public_key(), issuer_key=key, san=("front.invalid",))
        stem = self._tmp / uuid.uuid4().hex
        cert_file, key_file = stem.with_suffix(".crt"), stem.with_suffix(".key")
        cert_file.write_text(_pem(cert))
        key_file.write_bytes(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.NoEncryption(),
            )
        )
        return cert_file, key_file

    def confirm(self) -> str:
        return f"www.example.com@127.0.0.1:{self.port}"


@dataclass
class FakeConnector:
    device: Device
    kind: ClassVar[str] = "fake"
    # Method name -> error raised before the method has any effect.
    fail: dict[str, ConnectorError] = field(default_factory=dict)
    # bind: do nothing / bind the stranger, then (optionally) fail.
    bind_noop: bool = False
    bind_wrong: bool = False
    bind_then_fail: ConnectorError | None = None
    rollback_noop: bool = False
    commit_brings_up: bool = False
    # Upload only the leaf (the device would then send an incomplete chain).
    drop_chain: bool = False
    # Raise this from upload after storing the object (an unexpected bug).
    crash_after_upload: Exception | None = None
    offered: tuple[str, ...] = (SERVICE,)
    calls: list[str] = field(default_factory=list)
    seen_credential: list[str] = field(default_factory=list)
    read_count: int = 0
    # Like Proxmox VE: one certificate, overwritten; ``rollback`` cannot bind the old one.
    single_slot: bool = False
    # What ``read_binding`` tells of the certificate in use besides its object (M5 WP-4t):
    # "sha256" (FortiGate, FortiWeb), "values" (FortiADC: serial, SHA-1, public key) or nothing.
    tells: str | None = None
    # ``read_binding`` tells the values of this object instead of the one bound.
    tells_other: str | None = None
    seen_pins: list[tuple[str, ...]] = field(default_factory=list)
    # ``TargetInfo.scope`` of each job (M5 WP-1).
    seen_scopes: list[dict[str, object]] = field(default_factory=list)
    _job_start: int = 0

    def _enter(self, name: str) -> None:
        self.calls.append(name)
        if name in self.fail:
            raise self.fail[name]

    async def services(self, target: TargetInfo) -> list[str]:
        # Each push starts here.
        self._job_start = len(self.calls)
        self._enter("services")
        self.seen_credential.append(target.credential.reveal_text())
        self.seen_scopes.append(dict(target.scope))
        return list(self.offered)

    async def read_binding(self, target: TargetInfo, service: str) -> DeviceBinding:
        self.read_count += 1
        self._enter("read_binding" if self.read_count == 1 else "verify_binding")
        self.seen_pins.append(target.tls_pins)
        if self.single_slot:
            return DeviceBinding(
                service=service,
                object_name=self.device.bound,
                fingerprint=self.device.fingerprints[self.device.bound],
                details={ROLLBACK_DETAIL: ROLLBACK_REUPLOAD},
            )
        held = self.tells_other or self.device.bound
        return DeviceBinding(
            service=service,
            object_name=self.device.bound,
            fingerprint=self.device.fingerprints[held] if self.tells == "sha256" else None,
            details=identity(self.device.leaves[held]) if self.tells == "values" else {},
        )

    async def upload(
        self, target: TargetInfo, service: str, material: CertMaterial
    ) -> UploadedObject:
        self._enter("upload")
        chain = "" if self.drop_chain else "".join(material.chain_pem[:1])
        name = material.object_name()
        self.device.add_pem(name, material.leaf_pem + chain, material.key.reveal())
        if self.crash_after_upload is not None:
            raise self.crash_after_upload
        return UploadedObject(object_name=name)

    async def bind(self, target: TargetInfo, service: str, obj: UploadedObject) -> None:
        self._enter("bind")
        # Only a push's first bind goes wrong, so a rollback by re-upload can still bind.
        first = self.calls[self._job_start :].count("bind") == 1
        if self.bind_wrong and first:
            self.device.bound = "stranger"
        elif not self.bind_noop:
            self.device.bound = obj.object_name
        if self.bind_then_fail is not None:
            raise self.bind_then_fail

    async def commit(self, target: TargetInfo) -> None:
        self._enter("commit")
        if self.commit_brings_up:
            self.device.up = True

    async def rollback(self, target: TargetInfo, service: str, previous: DeviceBinding) -> None:
        self._enter("rollback")
        if self.single_slot:
            raise ConnectorError(DEVICE_UNSUPPORTED)
        if not self.rollback_noop and previous.object_name is not None:
            self.device.bound = previous.object_name

    async def cleanup(
        self, target: TargetInfo, service: str, keep: Sequence[DeviceBinding]
    ) -> list[str]:
        self._enter("cleanup")
        kept = {k.object_name for k in keep} | {self.device.bound, "stranger"}
        deleted = sorted(name for name in self.device.objects if name not in kept)
        for name in deleted:
            del self.device.objects[name]
        return deleted


def allow_all(ip: IPAddress) -> bool:
    return False


async def resolve_local(host: str, port: int) -> list[IPAddress]:
    return [ipaddress.ip_address("127.0.0.1")]


async def no_sleep(seconds: float) -> None:
    return None


def make_agent(connector: FakeConnector, *, policy: AgentPolicy | None = None) -> Agent:
    policy = policy or AgentPolicy(blocked=allow_all)
    deps = AgentDeps(
        connectors=ConnectorRegistry([connector]),
        policy=policy,
        resolver=resolve_local,
        connect_timeout=2.0,
        check_tools=CheckTools(policy, resolve_local, 2.0, sleep=no_sleep),
    )
    return Agent(deps)


def make_job(
    versions: Versions,
    device: Device | None,
    *,
    material: Material | None = None,
    confirm: str | None = "auto",
    faults: Sequence[Fault] = (),
    kind: str = "fake",
    ip: str | None = "127.0.0.1",
    deadline: datetime | None = None,
    rollback_material: Material | None = None,
    accept_no_rollback: bool = False,
    tls_pins: Sequence[str] = (),
    auto_pin: bool = False,
    force: bool = False,
    service: str = SERVICE,
    port: int = 443,
) -> JobMessage:
    now = datetime.now(UTC)
    if confirm == "auto":
        confirm = None if device is None else device.confirm()
    return JobMessage(
        job_id=uuid.uuid4(),
        trace_id="trace-1",
        issued_at=now,
        deadline=deadline or now + timedelta(minutes=10),
        push=PushPayload(
            target=TargetSpec(
                kind=kind,
                host="device.example",
                port=port,
                ip=ip,
                credential=Secret(CREDENTIAL_CANARY),
                tls_pins=list(tls_pins),
                auto_pin=auto_pin,
            ),
            service=service,
            force=force,
            confirm=confirm,
            material=material or versions.material(),
            postcheck=PostcheckPlan(first_wait=0, intervals=[0, 0]),
            faults=list(faults),
            rollback_material=rollback_material,
            accept_no_rollback=accept_no_rollback,
        ),
    )
