"""Push targets and bindings (M4 WP-2a, approved with AUTH-WP-2 on 2026-12-08).

A target is one device or host in one Site; a binding is one service of a target and the
certificate it should present. Scope follows the target's Site: reading needs ``cert.read``
for that Site, changes need ``target.manage`` (system, tenant and Site administrators).
Targets outside the caller's read scope are 404; readable but not changeable are 403.

Only kinds registered in ``app.connectors.devices`` are accepted (W2-a); their definitions
validate the parameters and the credential. Credentials are write-only: sealed in the vault
(``app.vault.target_credentials``), reported only as set / not set, audited as "updated"
without any value.

A binding's certificate must belong to the target's tenant and be shared by the whole tenant
or linked to the target's Site (W2-b). Writes are audited with before / after values; reads are
not (M1a).
"""

import ipaddress
import uuid
from collections.abc import Iterable, Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from cryptography import x509
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from sqlalchemy import ColumnElement, cast, func, or_, select
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.ext.asyncio import AsyncSession

from app.agent.protocol import InventoryRecord, Outcome
from app.agent.runner import INVENTORY_UNSUPPORTED
from app.api.deps import DB, Ctx, CurrentPrincipal, conflict, forbidden, not_found, unprocessable
from app.api.target_schemas import (
    BindingCreate,
    BindingOut,
    BindingUpdate,
    CredentialIn,
    DeviceKindOut,
    InventoryOut,
    KnownCertificateOut,
    PinInfoOut,
    PinsIn,
    RemovalCheckOut,
    RemovalObjectOut,
    ScopeUsage,
    ServerCheckOut,
    ServerConfirmIn,
    TargetCreate,
    TargetOut,
    TargetUpdate,
)
from app.audit.auditor import Auditor
from app.auth.client_ip import IPAddress
from app.auth.principal import Principal
from app.auth.rbac import Permission
from app.certs.scope import read_filter
from app.checker.hostname import named_for
from app.connectors.base import EMPTY_DETAIL, REPLACED_DETAIL, USED_BY_MAX, find_option
from app.connectors.devices import (
    DefinitionError,
    DeviceDefinition,
    DeviceRegistry,
    credential_bytes,
    credential_public,
    validate_params,
    validate_scope,
)
from app.core.context import AppResources
from app.egress.errors import EgressError
from app.models import (
    Binding,
    BindingCheck,
    Certificate,
    CertificateSite,
    CertVersion,
    Site,
    Target,
    TargetInventory,
)
from app.models.target import SERVER_MAX
from app.probe.target import TargetError, normalize_host, parse_target
from app.push import pin_info
from app.push.binding_check import CHECK_NOT_SET, BindingCheckResult
from app.push.check_address import (
    CheckState,
    check_address,
    check_state,
    server_checks,
    worst_state,
)
from app.push.inventory import InventoryReadResult
from app.push.last_read import Place, Usage, known_certificates, usages
from app.push.pins import PinsFetchResult
from app.push.run import binding_objects, setting_before, store_inventory
from app.push.service import CREDENTIAL_MISSING, IN_PROGRESS, active_job, removable
from app.vault import VaultError
from app.vault.target_credentials import TargetCredentialRef, seal_target_credential

router = APIRouter(tags=["targets"])

P = Permission
TARGET = "target"
BINDING = "binding"
# "SSL Check now" at most this often per binding, or per server of it (WP-4c, M5 WP-4m).
CHECK_INTERVAL = timedelta(seconds=30)
# SSL Check addresses per server for a service without, twice for one server, or together with
# one for the binding.
CONFIRMS_INVALID = "binding_confirms_invalid"


def _devices(request: Request) -> DeviceRegistry:
    resources: AppResources = request.app.state.resources
    return resources.devices


Devices = Annotated[DeviceRegistry, Depends(_devices)]


# --- helpers ---------------------------------------------------------------------------


def _require(principal: Principal, perm: Permission) -> None:
    if perm not in principal.permissions():
        raise forbidden()


def _readable(principal: Principal) -> ColumnElement[bool]:
    return principal.site_filter(P.CERT_READ, Target.tenant_id, Target.site_id)


def target_search(q: str) -> ColumnElement[bool]:
    """Name, host or IP address contains ``q`` (case-insensitive); the list's search box and
    the global search (UI v2 WP-5) use the same condition."""
    return or_(
        Target.name.icontains(q, autoescape=True),
        Target.host.icontains(q, autoescape=True),
        func.host(Target.ip).contains(q, autoescape=True),
    )


def _check_manage(principal: Principal, target: Target) -> None:
    if not principal.can_site(P.TARGET_MANAGE, target.tenant_id, target.site_id):
        raise forbidden()


def _invalid(code: str, fields: Sequence[str]) -> HTTPException:
    """422 naming the offending fields only; submitted values are never echoed."""
    return HTTPException(
        status.HTTP_422_UNPROCESSABLE_CONTENT, {"code": code, "fields": list(fields)}
    )


async def _load_target(
    db: AsyncSession, principal: Principal, target_id: uuid.UUID, *, lock: bool = False
) -> Target:
    query = select(Target).where(Target.id == target_id, _readable(principal))
    if lock:
        query = query.with_for_update()
    target = await db.scalar(query)
    if target is None:
        raise not_found()
    return target


async def _load_binding(
    db: AsyncSession, principal: Principal, binding_id: uuid.UUID
) -> tuple[Binding, Target]:
    row = (
        await db.execute(
            select(Binding, Target)
            .join(Target, Target.id == Binding.target_id)
            .where(Binding.id == binding_id, _readable(principal))
            .with_for_update(of=Binding)
        )
    ).first()
    if row is None:
        raise not_found()
    return row[0], row[1]


async def _site_for_manage(db: AsyncSession, principal: Principal, site_id: uuid.UUID) -> Site:
    """The Site a target is placed in: 404 outside the read scope, 403 without manage."""
    site = await db.get(Site, site_id)
    if site is None or not principal.can_site(P.CERT_READ, site.tenant_id, site.id):
        raise not_found()
    if not principal.can_site(P.TARGET_MANAGE, site.tenant_id, site.id):
        raise forbidden()
    return site


def _definition(devices: DeviceRegistry, kind: str) -> DeviceDefinition:
    definition = devices.get(kind)
    if definition is None:
        raise unprocessable("target_kind_unknown")
    return definition


def _params(definition: DeviceDefinition, data: dict[str, Any]) -> dict[str, Any]:
    try:
        return validate_params(definition, data)
    except DefinitionError as exc:
        raise _invalid("target_params_invalid", exc.fields) from None


def _host(text: str) -> str:
    """An IP literal (canonical form) or an ASCII host name (app.probe rules)."""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    try:
        return normalize_host(text)
    except TargetError:
        raise unprocessable("target_host_invalid") from None


def _is_ip(host: str) -> bool:
    """A host that is an IP literal needs no registered IP: one would only repeat it, or
    contradict it (WP-4c). The registered IP is for a host name, to connect without DNS."""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        return False
    return True


def _ip(text: str) -> IPAddress:
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        raise unprocessable("target_ip_invalid") from None
    if isinstance(ip, ipaddress.IPv6Address) and ip.scope_id:
        raise unprocessable("target_ip_invalid")
    return ip


def _confirm(text: str) -> str:
    try:
        parse_target(text)
    except TargetError:
        raise unprocessable("binding_confirm_invalid") from None
    return text


def _binding_confirm(
    definition: DeviceDefinition | None, service: str, text: str | None
) -> str | None:
    """A binding's own SSL Check address, checked. None for a certificate no client sees (M5
    WP-4n): the check would compare another one and undo a push that worked."""
    if text is None:
        return None
    if definition is not None and service in definition.unseen:
        raise unprocessable("binding_confirm_unseen")
    return _confirm(text)


async def _name_taken(
    db: AsyncSession, tenant_id: uuid.UUID, name: str, exclude: uuid.UUID | None = None
) -> bool:
    query = select(Target.id).where(Target.tenant_id == tenant_id, Target.name == name)
    if exclude is not None:
        query = query.where(Target.id != exclude)
    return await db.scalar(query) is not None


async def _binding_counts(
    db: AsyncSession, target_ids: Sequence[uuid.UUID]
) -> dict[uuid.UUID, int]:
    if not target_ids:
        return {}
    rows = await db.execute(
        select(Binding.target_id, func.count())
        .where(Binding.target_id.in_(target_ids))
        .group_by(Binding.target_id)
    )
    return {target_id: count for target_id, count in rows}


def _target_out(
    target: Target, binding_count: int, pins: pin_info.PinContext | None = None
) -> TargetOut:
    """``pins``: library lookups and expiry rules (``pin_info.context``); without it only the
    stored pin information is shown, with no expiry status."""
    return TargetOut(
        id=target.id,
        tenant_id=target.tenant_id,
        site_id=target.site_id,
        name=target.name,
        kind=target.kind,
        host=target.host,
        port=target.port,
        ip=None if target.ip is None else str(target.ip),
        params=dict(target.params),
        credential_set=target.credential_enc is not None,
        credential_set_at=target.credential_set_at,
        credential_public=dict(target.credential_public or {}),
        tls_pins=list(target.tls_pins),
        tls_pin_info=[PinInfoOut(**row) for row in pin_info.pin_rows(target, pins)],
        tls_pins_auto_at=target.tls_pins_auto_at,
        tls_pins_hold=target.tls_pins_hold,
        ssh_host_key_set=target.ssh_host_key is not None,
        locked_at=target.locked_at,
        lock_code=target.lock_code,
        lock_job_id=target.lock_job_id,
        binding_count=binding_count,
        created_at=target.created_at,
        updated_at=target.updated_at,
    )


async def target_out(db: AsyncSession, principal: Principal, target: Target) -> TargetOut:
    """One target's response (also used by the unlock route, app.api.routes.push)."""
    counts = await _binding_counts(db, [target.id])
    pins = await pin_info.context(db, principal, [target])
    return _target_out(target, counts.get(target.id, 0), pins)


async def _binding_outs(
    db: AsyncSession,
    devices: DeviceRegistry,
    rows: Sequence[tuple[Binding, Target, str]],
) -> list[BindingOut]:
    """Bindings with their SSL Check address and state (WP-4c) and where their scope is used on
    the device (M5 WP-2e, WP-4j): four queries for any number of bindings, not one per
    binding. ``rows`` hold only targets the caller can read."""
    cert_ids = {binding.certificate_id for binding, _, _ in rows}
    current: dict[uuid.UUID, str] = {}
    versions: dict[uuid.UUID, set[str]] = {}
    if cert_ids:
        result = await db.execute(
            select(CertVersion.certificate_id, CertVersion.fingerprint_sha256).where(
                CertVersion.certificate_id.in_(cert_ids)
            )
        )
        for cert_id, fingerprint in result:
            versions.setdefault(cert_id, set()).add(fingerprint)
        result = await db.execute(
            select(Certificate.id, CertVersion.fingerprint_sha256)
            .join(CertVersion, CertVersion.id == Certificate.current_version_id)
            .where(Certificate.id.in_(cert_ids))
        )
        current = {cert_id: fingerprint for cert_id, fingerprint in result}
    used = await usages(
        db,
        {b.id: Place(t.id, t.tenant_id, b.service, b.scope, b.adds_entry) for b, t, _ in rows},
    )
    per_server = await server_checks(db, [b.id for b, _, _ in rows])
    outs = []
    for binding, target, name in rows:
        address = check_address(binding, target, devices.get(target.kind))
        usage = usage_out(used.get(binding.id))

        def state_of(
            check: Binding | BindingCheck, configured: bool, bound: uuid.UUID
        ) -> CheckState:
            return check_state(
                check,
                configured=configured,
                current_fingerprint=current.get(bound),
                version_fingerprints=frozenset(versions.get(bound, ())),
            )

        out = _binding_out(
            binding,
            target,
            name,
            address,
            state_of(binding, address is not None, binding.certificate_id),
            usage,
        )
        checks = [
            ServerCheckOut(
                server=row.server,
                confirm=row.confirm,
                check_state=state_of(row, row.confirm is not None, binding.certificate_id),
                check_result=row.check_result,
                checked_at=row.checked_at,
                observed_fingerprint=row.observed_fingerprint,
                observed_at=row.observed_at,
            )
            for row in per_server.get(binding.id, [])
            if not _left(row.server, usage)
        ]
        outs.append(_with_checks(out, checks) if checks else out)
    return outs


def _left(server: str, usage: ScopeUsage | None) -> bool:
    """The last read lists every user of the scope, and ``server`` is not one any more."""
    return usage is not None and server not in usage.used_by and len(usage.used_by) < USED_BY_MAX


def _with_checks(out: BindingOut, checks: list[ServerCheckOut]) -> BindingOut:
    """M5 WP-4m: the binding's own state is made of its servers'."""
    state = worst_state([CheckState(c.check_state) for c in checks])
    set_up = [c for c in checks if c.confirm is not None]
    times = [c.checked_at for c in set_up if c.checked_at is not None]
    return out.model_copy(
        update={
            "checks": checks,
            "check_state": state,
            "check_result": next((c.check_result for c in set_up if c.check_state == state), None),
            "checked_at": min(times, default=None) if len(times) == len(set_up) else None,
        }
    )


def usage_out(usage: Usage | None) -> ScopeUsage | None:
    """Also used by the push jobs (app.api.routes.push)."""
    if usage is None:
        return None
    return ScopeUsage(
        used_by=usage.used_by,
        read_at=usage.read_at,
        addresses=usage.addresses,
        client_sni=usage.client_sni,
        profiles=usage.profiles,
        is_default=usage.is_default,
        certificates=usage.certificates,
    )


def _binding_out(
    binding: Binding,
    target: Target,
    certificate_name: str,
    address: str | None,
    state: CheckState,
    usage: ScopeUsage | None,
) -> BindingOut:
    return BindingOut(
        id=binding.id,
        tenant_id=binding.tenant_id,
        target_id=target.id,
        target_name=target.name,
        target_kind=target.kind,
        site_id=target.site_id,
        service=binding.service,
        scope=binding.scope,
        adds_entry=binding.adds_entry is not None,
        shared_store=binding.shared_store,
        certificate_id=binding.certificate_id,
        certificate_name=certificate_name,
        confirm=binding.confirm,
        check_address=address,
        check_state=state,
        check_result=binding.check_result,
        checked_at=binding.checked_at,
        current_version_id=binding.current_version_id,
        observed_fingerprint=binding.observed_fingerprint,
        observed_at=binding.observed_at,
        agent_id=binding.agent_id,
        created_at=binding.created_at,
        updated_at=binding.updated_at,
        usage=usage,
    )


async def _server_confirms(
    db: AsyncSession,
    definition: DeviceDefinition | None,
    target: Target,
    service: str,
    scope: dict[str, Any],
    adds_entry: str | None,
    given: Sequence[ServerConfirmIn],
) -> dict[str, str | None]:
    """Server -> its SSL Check address, checked (M5 WP-4m). Only the servers the target's last
    read lists for the scope: another name would never be the certificate's."""
    if not given:
        return {}
    if definition is None or service not in definition.checks_per_server:
        raise unprocessable(CONFIRMS_INVALID)
    names = {g.server for g in given}
    if len(names) != len(given):
        raise unprocessable(CONFIRMS_INVALID)
    place = Place(target.id, target.tenant_id, service, scope, adds_entry)
    usage = (await usages(db, {target.id: place})).get(target.id)
    if usage is None or not names <= set(usage.used_by):
        raise unprocessable("binding_server_unknown")
    return {g.server: None if g.confirm is None else _confirm(g.confirm) for g in given}


async def _entry_free(
    db: AsyncSession, target: Target, service: str, scope: dict[str, Any], adds_entry: str
) -> None:
    """M5 WP-4k (K-3): the last read must list the entries the new one goes beside, and none with
    its number. The push asks the device again."""
    row = await _inventory_row(db, target)
    options = (
        [] if row is None else InventoryRecord.model_validate(row.data).scopes.get(service, [])
    )
    option = find_option(options, scope, adds_entry)
    if option is None:
        raise unprocessable("binding_entry_list_unknown")
    if option.scope == scope:
        raise conflict("binding_entry_taken")


async def _addresses_named(
    db: AsyncSession, cert: Certificate, addresses: Iterable[str | None]
) -> None:
    """M5 WP-4k (K-5): the device picks an added certificate by the name the client asks for, so
    an address without a domain of the certificate would check another one."""
    hosts = [parse_target(address).host for address in addresses if address is not None]
    if not hosts:
        return
    der = await db.scalar(
        select(CertVersion.leaf_der).where(
            CertVersion.id == cert.current_version_id, CertVersion.tenant_id == cert.tenant_id
        )
    )
    if der is None:
        return  # Nothing to push yet; the push checks its version again.
    leaf = x509.load_der_x509_certificate(der)
    if not all(named_for(leaf, host) for host in hosts):
        raise unprocessable("binding_confirm_name")


async def _store_server_confirms(
    db: AsyncSession, binding: Binding, confirms: dict[str, str | None]
) -> dict[str, str | None]:
    """Make ``confirms`` the binding's addresses per server; returns the ones before. A changed
    address starts without a last check: that one was made somewhere else."""
    rows = {r.server: r for r in (await server_checks(db, [binding.id])).get(binding.id, [])}
    before = {name: row.confirm for name, row in rows.items()}
    for name, row in rows.items():
        if name not in confirms or confirms[name] != row.confirm:
            await db.delete(row)
    await db.flush()
    for name, confirm in confirms.items():
        if name not in before or before[name] != confirm:
            db.add(
                BindingCheck(
                    binding_id=binding.id,
                    server=name,
                    tenant_id=binding.tenant_id,
                    confirm=confirm,
                )
            )
    await db.flush()
    return before


def _audited(confirms: dict[str, str | None]) -> list[dict[str, str | None]]:
    """For the audit record: names of servers are values there, never keys."""
    return [{"server": name, "confirm": confirms[name]} for name in sorted(confirms)]


async def _certificate_for(
    db: AsyncSession, principal: Principal, target: Target, certificate_id: uuid.UUID
) -> Certificate:
    """W2-b: the certificate must be readable, in the target's tenant, and shared by the whole
    tenant or linked to the target's Site."""
    cert = await db.scalar(
        select(Certificate).where(Certificate.id == certificate_id, read_filter(principal))
    )
    if cert is None:
        raise not_found()
    if cert.tenant_id != target.tenant_id:
        raise unprocessable("binding_certificate_out_of_scope")
    sites = set(
        await db.scalars(
            select(CertificateSite.site_id).where(CertificateSite.certificate_id == cert.id)
        )
    )
    if sites and target.site_id not in sites:
        raise unprocessable("binding_certificate_out_of_scope")
    return cert


async def _certificates_fit_site(db: AsyncSession, target: Target, site_id: uuid.UUID) -> bool:
    """Whether every certificate bound on ``target`` may be used in ``site_id`` (W2-b)."""
    linked_elsewhere = await db.scalar(
        select(Binding.id)
        .where(
            Binding.target_id == target.id,
            select(CertificateSite.site_id)
            .where(CertificateSite.certificate_id == Binding.certificate_id)
            .exists(),
            ~select(CertificateSite.site_id)
            .where(
                CertificateSite.certificate_id == Binding.certificate_id,
                CertificateSite.site_id == site_id,
            )
            .exists(),
        )
        .limit(1)
    )
    return linked_elsewhere is None


def _audit_value(value: Any) -> Any:
    if isinstance(value, uuid.UUID | ipaddress.IPv4Address | ipaddress.IPv6Address):
        return str(value)
    return value


# --- device kinds ----------------------------------------------------------------------


@router.get("/api/device-kinds", response_model=list[DeviceKindOut])
async def list_device_kinds(principal: CurrentPrincipal, devices: Devices) -> list[DeviceKindOut]:
    """Registered kinds of device with their parameter and credential formats (JSON Schema)."""
    _require(principal, P.CERT_READ)
    return [
        DeviceKindOut(
            kind=d.kind,
            default_port=d.default_port,
            services=list(d.services),
            params=d.params.model_json_schema(),
            credential=d.credential.model_json_schema(),
            management_service=d.management_service,
            removable_services=sorted(s for s in d.services if removable(d, s)),
            remove_when_unused=sorted(d.remove_when_unused),
            scopes={s: m.model_json_schema() for s, m in d.scopes.items()},
            checks_per_server=list(d.checks_per_server),
            adds_entry=dict(d.adds_entry),
            shared_places=dict(d.shared_places),
            unseen=list(d.unseen),
            inventory=d.inventory,
        )
        for d in (devices.get(k) for k in sorted(devices.kinds()))
        if d is not None
    ]


# --- targets ---------------------------------------------------------------------------


@router.get("/api/targets", response_model=list[TargetOut])
async def list_targets(
    principal: CurrentPrincipal,
    db: DB,
    tenant_id: uuid.UUID | None = None,
    site_id: uuid.UUID | None = None,
    kind: Annotated[str | None, Query(max_length=32)] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> list[TargetOut]:
    _require(principal, P.CERT_READ)
    query = select(Target).where(_readable(principal))
    if q and q.strip():
        query = query.where(target_search(q.strip()))
    if tenant_id is not None:
        query = query.where(Target.tenant_id == tenant_id)
    if site_id is not None:
        query = query.where(Target.site_id == site_id)
    if kind is not None:
        query = query.where(Target.kind == kind)
    targets = list(await db.scalars(query.order_by(Target.tenant_id, Target.name)))
    counts = await _binding_counts(db, [t.id for t in targets])
    pins = await pin_info.context(db, principal, targets)
    return [_target_out(t, counts.get(t.id, 0), pins) for t in targets]


@router.get("/api/targets/{target_id}", response_model=TargetOut)
async def get_target(target_id: uuid.UUID, principal: CurrentPrincipal, db: DB) -> TargetOut:
    _require(principal, P.CERT_READ)
    target = await _load_target(db, principal, target_id)
    return await target_out(db, principal, target)


@router.post("/api/targets", response_model=TargetOut, status_code=status.HTTP_201_CREATED)
async def create_target(
    body: TargetCreate, principal: CurrentPrincipal, db: DB, ctx: Ctx, devices: Devices
) -> TargetOut:
    async with Auditor(ctx, principal).action(db, "target.create", object_type=TARGET) as rec:
        rec.details = {"name": body.name, "kind": body.kind}
        _require(principal, P.TARGET_MANAGE)
        site = await _site_for_manage(db, principal, body.site_id)
        rec.tenant_id, rec.site_id = site.tenant_id, site.id
        definition = _definition(devices, body.kind)
        params = _params(definition, body.params)
        host = _host(body.host)
        ip = None if body.ip is None else _ip(body.ip)
        if _is_ip(host):
            ip = None
        if await _name_taken(db, site.tenant_id, body.name):
            raise conflict("target_name_taken")
        target = Target(
            tenant_id=site.tenant_id,
            site_id=site.id,
            name=body.name,
            kind=definition.kind,
            host=host,
            port=body.port or definition.default_port,
            ip=ip,
            params=params,
        )
        db.add(target)
        await db.flush()
        await db.refresh(target)
        rec.object_id = target.id
        rec.details.update(
            {
                "host": target.host,
                "port": target.port,
                "ip": _audit_value(target.ip),
                "params": params,
            }
        )
    return _target_out(target, 0)


@router.patch("/api/targets/{target_id}", response_model=TargetOut)
async def update_target(
    target_id: uuid.UUID,
    body: TargetUpdate,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    devices: Devices,
) -> TargetOut:
    async with Auditor(ctx, principal).action(
        db, "target.update", object_type=TARGET, object_id=target_id
    ) as rec:
        _require(principal, P.TARGET_MANAGE)
        target = await _load_target(db, principal, target_id, lock=True)
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {"name": target.name}
        _check_manage(principal, target)
        fields = body.model_fields_set
        updates: dict[str, Any] = {}
        if body.site_id is not None and body.site_id != target.site_id:
            site = await _site_for_manage(db, principal, body.site_id)
            if site.tenant_id != target.tenant_id:
                # A target never moves to another tenant.
                raise not_found()
            # Records for both Sites, so each Site's administrators see the move.
            rec.site_ids = [target.site_id, site.id]
            if not await _certificates_fit_site(db, target, site.id):
                raise unprocessable("binding_certificate_out_of_scope")
            updates["site_id"] = site.id
        if body.name is not None and body.name != target.name:
            if await _name_taken(db, target.tenant_id, body.name, exclude=target.id):
                raise conflict("target_name_taken")
            updates["name"] = body.name
        if body.host is not None:
            updates["host"] = _host(body.host)
        if body.port is not None:
            updates["port"] = body.port
        if "ip" in fields:
            updates["ip"] = None if body.ip is None else _ip(body.ip)
        if _is_ip(updates.get("host", target.host)):
            # The host is already the address to connect to (WP-4c).
            updates["ip"] = None
        if body.params is not None:
            updates["params"] = _params(_definition(devices, target.kind), body.params)
        changes: dict[str, dict[str, Any]] = {}
        for key, value in updates.items():
            old = getattr(target, key)
            if old != value:
                changes[key] = {"old": _audit_value(old), "new": _audit_value(value)}
                setattr(target, key, value)
        if target.tls_pins and changes.keys() & {"host", "port", "ip"}:
            # WP-4t (T-9): another device may answer there, so its certificate is not trusted
            # until a person sets the pins again.
            target.tls_pins_hold = True
        rec.details["changes"] = changes
        await db.flush()
        await db.refresh(target)
    return await target_out(db, principal, target)


@router.delete("/api/targets/{target_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_target(
    target_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> Response:
    """Deletes its bindings too. Refused while a push job is queued or running; push records
    keep a snapshot of the target's name (W2-h)."""
    async with Auditor(ctx, principal).action(
        db, "target.delete", object_type=TARGET, object_id=target_id
    ) as rec:
        _require(principal, P.TARGET_MANAGE)
        target = await _load_target(db, principal, target_id, lock=True)
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        _check_manage(principal, target)
        services = list(
            await db.scalars(
                select(Binding.service)
                .where(Binding.target_id == target.id)
                .order_by(Binding.service)
            )
        )
        rec.details = {"name": target.name, "kind": target.kind, "bindings": services}
        if await active_job(db, target.id) is not None:
            raise conflict(IN_PROGRESS)
        await db.delete(target)
        await db.flush()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.put("/api/targets/{target_id}/credential", status_code=status.HTTP_204_NO_CONTENT)
async def set_credential(
    target_id: uuid.UUID,
    body: CredentialIn,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    devices: Devices,
) -> Response:
    """Write the device credential. Secret fields are never returned; the fields that are not
    secret (e.g. the Proxmox VE token ID) are also kept in clear to show and prefill (WP-4c).
    The audit records only that it was replaced and which public fields it has (names only)."""
    async with Auditor(ctx, principal).action(
        db, "target.credential_update", object_type=TARGET, object_id=target_id
    ) as rec:
        _require(principal, P.TARGET_MANAGE)
        target = await _load_target(db, principal, target_id, lock=True)
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {"name": target.name, "replaced": target.credential_enc is not None}
        _check_manage(principal, target)
        definition = _definition(devices, target.kind)
        if ctx.vault is None:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "vault_unavailable")
        try:
            public = credential_public(definition, body.credential)
            plain = credential_bytes(definition, body.credential)
        except DefinitionError as exc:
            raise _invalid("target_credential_invalid", exc.fields) from None
        rec.details["public_fields"] = sorted(public)
        try:
            ref = TargetCredentialRef(tenant_id=target.tenant_id, target_id=target.id)
            target.credential_enc = seal_target_credential(ctx.vault, ref, plain)
        except VaultError:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, "vault_unavailable") from None
        finally:
            plain[:] = bytes(len(plain))
        target.credential_set_at = datetime.now(UTC)
        target.credential_public = public or None
        await db.flush()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# --- management certificate pins (M4-Q16, WP-5a) ----------------------------------------


@router.post("/api/targets/{target_id}/pins/fetch", response_model=PinsFetchResult)
async def fetch_pins(
    target_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> PinsFetchResult:
    """What the management API presents now, read by the worker (one TLS handshake, no
    credential sent). Nothing is pinned: the person confirms with ``PUT .../pins``. Audited,
    because it connects to the device."""
    async with Auditor(ctx, principal).action(
        db, "target.pins_fetch", object_type=TARGET, object_id=target_id
    ) as rec:
        _require(principal, P.TARGET_MANAGE)
        target = await _load_target(db, principal, target_id)
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {"name": target.name, "host": target.host, "port": target.port}
        _check_manage(principal, target)
        try:
            result = PinsFetchResult.model_validate(await ctx.egress.fetch_pins(target.id))
        except EgressError as exc:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, exc.code) from None
        rec.details["fingerprints"] = sorted(
            {a.fingerprint for a in result.addresses if a.fingerprint is not None}
        )
        if result.error is not None:
            rec.details["error"] = result.error
        # Remember what each fingerprint is, for the pins table (M5 WP-2c, P-b). The row is
        # locked only now, not while the worker reads the device.
        await db.refresh(target, with_for_update=True)
        info = pin_info.after_fetch(
            target.tls_pin_info,
            target.tls_pins,
            ((a.fingerprint, a.subject, a.issuer, a.not_after) for a in result.addresses),
        )
        if info != target.tls_pin_info:
            target.tls_pin_info = info
            await db.flush()
    return result


@router.put("/api/targets/{target_id}/pins", response_model=TargetOut)
async def set_pins(
    target_id: uuid.UUID, body: PinsIn, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> TargetOut:
    """Replace the pinned management certificate fingerprints. Refused while a push job is
    queued or running: that job's outcome sets the pins (M4-Q16)."""
    async with Auditor(ctx, principal).action(
        db, "target.pins_update", object_type=TARGET, object_id=target_id
    ) as rec:
        _require(principal, P.TARGET_MANAGE)
        target = await _load_target(db, principal, target_id, lock=True)
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {"name": target.name}
        _check_manage(principal, target)
        if await active_job(db, target.id) is not None:
            raise conflict(IN_PROGRESS)
        pins = list(dict.fromkeys(body.pins))
        rec.details["tls_pins"] = {"old": list(target.tls_pins), "new": pins}
        target.tls_pins = pins
        # Only what is still pinned keeps its information (P-b); nothing comes from the body.
        target.tls_pin_info = pin_info.kept(target.tls_pin_info, pins)
        # A person looked at them (WP-4t): the notice goes, later changes are followed again.
        target.tls_pins_auto_at, target.tls_pins_hold = None, False
        await db.flush()
        await db.refresh(target)
    return await target_out(db, principal, target)


# --- what the device offers (M5 WP-2b, approved 2026-12-18) ------------------------------


async def _inventory_row(db: AsyncSession, target: Target) -> TargetInventory | None:
    return await db.scalar(
        select(TargetInventory).where(
            TargetInventory.target_id == target.id,
            TargetInventory.tenant_id == target.tenant_id,
        )
    )


@router.get("/api/targets/{target_id}/inventory", response_model=InventoryOut)
async def get_inventory(
    target_id: uuid.UUID, principal: CurrentPrincipal, db: DB, devices: Devices
) -> InventoryOut:
    """The target's last read of its scope options and certificate objects (W2b-c). A read
    of stored data: not audited (M1a)."""
    target = await _load_target(db, principal, target_id)
    definition = devices.get(target.kind)
    row = await _inventory_row(db, target)
    data = None if row is None else row.data
    return InventoryOut(
        supported=definition is not None and definition.inventory,
        read_at=None if row is None else row.read_at,
        inventory=data,
        certificates=await _known_certificates(db, principal, target, data),
    )


async def _known_certificates(
    db: AsyncSession, principal: Principal, target: Target, data: dict[str, Any] | None
) -> list[KnownCertificateOut]:
    known = await known_certificates(db, principal, target, data)
    return [KnownCertificateOut.model_validate(item) for item in known]


@router.post("/api/targets/{target_id}/inventory", response_model=InventoryOut)
async def read_inventory(
    target_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx, devices: Devices
) -> InventoryOut:
    """Have the agent read what the device offers now (``discover`` job, W2b-a) and keep it.
    Needs ``target.manage``: the agent logs in with the target's credential. Audited as
    ``target.discover``, success or failure; a device failure answers 502 with the code and,
    when the Connector gave one, its reason."""
    async with Auditor(ctx, principal).action(
        db, "target.discover", object_type=TARGET, object_id=target_id
    ) as rec:
        _require(principal, P.TARGET_MANAGE)
        target = await _load_target(db, principal, target_id)
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {"name": target.name, "host": target.host, "port": target.port}
        _check_manage(principal, target)
        definition = devices.get(target.kind)
        if definition is None or not definition.inventory:
            raise unprocessable(INVENTORY_UNSUPPORTED)
        if target.credential_enc is None:
            raise unprocessable(CREDENTIAL_MISSING)
        # One job at a time per target: no read while a push or removal runs.
        if await active_job(db, target.id) is not None:
            raise conflict(IN_PROGRESS)
        try:
            answer = InventoryReadResult.model_validate(
                await ctx.egress.read_inventory(target.id, ctx.trace_id)
            )
        except EgressError as exc:
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, exc.code) from None
        rec.details["outcome"] = answer.outcome.value
        if answer.outcome is not Outcome.SUCCESS or answer.inventory is None:
            code = answer.code or answer.outcome.value
            rec.reason = code
            if answer.reason is None:
                raise HTTPException(status.HTTP_502_BAD_GATEWAY, code)
            rec.details["device_reason"] = answer.reason
            raise HTTPException(
                status.HTTP_502_BAD_GATEWAY, {"code": code, "reason": answer.reason}
            )
        rec.details["counts"] = {
            "scopes": {s: len(o) for s, o in answer.inventory.scopes.items()},
            "objects": len(answer.inventory.objects),
        }
        if answer.inventory.truncated:
            rec.details["truncated"] = True
        now = datetime.now(UTC)
        await store_inventory(db, target, answer.inventory, now, principal.user.id)
        data = answer.inventory.model_dump(mode="json")
        certificates = await _known_certificates(db, principal, target, data)
    return InventoryOut(supported=True, read_at=now, inventory=data, certificates=certificates)


def _removal_check(
    binding: Binding, data: dict[str, Any], objects: Sequence[str]
) -> tuple[bool, str | None, bool, list[RemovalObjectOut]]:
    """(removable, reason, scope found, objects) from a stored read."""
    record = InventoryRecord.model_validate(data)
    option = next(
        (o for o in record.scopes.get(binding.service, []) if o.scope == binding.scope), None
    )
    bound = option is not None and option.details.get("certificate") in objects
    found = {o.name: o for o in record.objects}
    out = [
        RemovalObjectOut(name=name, present=False)
        if name not in found
        else RemovalObjectOut(
            name=name,
            present=True,
            references=found[name].references,
            used_by=list(found[name].used_by),
        )
        for name in objects
    ]
    in_use = any(o.present and (o.used_by or o.references not in (None, 0)) for o in out)
    reason = "still_bound" if bound else "still_used" if in_use else None
    return reason is None, reason, option is not None, out


def _on_device(data: dict[str, Any], name: str) -> bool:
    """The certificate object was there at the stored read (assumed so when that read is cut)."""
    record = InventoryRecord.model_validate(data)
    return record.truncated or any(o.name == name for o in record.objects)


def _group_there(binding: Binding, data: dict[str, Any], group: str) -> bool:
    """The certificate group was there at the stored read (FortiADC), as ``_on_device``."""
    record = InventoryRecord.model_validate(data)
    options = record.scopes.get(binding.service, [])
    return record.truncated or any(o.scope.get("group") == group for o in options)


def _group_has_others(binding: Binding, data: dict[str, Any], before: str) -> bool:
    """The certificate group the push created holds certificates by now that the group ``before``
    it does not (FortiADC): it cannot be taken away without what they serve. No two groups of a
    device have one name."""

    def group(scope: Mapping[str, Any]) -> dict[str, Any]:
        return {name: value for name, value in scope.items() if name != "member"}

    options = InventoryRecord.model_validate(data).scopes.get(binding.service, [])
    held = {o.details.get("certificate") for o in options if o.scope.get("group") == before}
    return any(
        o.scope != binding.scope
        and group(o.scope) == group(binding.scope)
        and o.details.get("certificate") not in held
        for o in options
    )


@router.get("/api/bindings/{binding_id}/removal", response_model=RemovalCheckOut)
async def get_removal_check(
    binding_id: uuid.UUID, principal: CurrentPrincipal, db: DB, devices: Devices
) -> RemovalCheckOut:
    """Before deleting a binding: can its certificate also be removed from the device, as
    far as the last read tells (W2b-b)? Not audited (a read of stored data)."""
    binding, target = await _load_binding(db, principal, binding_id)
    definition = devices.get(target.kind)
    if definition is None or not removable(definition, binding.service):
        return RemovalCheckOut(mode="unsupported")
    if binding.service in definition.factory_objects:
        return RemovalCheckOut(mode="factory")
    objects = await binding_objects(db, binding.id)
    before = await setting_before(db, definition, binding, objects)
    restore_object = None if before is None else before.object_name
    restore_group = None if before is None else before.details.get(REPLACED_DETAIL)
    restore_empty = before is not None and EMPTY_DETAIL in before.details
    row = await _inventory_row(db, target)
    if row is None:
        return RemovalCheckOut(
            mode="unused",
            restore_object=restore_object,
            restore_group=restore_group,
            restore_empty=restore_empty,
            objects=[RemovalObjectOut(name=n, present=False) for n in objects],
        )
    ok, reason, scope_found, out = _removal_check(binding, row.data, objects)
    mode = "unused"
    if reason == "still_bound" and binding.adds_entry is not None:
        # WP-4k: only the entry the push added goes away; its group too when that was created
        # for it and holds nothing else of its own (WP-4p).
        mode, ok, reason = "take_back", True, None
        if restore_group is not None and _group_has_others(binding, row.data, restore_group):
            restore_group = None
    elif reason == "still_bound" and restore_empty:
        # WP-4n: the setting names no certificate again, as before the push.
        mode, ok, reason = "restore", True, None
    elif reason == "still_bound" and restore_object is not None:
        # WP-4c: the place gets back what it used before; other uses keep the certificate.
        mode = "restore"
        reason = None
        if restore_group is not None:
            # WP-4p: the group from before is used again, with the certificates it has now.
            if not _group_there(binding, row.data, restore_group):
                reason = "previous_gone"
            elif _group_has_others(binding, row.data, restore_group):
                reason = "group_shared"
        elif not _on_device(row.data, restore_object):
            reason = "previous_gone"
        ok = reason is None
    return RemovalCheckOut(
        mode=mode,
        read_at=row.read_at,
        removable=ok,
        reason=reason,
        restore_object=restore_object,
        restore_group=restore_group,
        restore_empty=restore_empty,
        scope_found=scope_found,
        objects=out,
    )


# --- bindings --------------------------------------------------------------------------


async def _bindings(
    db: AsyncSession,
    principal: Principal,
    devices: DeviceRegistry,
    *conditions: ColumnElement[bool],
) -> list[BindingOut]:
    rows = await db.execute(
        select(Binding, Target, Certificate.name)
        .join(Target, Target.id == Binding.target_id)
        .join(Certificate, Certificate.id == Binding.certificate_id)
        .where(_readable(principal), *conditions)
        .order_by(Target.name, Binding.service)
    )
    return await _binding_outs(db, devices, [(b, t, name) for b, t, name in rows])


async def _one_binding_out(
    db: AsyncSession, devices: DeviceRegistry, binding: Binding, target: Target
) -> BindingOut:
    name = await db.scalar(select(Certificate.name).where(Certificate.id == binding.certificate_id))
    return (await _binding_outs(db, devices, [(binding, target, name or "")]))[0]


@router.get("/api/targets/{target_id}/bindings", response_model=list[BindingOut])
async def list_target_bindings(
    target_id: uuid.UUID, principal: CurrentPrincipal, db: DB, devices: Devices
) -> list[BindingOut]:
    _require(principal, P.CERT_READ)
    target = await _load_target(db, principal, target_id)
    return await _bindings(db, principal, devices, Binding.target_id == target.id)


@router.get("/api/certificates/{certificate_id}/bindings", response_model=list[BindingOut])
async def list_certificate_bindings(
    certificate_id: uuid.UUID, principal: CurrentPrincipal, db: DB, devices: Devices
) -> list[BindingOut]:
    """Where a certificate is bound, limited to the targets the caller can read."""
    _require(principal, P.CERT_READ)
    cert = await db.scalar(
        select(Certificate.id).where(Certificate.id == certificate_id, read_filter(principal))
    )
    if cert is None:
        raise not_found()
    return await _bindings(db, principal, devices, Binding.certificate_id == cert)


@router.post(
    "/api/targets/{target_id}/bindings",
    response_model=BindingOut,
    status_code=status.HTTP_201_CREATED,
)
async def create_binding(
    target_id: uuid.UUID,
    body: BindingCreate,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    devices: Devices,
) -> BindingOut:
    async with Auditor(ctx, principal).action(db, "binding.create", object_type=BINDING) as rec:
        _require(principal, P.TARGET_MANAGE)
        target = await _load_target(db, principal, target_id, lock=True)
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {"target_id": str(target.id), "target": target.name, "service": body.service}
        _check_manage(principal, target)
        definition = _definition(devices, target.kind)
        if body.service not in definition.services:
            raise unprocessable("binding_service_unsupported")
        try:
            scope = validate_scope(definition, body.service, body.scope)
        except DefinitionError as exc:
            raise _invalid("binding_scope_invalid", exc.fields) from None
        rec.details["scope"] = scope
        adds_entry = None
        if body.adds_entry:
            rec.details["adds_entry"] = True
            adds_entry = definition.adds_entry.get(body.service)
            if adds_entry is None:
                raise unprocessable("binding_adds_entry_unsupported")
        if body.shared_store:
            rec.details["shared_store"] = True
            place = definition.shared_places.get(body.service)
            if place is None or scope.get(place[0]) == place[1]:
                raise unprocessable("binding_shared_store_unsupported")
        cert = await _certificate_for(db, principal, target, body.certificate_id)
        confirm = _binding_confirm(definition, body.service, body.confirm)
        if confirm is not None and body.confirms:
            raise unprocessable(CONFIRMS_INVALID)
        confirms = await _server_confirms(
            db, definition, target, body.service, scope, adds_entry, body.confirms
        )
        taken = await db.scalar(
            select(Binding.id).where(
                Binding.target_id == target.id,
                Binding.service == body.service,
                # JSONB equality: the same scope whatever the order of its keys (W1-b).
                Binding.scope == cast(scope, JSONB),
            )
        )
        if taken is not None:
            raise conflict("binding_service_taken")
        if adds_entry is not None:
            await _entry_free(db, target, body.service, scope, adds_entry)
            await _addresses_named(db, cert, [confirm, *confirms.values()])
        binding = Binding(
            tenant_id=target.tenant_id,
            target_id=target.id,
            service=body.service,
            scope=scope,
            adds_entry=adds_entry,
            shared_store=body.shared_store,
            certificate_id=cert.id,
            confirm=confirm,
        )
        db.add(binding)
        await db.flush()
        await _store_server_confirms(db, binding, confirms)
        await db.refresh(binding)
        rec.object_id = binding.id
        rec.details.update(
            {"certificate_id": str(cert.id), "certificate": cert.name, "confirm": confirm}
        )
        if confirms:
            rec.details["confirms"] = _audited(confirms)
    return await _one_binding_out(db, devices, binding, target)


@router.patch("/api/bindings/{binding_id}", response_model=BindingOut)
async def update_binding(
    binding_id: uuid.UUID,
    body: BindingUpdate,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    devices: Devices,
) -> BindingOut:
    async with Auditor(ctx, principal).action(
        db, "binding.update", object_type=BINDING, object_id=binding_id
    ) as rec:
        _require(principal, P.TARGET_MANAGE)
        binding, target = await _load_binding(db, principal, binding_id)
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {
            "target": target.name,
            "service": binding.service,
            "scope": binding.scope,
            "certificate_id": str(binding.certificate_id),
        }
        _check_manage(principal, target)
        changes: dict[str, dict[str, Any]] = {}
        if body.certificate_id is not None and body.certificate_id != binding.certificate_id:
            cert = await _certificate_for(db, principal, target, body.certificate_id)
            changes["certificate_id"] = {"old": str(binding.certificate_id), "new": str(cert.id)}
            binding.certificate_id = cert.id
            rec.details["certificate_id"] = str(cert.id)
            # The current version was one of the previous certificate's versions.
            binding.current_version_id = None
        if "confirm" in body.model_fields_set:
            confirm = _binding_confirm(devices.get(target.kind), binding.service, body.confirm)
            if confirm is not None and body.confirms:
                raise unprocessable(CONFIRMS_INVALID)
            if confirm != binding.confirm:
                changes["confirm"] = {"old": binding.confirm, "new": confirm}
                binding.confirm = confirm
        confirms: dict[str, str | None] | None = None
        if body.confirms is not None:
            confirms = await _server_confirms(
                db,
                devices.get(target.kind),
                target,
                binding.service,
                binding.scope,
                binding.adds_entry,
                body.confirms,
            )
        elif binding.confirm is not None and "confirm" in changes:
            confirms = {}  # One address for the whole binding again.
        if confirms is not None:
            before = await _store_server_confirms(db, binding, confirms)
            if before != confirms:
                changes["confirms"] = {"old": _audited(before), "new": _audited(confirms)}
            if confirms and binding.confirm is not None:
                changes["confirm"] = {"old": binding.confirm, "new": None}
                binding.confirm = None
        rec.details["changes"] = changes
        await db.flush()
        if binding.adds_entry is not None and changes:
            bound = await db.get_one(Certificate, binding.certificate_id)
            rows = (await server_checks(db, [binding.id])).get(binding.id, [])
            await _addresses_named(db, bound, [binding.confirm, *(r.confirm for r in rows)])
        await db.refresh(binding)
    return await _one_binding_out(db, devices, binding, target)


@router.delete("/api/bindings/{binding_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_binding(
    binding_id: uuid.UUID, principal: CurrentPrincipal, db: DB, ctx: Ctx
) -> Response:
    async with Auditor(ctx, principal).action(
        db, "binding.delete", object_type=BINDING, object_id=binding_id
    ) as rec:
        _require(principal, P.TARGET_MANAGE)
        binding, target = await _load_binding(db, principal, binding_id)
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {
            "target": target.name,
            "service": binding.service,
            "scope": binding.scope,
            "certificate_id": str(binding.certificate_id),
        }
        _check_manage(principal, target)
        if await active_job(db, target.id) is not None:
            raise conflict(IN_PROGRESS)
        await db.delete(binding)
        await db.flush()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/api/bindings/{binding_id}/check", response_model=BindingOut)
async def check_binding(
    binding_id: uuid.UUID,
    principal: CurrentPrincipal,
    db: DB,
    ctx: Ctx,
    devices: Devices,
    server: Annotated[str | None, Query(min_length=1, max_length=SERVER_MAX)] = None,
) -> BindingOut:
    """ "SSL Check now" (WP-4c, F-6): the worker makes one read-only TLS handshake to the
    binding's SSL Check address (no credential, nothing changed on the device) and the result is
    stored on the binding. Needs ``push.execute`` (C-2): it connects to the customer's device.
    Audited, success or failure. With ``server`` (M5 WP-4m): that server's address only."""
    async with Auditor(ctx, principal).action(
        db, "binding.check", object_type=BINDING, object_id=binding_id
    ) as rec:
        _require(principal, P.PUSH_EXECUTE)
        row = (
            await db.execute(
                select(Binding, Target)
                .join(Target, Target.id == Binding.target_id)
                .where(Binding.id == binding_id, _readable(principal))
            )
        ).first()
        if row is None:
            raise not_found()
        binding, target = row[0], row[1]
        rec.tenant_id, rec.site_id = target.tenant_id, target.site_id
        rec.details = {
            "target": target.name,
            "service": binding.service,
            "scope": binding.scope,
            "certificate_id": str(binding.certificate_id),
        }
        if not principal.can_site(P.PUSH_EXECUTE, target.tenant_id, target.site_id):
            raise forbidden()
        measured_on: Binding | BindingCheck = binding
        if server is None:
            address = check_address(binding, target, devices.get(target.kind))
        else:
            rec.details["server"] = server
            check = await db.get(BindingCheck, (binding.id, server))
            address = None if check is None else check.confirm
            measured_on = check or binding
        if address is None:
            raise unprocessable(CHECK_NOT_SET)
        rec.details["address"] = address
        now = datetime.now(UTC)
        if measured_on.checked_at is not None and now - measured_on.checked_at < CHECK_INTERVAL:
            raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "binding_check_too_soon")
        if await active_job(db, target.id) is not None:
            # The push checks the address itself.
            raise conflict(IN_PROGRESS)
        try:
            result = BindingCheckResult.model_validate(
                await ctx.egress.check_binding(binding.id, server)
            )
        except EgressError as exc:
            if exc.code == CHECK_NOT_SET:
                raise unprocessable(CHECK_NOT_SET) from None
            raise HTTPException(status.HTTP_503_SERVICE_UNAVAILABLE, exc.code) from None
        fingerprint, outcome = result.measured()
        now = datetime.now(UTC)
        measured_on.check_result = outcome
        measured_on.checked_at = now
        if fingerprint is not None:
            measured_on.observed_fingerprint = fingerprint
            measured_on.observed_at = now
        rec.details.update({"result": outcome, "fingerprint": fingerprint})
        await db.flush()
        await db.refresh(binding)
    return await _one_binding_out(db, devices, binding, target)
