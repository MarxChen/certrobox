"""Certificate download API (M2 WP-4): public formats, private key formats, re-verification.

Decisions: design v5 A4; M2-Q02 A (key download needs every Site in scope); M2-Q03 C (local
accounts without TOTP re-verify with their password); M2-Q20 R1 (5-minute session window,
audit committed before the file leaves, fail-closed); M2-Q21 (formats); M2-Q13c (switch).
"""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs12
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.audit.log import verify_chain
from app.core.config import Settings
from app.models import AccountType, AuditResult, Role, Site, Tenant, User, UserSession
from tests import cert_fixtures as f
from tests.cert_api_helpers import bundle, create, files, hierarchy, key_upload_on
from tests.conftest import ClientFactory
from tests.helpers import PASSWORD, Factory, login

PFX_PASSWORD = "pfx-download-pass-42"
# PKCS#8 PEM markers, split so secret scanners do not read the test as a key.
KEY_BEGIN = b"-----BEGIN " + b"PRIVATE KEY-----"
KEY_END = b"-----END " + b"PRIVATE KEY-----"
REASON = "Install on the lab web server"


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings).model_copy(update={"cert_key_download_enabled": True})


@dataclass
class World:
    tenant: Tenant
    other: Tenant
    site1: Site
    site2: Site
    admin_user: User
    admin: AsyncClient


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory) -> World:
    tenant, other = await factory.tenant("Tenant A"), await factory.tenant("Tenant B")
    site1, site2 = await factory.site(tenant, "A-1"), await factory.site(tenant, "A-2")
    user = await factory.user(
        "admin-a", tenant=tenant, roles=[(Role.TENANT_ADMIN, None)], totp_enabled=True
    )
    admin = make_client()
    # The TOTP login itself counts as a recent verification (M1 "敏感動作重新驗證").
    await login(admin, "admin-a", factory=factory, user=user)
    return World(tenant, other, site1, site2, user, admin)


async def _cert(
    client: AsyncClient, name: str = "www", site_ids: tuple[uuid.UUID, ...] = ()
) -> tuple[f.Hierarchy, str, str]:
    h, upload = bundle()
    response = await create(client, name, site_ids, upload=upload)
    assert response.status_code == 201, response.text
    body = response.json()
    return h, body["certificate"]["id"], body["version"]["id"]


def _url(cert_id: str, version_id: str, path: str) -> str:
    return f"/api/certificates/{cert_id}/versions/{version_id}/{path}"


async def _key(
    client: AsyncClient, cert_id: str, version_id: str, fmt: str = "key", **body: Any
) -> Any:
    payload = {"format": fmt, "reason": REASON, **body}
    return await client.post(_url(cert_id, version_id, "key-download"), json=payload)


async def _expire_reauth(sm: async_sessionmaker[AsyncSession], user: User) -> None:
    old = datetime.now(UTC) - timedelta(minutes=6)
    async with sm() as db:
        await db.execute(
            update(UserSession)
            .where(UserSession.user_id == user.id)
            .values(totp_verified_at=old, password_reauth_at=old)
        )
        await db.commit()


async def _session(sm: async_sessionmaker[AsyncSession], user: User) -> UserSession:
    async with sm() as db:
        row = await db.scalar(select(UserSession).where(UserSession.user_id == user.id))
        assert row is not None
        return row


# --- public formats --------------------------------------------------------------------


async def test_public_formats(world: World, factory: Factory) -> None:
    h, cert_id, version_id = await _cert(world.admin, "web 網站")
    expected = {
        "cert": ([h.leaf], "web 網站-v1.crt"),
        "chain": ([h.inter], "web 網站-v1-chain.pem"),
        "fullchain": ([h.leaf, h.inter], "web 網站-v1-fullchain.pem"),
    }
    for fmt, (certs, filename) in expected.items():
        response = await world.admin.get(_url(cert_id, version_id, f"download?format={fmt}"))
        assert response.status_code == 200, response.text
        assert x509.load_pem_x509_certificates(response.content) == certs
        # ASCII fallback plus the UTF-8 name (RFC 6266 / 5987).
        suffix = filename.removeprefix("web 網站")
        assert response.headers["content-disposition"] == (
            f"attachment; filename=\"web_{suffix}\"; filename*=UTF-8''web%20%E7%B6%B2%E7%AB%99"
            f"{suffix}"
        )
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
    der = await world.admin.get(_url(cert_id, version_id, "download?format=der"))
    assert der.content == f.der(h.leaf)

    records = await factory.audit("certificate.download")
    assert [r.result for r in records] == [AuditResult.SUCCESS] * 4
    assert records[0].details == {
        "format": "cert",
        "version_no": 1,
        "fingerprint": records[0].details["fingerprint"],
        "site_ids": [],
    }


async def test_chain_without_intermediates(world: World, factory: Factory) -> None:
    h = hierarchy()
    upload = files(f.pem(h.leaf), f.key_bytes(h.leaf_key))
    body = (await create(world.admin, "lonely", upload=upload)).json()
    cert_id, version_id = body["certificate"]["id"], body["version"]["id"]
    response = await world.admin.get(_url(cert_id, version_id, "download?format=chain"))
    assert response.status_code == 409
    assert response.json()["detail"] == "no_intermediates"
    (record,) = await factory.audit("certificate.download")
    assert record.result is AuditResult.FAILURE
    assert record.reason == "no_intermediates"


async def test_unknown_format_and_foreign_version(world: World) -> None:
    _, cert_id, version_id = await _cert(world.admin, "one")
    _, other_id, other_version = await _cert(world.admin, "two")
    bad = await world.admin.get(_url(cert_id, version_id, "download?format=p7b"))
    assert bad.status_code == 422
    # A version of another certificate is not found through this one.
    mixed = await world.admin.get(_url(cert_id, other_version, "download?format=cert"))
    assert mixed.status_code == 404
    mixed_key = await _key(world.admin, cert_id, other_version)
    assert mixed_key.status_code == 404
    assert other_id != cert_id


# --- private key formats ---------------------------------------------------------------


async def test_key_formats(world: World, factory: Factory) -> None:
    h, cert_id, version_id = await _cert(world.admin, "www", (world.site1.id,))

    key = await _key(world.admin, cert_id, version_id, "key")
    assert key.status_code == 200, key.text
    assert key.content.startswith(KEY_BEGIN)
    loaded = serialization.load_pem_private_key(key.content, password=None)
    assert loaded.public_key() == h.leaf.public_key()
    assert key.headers["cache-control"] == "no-store"
    assert key.headers["content-disposition"].startswith('attachment; filename="www-v1.key"')

    combined = await _key(world.admin, cert_id, version_id, "bundle")
    assert combined.status_code == 200
    assert x509.load_pem_x509_certificates(combined.content) == [h.leaf, h.inter]
    assert combined.content.rstrip().endswith(KEY_END)

    for algorithm in ("aes256", "3des"):
        pfx = await _key(
            world.admin,
            cert_id,
            version_id,
            "pfx",
            pfx_password=PFX_PASSWORD,
            pfx_algorithm=algorithm,
        )
        assert pfx.status_code == 200, pfx.text
        assert pfx.headers["content-type"] == "application/x-pkcs12"
        parsed = pkcs12.load_pkcs12(pfx.content, PFX_PASSWORD.encode())
        assert parsed.key is not None
        assert parsed.key.public_key() == h.leaf.public_key()
        assert [c.certificate for c in parsed.additional_certs] == [h.inter]

    records = await factory.audit("certificate.key_download")
    assert [r.result for r in records] == [AuditResult.SUCCESS] * 4
    assert all(r.site_id == world.site1.id for r in records)
    last = records[-1]
    assert last.details == {
        "format": "pfx",
        "version_no": 1,
        "fingerprint": last.details["fingerprint"],
        "reauth_method": "totp",
        "justification": REASON,
        "pfx_algorithm": "3des",
        "site_ids": [str(world.site1.id)],
    }
    assert PFX_PASSWORD not in str([r.details for r in records])


async def test_one_record_per_site(world: World, factory: Factory) -> None:
    _, cert_id, version_id = await _cert(world.admin, "www", (world.site1.id, world.site2.id))
    assert (await _key(world.admin, cert_id, version_id)).status_code == 200
    records = await factory.audit("certificate.key_download")
    assert sorted(str(r.site_id) for r in records) == sorted(
        [str(world.site1.id), str(world.site2.id)]
    )
    assert len({r.trace_id for r in records}) == 1


@pytest.mark.parametrize(
    ("body", "code"),
    [
        ({"reason": "   "}, "reason_required"),
        ({"reason": "x" * 501}, "reason_too_long"),
        ({"format": "pfx"}, "pfx_password_required"),
        ({"format": "pfx", "pfx_password": "short-pass"}, "pfx_password_length"),
    ],
)
async def test_request_checks_are_audited(
    world: World, factory: Factory, body: dict[str, str], code: str
) -> None:
    _, cert_id, version_id = await _cert(world.admin)
    fmt = body.pop("format", "key")
    response = await _key(world.admin, cert_id, version_id, fmt, **body)
    assert response.status_code == 422
    assert response.json()["detail"] == code
    (record,) = await factory.audit("certificate.key_download")
    assert record.result is AuditResult.FAILURE
    assert record.reason == code
    assert "short-pass" not in str(record.details)


async def test_switch_off(world: World, app: FastAPI, factory: Factory) -> None:
    _, cert_id, version_id = await _cert(world.admin)
    app.state.resources.settings.cert_key_download_enabled = False
    options = (await world.admin.get("/api/certificates/download-options")).json()
    assert options["private_key_download_enabled"] is False
    for fmt in ("key", "bundle", "pfx"):
        response = await _key(world.admin, cert_id, version_id, fmt, pfx_password=PFX_PASSWORD)
        assert response.status_code == 403
        assert response.json()["detail"] == "private_key_download_disabled"
    # Public formats are not affected.
    public = await world.admin.get(_url(cert_id, version_id, "download?format=cert"))
    assert public.status_code == 200
    reasons = {r.reason for r in await factory.audit("certificate.key_download")}
    assert reasons == {"private_key_download_disabled"}


async def test_download_options(world: World) -> None:
    response = await world.admin.get("/api/certificates/download-options")
    assert response.status_code == 200
    assert response.json() == {
        "private_key_download_enabled": True,
        "pfx_password_min_length": 12,
        "pfx_password_max_length": 128,
        "pfx_algorithms": ["aes256", "3des"],
        "reason_max_length": 500,
        "reauth_max_age_minutes": 5,
    }


async def test_audit_failure_blocks_the_file(
    world: World, factory: Factory, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Fail-closed (M2-Q20): if the success record cannot be written, no file is returned."""
    _, cert_id, version_id = await _cert(world.admin)
    import app.audit.auditor as auditor_module

    real_append = auditor_module.append

    async def failing_append(db: AsyncSession, entry: Any) -> Any:
        if entry.action == "certificate.key_download" and entry.result is AuditResult.SUCCESS:
            raise RuntimeError("audit store down")
        return await real_append(db, entry)

    monkeypatch.setattr(auditor_module, "append", failing_append)
    with pytest.raises(RuntimeError):
        await _key(world.admin, cert_id, version_id)


async def test_audit_chain_stays_valid(
    world: World, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    _, cert_id, version_id = await _cert(world.admin, "www", (world.site1.id, world.site2.id))
    await _key(world.admin, cert_id, version_id)
    await _key(world.admin, cert_id, version_id, reason="")
    await world.admin.get(_url(cert_id, version_id, "download?format=cert"))
    async with sessionmaker() as db:
        assert (await verify_chain(db)).ok


# --- re-verification (M2-Q03 C, M2-Q20 R1) ---------------------------------------------


async def test_totp_reverification_window(
    world: World, factory: Factory, sessionmaker: async_sessionmaker[AsyncSession]
) -> None:
    _, cert_id, version_id = await _cert(world.admin)
    await _expire_reauth(sessionmaker, world.admin_user)
    stale = await _key(world.admin, cert_id, version_id)
    assert stale.status_code == 403
    assert stale.json()["detail"] == {"code": "reauth_required"}
    (refused,) = await factory.audit("certificate.key_download")
    assert refused.result is AuditResult.FAILURE
    assert refused.reason == "reauth_required"

    code = factory.totp_code(world.admin_user, 1)
    assert (await world.admin.post("/api/auth/reauth", json={"code": code})).status_code == 204
    # Within the window: retries and other formats need no new code.
    assert (await _key(world.admin, cert_id, version_id)).status_code == 200
    assert (await _key(world.admin, cert_id, version_id, "bundle")).status_code == 200


async def test_totp_account_cannot_use_password(world: World, factory: Factory) -> None:
    response = await world.admin.post("/api/auth/reauth", json={"password": PASSWORD})
    assert response.status_code == 400
    assert response.json()["detail"] == {"code": "totp_required"}
    (record,) = [r for r in await factory.audit("auth.reauth")]
    assert record.result is AuditResult.FAILURE
    assert record.details == {"method": "password"}


async def test_reauth_needs_exactly_one_method(world: World) -> None:
    for body in ({}, {"code": "123456", "password": PASSWORD}):
        assert (await world.admin.post("/api/auth/reauth", json=body)).status_code == 422


async def _local_admin(
    make_client: ClientFactory, factory: Factory, world: World, name: str = "local-a"
) -> tuple[User, AsyncClient]:
    user = await factory.user(name, tenant=world.tenant, roles=[(Role.TENANT_ADMIN, None)])
    client = make_client()
    await login(client, name)
    return user, client


async def test_password_reverification_for_local_account_without_totp(
    world: World,
    make_client: ClientFactory,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    user, client = await _local_admin(make_client, factory, world)
    h, cert_id, version_id = await _cert(client)
    assert (await _key(client, cert_id, version_id)).status_code == 403

    response = await client.post("/api/auth/reauth", json={"password": PASSWORD})
    assert response.status_code == 204, response.text
    session = await _session(sessionmaker, user)
    assert session.password_reauth_at is not None
    # Kept apart from TOTP: other sensitive actions (require_recent_totp) stay closed.
    assert session.totp_verified_at is None

    key = await _key(client, cert_id, version_id)
    assert key.status_code == 200
    assert serialization.load_pem_private_key(key.content, None).public_key() == (
        h.leaf.public_key()
    )
    (reauth,) = await factory.audit("auth.reauth")
    assert reauth.result is AuditResult.SUCCESS
    assert reauth.details == {"method": "password"}
    refused, download = await factory.audit("certificate.key_download")
    assert refused.reason == "reauth_required"
    assert download.result is AuditResult.SUCCESS
    assert download.details["reauth_method"] == "password"

    await _expire_reauth(sessionmaker, user)
    assert (await _key(client, cert_id, version_id)).status_code == 403


async def test_password_reauth_stops_counting_once_totp_is_enabled(
    world: World,
    make_client: ClientFactory,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    user, client = await _local_admin(make_client, factory, world)
    _, cert_id, version_id = await _cert(client)
    assert (await client.post("/api/auth/reauth", json={"password": PASSWORD})).status_code == 204
    async with sessionmaker() as db:
        await db.execute(update(User).where(User.id == user.id).values(totp_enabled=True))
        await db.commit()
    assert (await _key(client, cert_id, version_id)).status_code == 403


async def test_wrong_passwords_lock_the_account_and_end_the_session(
    world: World,
    make_client: ClientFactory,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    user, client = await _local_admin(make_client, factory, world)
    for _ in range(4):
        response = await client.post("/api/auth/reauth", json={"password": "wrong password!!"})
        assert response.status_code == 400
        assert response.json()["detail"] == "invalid_password"
    assert (await client.get("/api/me")).status_code == 200
    # The fifth failure reaches the default policy's threshold.
    response = await client.post("/api/auth/reauth", json={"password": "wrong password!!"})
    assert response.status_code == 400
    assert (await client.get("/api/me")).status_code == 401
    (locked,) = await factory.audit("account.locked")
    assert locked.object_id == str(user.id)
    failures = await factory.audit("auth.reauth")
    assert [r.reason for r in failures] == ["invalid_password"] * 5
    assert failures[-1].details == {"method": "password", "session_revoked": True}
    assert "wrong password" not in str([r.details for r in failures])
    # A new login is refused while locked.
    other = make_client()
    refused = await other.post(
        "/api/auth/login", json={"username": "local-a", "password": PASSWORD}
    )
    assert refused.status_code == 401


async def test_external_account_without_totp_must_enrol(
    world: World,
    make_client: ClientFactory,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    user, client = await _local_admin(make_client, factory, world, "ext-a")
    # Turn the logged-in account into an external one (no local password).
    async with sessionmaker() as db:
        await db.execute(
            update(User)
            .where(User.id == user.id)
            .values(account_type=AccountType.EXTERNAL, password_hash=None)
        )
        await db.commit()
    response = await client.post("/api/auth/reauth", json={"password": PASSWORD})
    assert response.status_code == 403
    assert response.json()["detail"] == {"code": "totp_not_enabled"}


# --- permission and scope (M2-Q02 A) ---------------------------------------------------


async def _client(
    make_client: ClientFactory,
    factory: Factory,
    name: str,
    tenant: Tenant,
    role: Role,
    site: Site | None,
) -> AsyncClient:
    user = await factory.user(name, tenant=tenant, roles=[(role, site)], totp_enabled=True)
    client = make_client()
    await login(client, name, factory=factory, user=user)
    return client


@pytest.mark.parametrize("role", [Role.OPERATOR, Role.READONLY])
async def test_read_roles_get_public_formats_only(
    world: World, make_client: ClientFactory, factory: Factory, role: Role
) -> None:
    _, cert_id, version_id = await _cert(world.admin, "www", (world.site1.id,))
    client = await _client(make_client, factory, "reader", world.tenant, role, None)
    public = await client.get(_url(cert_id, version_id, "download?format=fullchain"))
    assert public.status_code == 200
    key = await _key(client, cert_id, version_id)
    assert key.status_code == 403
    (record,) = await factory.audit("certificate.key_download")
    assert record.result is AuditResult.FAILURE
    assert record.reason == "forbidden"


async def test_site_admin_needs_every_site(
    world: World, make_client: ClientFactory, factory: Factory
) -> None:
    _, both_id, both_v = await _cert(world.admin, "both", (world.site1.id, world.site2.id))
    _, one_id, one_v = await _cert(world.admin, "one", (world.site1.id,))
    _, shared_id, shared_v = await _cert(world.admin, "shared")
    _, two_id, two_v = await _cert(world.admin, "two", (world.site2.id,))
    client = await _client(make_client, factory, "sa1", world.tenant, Role.SITE_ADMIN, world.site1)
    assert (await _key(client, one_id, one_v)).status_code == 200
    # Visible (one of its Sites is in scope) but not entirely in scope: 403.
    assert (await client.get(_url(both_id, both_v, "download?format=cert"))).status_code == 200
    assert (await _key(client, both_id, both_v)).status_code == 403
    # Shared certificates: readable, key only for tenant-wide roles.
    assert (await client.get(_url(shared_id, shared_v, "download?format=cert"))).status_code == 200
    assert (await _key(client, shared_id, shared_v)).status_code == 403
    assert (await _key(world.admin, shared_id, shared_v)).status_code == 200
    # Out of scope: not found, for both kinds of download.
    assert (await client.get(_url(two_id, two_v, "download?format=cert"))).status_code == 404
    assert (await _key(client, two_id, two_v)).status_code == 404


async def test_other_tenant_cannot_download(
    world: World, make_client: ClientFactory, factory: Factory
) -> None:
    _, cert_id, version_id = await _cert(world.admin)
    client = await _client(make_client, factory, "admin-b", world.other, Role.TENANT_ADMIN, None)
    assert (await client.get(_url(cert_id, version_id, "download?format=cert"))).status_code == 404
    assert (await _key(client, cert_id, version_id)).status_code == 404
    records = await factory.audit("certificate.key_download")
    assert [r.reason for r in records] == ["not_found"]
