"""Who may read or change which certificate (M2-Q02 rule A, M2-Q08 C-1) and cross-tenant reads.

Tenant A has Sites A-1 and A-2 and four certificates: ``one`` (A-1), ``both`` (A-1 + A-2),
``two`` (A-2) and ``shared`` (no Site: the whole tenant). Site-scoped roles read certificates
with at least one of their Sites plus shared ones, and change only certificates whose Sites are
all theirs. Other tenants never see tenant A's certificates (404, like a missing object).
"""

from dataclasses import dataclass

import pytest
from httpx import AsyncClient

from app.core.config import Settings
from app.models import AuditResult, Role, Site, Tenant
from tests.cert_api_helpers import bundle, create, created_id, files, key_upload_on
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings)


@dataclass
class World:
    tenant: Tenant
    site1: Site
    site2: Site
    certs: dict[str, str]


@pytest.fixture
async def world(make_client: ClientFactory, factory: Factory) -> World:
    tenant = await factory.tenant("Tenant A")
    site1, site2 = await factory.site(tenant, "A-1"), await factory.site(tenant, "A-2")
    await factory.user("admin-a", tenant=tenant, roles=[(Role.TENANT_ADMIN, None)])
    admin = make_client()
    await login(admin, "admin-a")
    certs = {
        "one": await created_id(admin, "one", [site1.id]),
        "both": await created_id(admin, "both", [site1.id, site2.id]),
        "two": await created_id(admin, "two", [site2.id]),
        "shared": await created_id(admin, "shared"),
    }
    return World(tenant, site1, site2, certs)


async def _client(
    make_client: ClientFactory,
    factory: Factory,
    username: str,
    *,
    tenant: Tenant | None,
    roles: list[tuple[Role, Site | None]],
) -> AsyncClient:
    await factory.user(username, tenant=tenant, roles=roles)
    client = make_client()
    await login(client, username)
    return client


async def _visible(client: AsyncClient) -> set[str]:
    page = (await client.get("/api/certificates")).json()
    return {c["name"] for c in page["items"]}


async def _patch(client: AsyncClient, cert_id: str, **body: object) -> int:
    return (await client.patch(f"/api/certificates/{cert_id}", json=body)).status_code


# --- reads -----------------------------------------------------------------------------

READ_CASES = [
    ("tenant_admin", Role.TENANT_ADMIN, None, {"one", "both", "two", "shared"}),
    ("readonly_tenant", Role.READONLY, None, {"one", "both", "two", "shared"}),
    ("site_admin_1", Role.SITE_ADMIN, "site1", {"one", "both", "shared"}),
    ("operator_2", Role.OPERATOR, "site2", {"both", "two", "shared"}),
    ("readonly_1", Role.READONLY, "site1", {"one", "both", "shared"}),
    ("auditor", Role.AUDITOR, None, set()),
]


@pytest.mark.parametrize(
    ("label", "role", "site", "expected"), READ_CASES, ids=[c[0] for c in READ_CASES]
)
async def test_read_scope(
    make_client: ClientFactory,
    factory: Factory,
    world: World,
    label: str,
    role: Role,
    site: str | None,
    expected: set[str],
) -> None:
    scope = getattr(world, site) if site else None
    client = await _client(make_client, factory, label, tenant=world.tenant, roles=[(role, scope)])
    assert await _visible(client) == expected
    for name, cert_id in world.certs.items():
        status = (await client.get(f"/api/certificates/{cert_id}")).status_code
        assert status == (200 if name in expected else 404), name
        versions = (await client.get(f"/api/certificates/{cert_id}/versions")).status_code
        assert versions == (200 if name in expected else 404), name


# --- changes (rule A) ------------------------------------------------------------------


async def test_site_admin_changes_only_certificates_entirely_in_scope(
    make_client: ClientFactory, factory: Factory, world: World
) -> None:
    client = await _client(
        make_client, factory, "sa1", tenant=world.tenant, roles=[(Role.SITE_ADMIN, world.site1)]
    )
    certs = world.certs
    assert await _patch(client, certs["one"], tags=["x"]) == 200
    # Visible, but another Site (or the whole tenant) is affected: 403.
    assert await _patch(client, certs["both"], tags=["x"]) == 403
    assert await _patch(client, certs["shared"], tags=["x"]) == 403
    # Not visible at all: 404.
    assert await _patch(client, certs["two"], tags=["x"]) == 404
    # Adding a Site that is not theirs, or removing every Site, is refused.
    assert (
        await _patch(client, certs["one"], site_ids=[str(world.site1.id), str(world.site2.id)])
        == 403
    )
    assert await _patch(client, certs["one"], site_ids=[]) == 403

    _, upload = bundle()
    url = f"/api/certificates/{certs['both']}/versions"
    assert (await client.post(url, json={"files": upload})).status_code == 403
    current = (await client.get(f"/api/certificates/{certs['both']}")).json()["current_version"]
    response = await client.put(
        f"/api/certificates/{certs['both']}/current-version", json={"version_id": current["id"]}
    )
    assert response.status_code == 403

    # New certificates: at least one Site, all of them theirs.
    assert (await create(client, "mine", [world.site1.id])).status_code == 201
    assert (await create(client, "tenant-wide")).status_code == 403
    assert (await create(client, "theirs", [world.site1.id, world.site2.id])).status_code == 403


async def test_site_admin_of_every_site_may_change_cross_site_certificate(
    make_client: ClientFactory, factory: Factory, world: World
) -> None:
    client = await _client(
        make_client,
        factory,
        "sa12",
        tenant=world.tenant,
        roles=[(Role.SITE_ADMIN, world.site1), (Role.SITE_ADMIN, world.site2)],
    )
    cert_id = world.certs["both"]
    assert await _patch(client, cert_id, site_ids=[str(world.site1.id)]) == 200
    assert await _patch(client, world.certs["shared"], tags=["x"]) == 403


async def test_refused_change_is_audited_per_site(
    make_client: ClientFactory, factory: Factory, world: World
) -> None:
    client = await _client(
        make_client, factory, "sa1", tenant=world.tenant, roles=[(Role.SITE_ADMIN, world.site1)]
    )
    assert await _patch(client, world.certs["both"], tags=["x"]) == 403
    failures = [
        r for r in await factory.audit("certificate.update") if r.result is AuditResult.FAILURE
    ]
    assert sorted(str(r.site_id) for r in failures) == sorted(
        [str(world.site1.id), str(world.site2.id)]
    )
    assert {r.reason for r in failures} == {"forbidden"}
    assert len({r.trace_id for r in failures}) == 1


@pytest.mark.parametrize(
    ("label", "role", "site"),
    [
        ("operator", Role.OPERATOR, None),
        ("readonly", Role.READONLY, None),
        ("operator_1", Role.OPERATOR, "site1"),
    ],
)
async def test_roles_without_write(
    make_client: ClientFactory,
    factory: Factory,
    world: World,
    label: str,
    role: Role,
    site: str | None,
) -> None:
    scope = getattr(world, site) if site else None
    client = await _client(make_client, factory, label, tenant=world.tenant, roles=[(role, scope)])
    cert_id = world.certs["one"]
    assert await _patch(client, cert_id, tags=["x"]) == 403
    _, upload = bundle()
    assert (
        await client.post(f"/api/certificates/{cert_id}/versions", json={"files": upload})
    ).status_code == 403
    assert (await create(client, "new", [world.site1.id])).status_code == 403
    assert (await client.get("/api/certificates/import-options")).status_code == 403


# --- other tenants ---------------------------------------------------------------------

OTHER_TENANT_ROLES = [
    ("tenant_admin_b", Role.TENANT_ADMIN),
    ("readonly_b", Role.READONLY),
    ("auditor_b", Role.AUDITOR),
]


@pytest.mark.parametrize(
    ("label", "role"), OTHER_TENANT_ROLES, ids=[r[0] for r in OTHER_TENANT_ROLES]
)
async def test_other_tenant_cannot_read_or_change(
    make_client: ClientFactory, factory: Factory, world: World, label: str, role: Role
) -> None:
    tenant_b = await factory.tenant(f"Tenant {label}")
    client = await _client(make_client, factory, label, tenant=tenant_b, roles=[(role, None)])
    assert await _visible(client) == set()
    page = await client.get("/api/certificates", params={"tenant_id": str(world.tenant.id)})
    assert page.json() == {"items": [], "total": 0}
    _, upload = bundle()
    for cert_id in world.certs.values():
        assert (await client.get(f"/api/certificates/{cert_id}")).status_code == 404
        assert (await client.get(f"/api/certificates/{cert_id}/versions")).status_code == 404
        assert await _patch(client, cert_id, tags=["x"]) == 404
        response = await client.post(
            f"/api/certificates/{cert_id}/versions", json={"files": upload}
        )
        assert response.status_code == 404
        response = await client.put(
            f"/api/certificates/{cert_id}/current-version",
            json={"version_id": cert_id},
        )
        assert response.status_code == 404
    # Importing into tenant A is refused like a missing tenant.
    assert (await create(client, "x", tenant_id=world.tenant.id)).status_code == 404


async def test_other_tenant_site_ids_are_unknown(
    make_client: ClientFactory, factory: Factory, world: World
) -> None:
    tenant_b = await factory.tenant("Tenant B")
    client = await _client(
        make_client, factory, "admin-b", tenant=tenant_b, roles=[(Role.TENANT_ADMIN, None)]
    )
    response = await create(client, "x", [world.site1.id], upload=files(b"unused"))
    assert response.status_code == 422
    assert response.json()["detail"] == "unknown_site"


async def test_system_admin_sees_every_tenant(
    make_client: ClientFactory, factory: Factory, world: World
) -> None:
    client = await _client(
        make_client, factory, "root", tenant=None, roles=[(Role.SYSTEM_ADMIN, None)]
    )
    assert await _visible(client) == {"one", "both", "two", "shared"}
    assert await _patch(client, world.certs["both"], tags=["x"]) == 200
