"""Role → permission matrix and what each role can do within its own tenant."""

import pytest
from httpx import AsyncClient

from app.auth.rbac import ROLE_PERMISSIONS, Permission
from app.models import Role, Site, Tenant
from app.services.system_settings import DEFAULT_PUBLIC_EMAIL_DOMAINS, DEFAULT_WILDCARD_SUBDOMAINS
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

P = Permission

EXPECTED: dict[Role, set[Permission]] = {
    Role.SYSTEM_ADMIN: set(Permission),
    Role.TENANT_ADMIN: {
        P.TENANT_READ,
        P.TENANT_UPDATE,
        P.SITE_CREATE,
        P.SITE_DELETE,
        P.SITE_READ,
        P.SITE_UPDATE,
        P.USER_READ,
        P.USER_MANAGE,
        P.TRUSTED_IP_MANAGE,
        P.PASSWORD_POLICY_MANAGE,
        P.IDP_MANAGE,
        P.AUDIT_READ,
        P.CERT_READ,
        P.CERT_WRITE,
        P.CERT_KEY_DOWNLOAD,
        P.PUSH_EXECUTE,
        # Push targets and bindings (M4 WP-2a).
        P.TARGET_MANAGE,
        P.INSPECT_RUN,
        P.INSPECT_READ,
        # Replacement policies of the own tenant (M3-Q22).
        P.POLICY_MANAGE,
    },
    Role.SITE_ADMIN: {
        P.TENANT_READ,
        P.SITE_READ,
        P.SITE_UPDATE,
        P.CERT_READ,
        P.CERT_WRITE,
        P.CERT_KEY_DOWNLOAD,
        P.PUSH_EXECUTE,
        P.TARGET_MANAGE,
        P.INSPECT_RUN,
        P.INSPECT_READ,
        P.AUDIT_READ,
    },
    # Operators can push and inspect but not download private keys.
    Role.OPERATOR: {
        P.TENANT_READ,
        P.SITE_READ,
        P.CERT_READ,
        P.PUSH_EXECUTE,
        P.INSPECT_RUN,
        P.INSPECT_READ,
    },
    # Read-only accounts see inspection results but cannot run inspections (M3-Q05).
    Role.READONLY: {P.TENANT_READ, P.SITE_READ, P.CERT_READ, P.INSPECT_READ},
    # Auditors only see the audit log.
    Role.AUDITOR: {P.AUDIT_READ},
}


def test_permission_matrix() -> None:
    assert {role: set(perms) for role, perms in ROLE_PERMISSIONS.items()} == EXPECTED
    assert P.CERT_KEY_DOWNLOAD not in ROLE_PERMISSIONS[Role.OPERATOR]
    assert P.SETTINGS_MANAGE in ROLE_PERMISSIONS[Role.SYSTEM_ADMIN]
    assert all(
        P.SETTINGS_MANAGE not in ROLE_PERMISSIONS[r] for r in Role if r is not Role.SYSTEM_ADMIN
    )


@pytest.fixture
async def tenant_site(factory: Factory) -> tuple[Tenant, Site]:
    tenant = await factory.tenant("T")
    return tenant, await factory.site(tenant, "DC1")


async def _as(
    make_client: ClientFactory, factory: Factory, role: Role, tenant: Tenant, site: Site | None
) -> AsyncClient:
    await factory.user("actor", tenant=tenant, roles=[(role, site)])
    client = make_client()
    await login(client, "actor")
    return client


# (role, site-scoped?) -> expected status codes for a set of operations inside its own tenant
CASES = [
    (
        Role.TENANT_ADMIN,
        False,
        {
            "read_site": 200,
            "update_site": 200,
            "create_site": 201,
            "update_tenant": 200,
            "list_users": 1,
            "audit": 200,
            "settings": 403,
            "create_tenant": 403,
        },
    ),
    (
        Role.SITE_ADMIN,
        True,
        {
            "read_site": 200,
            "update_site": 200,
            "create_site": 403,
            "update_tenant": 403,
            "list_users": 0,
            # M4 W2-c: their Sites' records only (tests/test_audit_query.py).
            "audit": 200,
            "settings": 403,
            "create_tenant": 403,
        },
    ),
    (
        Role.OPERATOR,
        False,
        {
            "read_site": 200,
            "update_site": 403,
            "create_site": 403,
            "update_tenant": 403,
            "list_users": 0,
            "audit": 403,
            "settings": 403,
            "create_tenant": 403,
        },
    ),
    (
        Role.READONLY,
        True,
        {
            "read_site": 200,
            "update_site": 403,
            "create_site": 403,
            "update_tenant": 403,
            "list_users": 0,
            "audit": 403,
            "settings": 403,
            "create_tenant": 403,
        },
    ),
    (
        Role.AUDITOR,
        False,
        {
            "read_site": 404,
            "update_site": 404,
            "create_site": 404,
            "update_tenant": 404,
            "list_users": 0,
            "audit": 200,
            "settings": 403,
            "create_tenant": 403,
        },
    ),
]


@pytest.mark.parametrize(
    ("role", "site_scoped", "expected"), CASES, ids=[c[0].value for c in CASES]
)
async def test_role_capabilities_in_own_tenant(
    make_client: ClientFactory,
    factory: Factory,
    tenant_site: tuple[Tenant, Site],
    role: Role,
    site_scoped: bool,
    expected: dict[str, int],
) -> None:
    tenant, site = tenant_site
    client = await _as(make_client, factory, role, tenant, site if site_scoped else None)
    got = {
        "read_site": (await client.get(f"/api/sites/{site.id}")).status_code,
        "update_site": (
            await client.patch(f"/api/sites/{site.id}", json={"description": "d"})
        ).status_code,
        "create_site": (
            await client.post(f"/api/tenants/{tenant.id}/sites", json={"name": "N", "kind": "unit"})
        ).status_code,
        "update_tenant": (
            await client.patch(f"/api/tenants/{tenant.id}", json={"contact": "c"})
        ).status_code,
        "list_users": len((await client.get("/api/users")).json()),
        "audit": (await client.get("/api/audit-logs")).status_code,
        "settings": (await client.get("/api/settings")).status_code,
        "create_tenant": (await client.post("/api/tenants", json={"name": "New"})).status_code,
    }
    assert got == expected


async def test_tenant_admin_manages_own_users(
    make_client: ClientFactory, factory: Factory, tenant_site: tuple[Tenant, Site]
) -> None:
    tenant, site = tenant_site
    client = await _as(make_client, factory, Role.TENANT_ADMIN, tenant, None)
    created = await client.post(
        "/api/users",
        json={
            "username": "new-op",
            "password": "a long enough password",
            "tenant_id": str(tenant.id),
            "email": "op@example.com",
        },
    )
    assert created.status_code == 201, created.text
    user = created.json()
    assert user["must_change_password"] is True
    role = await client.post(
        f"/api/users/{user['id']}/roles", json={"role": "operator", "site_id": str(site.id)}
    )
    assert role.status_code == 201
    assert role.json()["tenant_id"] == str(tenant.id)

    short = await client.post(
        "/api/users", json={"username": "weak", "password": "short", "tenant_id": str(tenant.id)}
    )
    assert short.status_code == 422
    taken = await client.post(
        "/api/users",
        json={
            "username": "NEW-OP",
            "password": "a long enough password",
            "tenant_id": str(tenant.id),
        },
    )
    assert taken.json() == {"detail": "username_taken"}

    # New account must change its password before doing anything else.
    fresh = make_client()
    await login(fresh, "new-op", "a long enough password")
    assert (await fresh.get("/api/sites")).status_code == 403

    audit = await factory.audit("user.create")
    assert "a long enough password" not in str([r.details for r in audit])


async def test_system_admin_manages_tenants_and_settings(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    tenant = (await client.post("/api/tenants", json={"name": "Acme"})).json()
    assert (await client.post("/api/tenants", json={"name": "Acme"})).json() == {
        "detail": "tenant_name_taken"
    }
    site = await client.post(
        f"/api/tenants/{tenant['id']}/sites", json={"name": "HQ", "kind": "location"}
    )
    assert site.status_code == 201
    assert (await client.delete(f"/api/tenants/{tenant['id']}")).json() == {
        "detail": "tenant_not_empty"
    }
    assert (await client.delete(f"/api/sites/{site.json()['id']}")).status_code == 204
    assert (await client.delete(f"/api/tenants/{tenant['id']}")).status_code == 204

    settings = await client.patch("/api/settings", json={"require_admin_totp": True})
    assert settings.json() == {
        "trusted_ip_max_per_user": 10,
        "session_idle_minutes": 30,
        "require_admin_totp": True,
        "require_admin_trusted_ip": False,
        "audit_log_read_access": True,
        "public_email_domains": list(DEFAULT_PUBLIC_EMAIL_DOMAINS),
        "cert_import_max_bytes": 1_048_576,
        "cert_import_max_files": 10,
        "cert_import_max_certs": 16,
        "cert_rsa_max_bits": 8192,
        "cert_pbkdf2_max_iterations": 1_000_000,
        "cert_scrypt_max_n_log2": 20,
        "cert_scrypt_max_r": 8,
        "cert_scrypt_max_p": 1,
        "cert_password_max_length": 1024,
        "truststore_auto_update": True,
        "truststore_max_bytes": 8_388_608,
        "inspection_wildcard_subdomains": list(DEFAULT_WILDCARD_SUBDOMAINS),
        "push_retry_minutes": 60,
        "push_cleanup_days": 30,
    }
    (row,) = await factory.audit("settings.update")
    assert row.details == {"changes": {"require_admin_totp": {"old": False, "new": True}}}


async def test_email_unique_per_tenant(
    make_client: ClientFactory, factory: Factory, tenant_site: tuple[Tenant, Site]
) -> None:
    tenant, _ = tenant_site
    other = await factory.tenant("Other")
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")

    def body(username: str, tenant_id: object) -> dict[str, object]:
        return {
            "username": username,
            "password": "a long enough password",
            "tenant_id": str(tenant_id),
            "email": "Same@Example.com",
        }

    assert (await client.post("/api/users", json=body("u1", tenant.id))).status_code == 201
    dup = await client.post("/api/users", json=body("u2", tenant.id))
    assert dup.json() == {"detail": "email_taken"}  # case-insensitive (citext)
    # Another tenant may reuse the address.
    assert (await client.post("/api/users", json=body("u3", other.id))).status_code == 201
    u4 = (await client.post("/api/users", json={**body("u4", tenant.id), "email": None})).json()
    patch = await client.patch(f"/api/users/{u4['id']}", json={"email": "same@example.com"})
    assert patch.json() == {"detail": "email_taken"}
