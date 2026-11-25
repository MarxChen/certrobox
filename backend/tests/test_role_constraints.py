"""role_assignment scope: enforced by the API and, independently, by the database."""

import uuid

import pytest
from httpx import AsyncClient
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError, IntegrityError

from app.auth.rbac import AssignmentScopeError, validate_assignment_scope
from app.models import Role, Site, Tenant, User
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


@pytest.fixture
async def world(factory: Factory) -> dict[str, object]:
    a, b = await factory.tenant("A"), await factory.tenant("B")
    return {
        "a": a,
        "b": b,
        "site_a": await factory.site(a, "a-dc1"),
        "site_b": await factory.site(b, "b-dc1"),
        "platform_user": await factory.user("platform"),
        "user_a": await factory.user("user-a", tenant=a),
    }


# --- database layer (raw SQL, bypassing the application) ------------------------------


async def _insert(
    factory: Factory, user: User, role: str, tenant: Tenant | None, site: Site | None
) -> None:
    async with factory.sessionmaker() as db:
        await db.execute(
            text(
                "INSERT INTO role_assignment (user_id, role, tenant_id, site_id)"
                " VALUES (:u, :r, :t, :s)"
            ),
            {
                "u": user.id,
                "r": role,
                "t": tenant.id if tenant else None,
                "s": site.id if site else None,
            },
        )
        await db.commit()


@pytest.mark.parametrize(
    ("user", "role", "tenant", "site"),
    [
        # assignment tenant differs from the account's tenant
        ("user_a", "tenant_admin", "b", None),
        ("user_a", "operator", "b", "site_b"),
        # platform account given a tenant role
        ("platform_user", "tenant_admin", "a", None),
        ("platform_user", "readonly", "a", None),
        # tenant account given a platform role
        ("user_a", "system_admin", None, None),
        ("user_a", "auditor", None, None),
        # site from another tenant
        ("user_a", "site_admin", "a", "site_b"),
        # scope rules
        ("user_a", "site_admin", "a", None),
        ("user_a", "tenant_admin", "a", "site_a"),
        ("platform_user", "system_admin", None, "site_a"),
    ],
)
async def test_database_rejects_invalid_assignments(
    factory: Factory,
    world: dict[str, object],
    user: str,
    role: str,
    tenant: str | None,
    site: str | None,
) -> None:
    with pytest.raises((IntegrityError, DBAPIError)):
        await _insert(
            factory,
            world[user],  # type: ignore[arg-type]
            role,
            world[tenant] if tenant else None,  # type: ignore[arg-type]
            world[site] if site else None,  # type: ignore[arg-type]
        )


@pytest.mark.parametrize(
    ("user", "role", "tenant", "site"),
    [
        ("platform_user", "system_admin", None, None),
        ("platform_user", "auditor", None, None),
        ("user_a", "tenant_admin", "a", None),
        ("user_a", "site_admin", "a", "site_a"),
        ("user_a", "operator", "a", None),
        ("user_a", "readonly", "a", "site_a"),
        ("user_a", "auditor", "a", None),
    ],
)
async def test_database_accepts_valid_assignments(
    factory: Factory,
    world: dict[str, object],
    user: str,
    role: str,
    tenant: str | None,
    site: str | None,
) -> None:
    await _insert(
        factory,
        world[user],  # type: ignore[arg-type]
        role,
        world[tenant] if tenant else None,  # type: ignore[arg-type]
        world[site] if site else None,  # type: ignore[arg-type]
    )


async def test_database_blocks_moving_an_account_between_tenants(
    factory: Factory, world: dict[str, object]
) -> None:
    user_a = world["user_a"]
    b = world["b"]
    assert isinstance(user_a, User)
    assert isinstance(b, Tenant)
    for new_tenant in (b.id, None):
        async with factory.sessionmaker() as db:
            with pytest.raises(DBAPIError):
                await db.execute(
                    text("UPDATE app_user SET tenant_id = :t WHERE id = :u"),
                    {"t": new_tenant, "u": user_a.id},
                )


# --- application layer -----------------------------------------------------------------


def test_validate_assignment_scope() -> None:
    t, other, site = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    validate_assignment_scope(Role.SYSTEM_ADMIN, None, None, None)
    validate_assignment_scope(Role.AUDITOR, None, None, None)
    validate_assignment_scope(Role.AUDITOR, t, None, None)
    validate_assignment_scope(Role.SITE_ADMIN, t, site, t)
    validate_assignment_scope(Role.READONLY, t, None, None)
    bad = [
        (Role.TENANT_ADMIN, None, None, None),
        (Role.SYSTEM_ADMIN, t, None, None),
        (Role.SITE_ADMIN, t, None, None),
        (Role.SITE_ADMIN, t, site, other),
        (Role.TENANT_ADMIN, t, site, t),
        (Role.SYSTEM_ADMIN, None, site, t),
    ]
    for args in bad:
        with pytest.raises(AssignmentScopeError):
            validate_assignment_scope(*args)


async def _post_role(
    client: AsyncClient, user: object, body: dict[str, object]
) -> tuple[int, object]:
    assert isinstance(user, User)
    response = await client.post(f"/api/users/{user.id}/roles", json=body)
    return response.status_code, response.json()


async def test_api_rejects_invalid_assignments(
    make_client: ClientFactory, factory: Factory, world: dict[str, object]
) -> None:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    site_a, site_b = world["site_a"], world["site_b"]
    assert isinstance(site_a, Site)
    assert isinstance(site_b, Site)

    cases = [
        (world["user_a"], {"role": "system_admin"}, "tenant_account_cannot_be_system_admin"),
        (
            world["platform_user"],
            {"role": "tenant_admin"},
            "platform_account_requires_platform_role",
        ),
        (world["user_a"], {"role": "site_admin"}, "site_admin_requires_site"),
        (
            world["user_a"],
            {"role": "operator", "site_id": str(site_b.id)},
            "site_not_in_user_tenant",
        ),
        (
            world["user_a"],
            {"role": "operator", "site_id": str(uuid.uuid4())},
            "site_not_in_user_tenant",
        ),
        (
            world["user_a"],
            {"role": "tenant_admin", "site_id": str(site_a.id)},
            "role_is_tenant_wide",
        ),
    ]
    for user, body, code in cases:
        assert await _post_role(client, user, body) == (422, {"detail": code})

    ok = await _post_role(
        client, world["user_a"], {"role": "site_admin", "site_id": str(site_a.id)}
    )
    assert ok[0] == 201
    dup = await _post_role(
        client, world["user_a"], {"role": "site_admin", "site_id": str(site_a.id)}
    )
    assert dup == (409, {"detail": "role_already_assigned"})

    failures = [r for r in await factory.audit("role.assign") if r.result == "failure"]
    assert len(failures) == len(cases) + 1


async def test_tenant_admin_cannot_grant_across_tenants(
    make_client: ClientFactory, factory: Factory, world: dict[str, object]
) -> None:
    a = world["a"]
    assert isinstance(a, Tenant)
    await factory.user("admin-a", tenant=a, roles=[(Role.TENANT_ADMIN, None)])
    client = make_client()
    await login(client, "admin-a")
    site_b = world["site_b"]
    assert isinstance(site_b, Site)
    # Own-tenant user, other tenant's site: rejected without revealing the site exists.
    assert await _post_role(
        client, world["user_a"], {"role": "operator", "site_id": str(site_b.id)}
    ) == (422, {"detail": "site_not_in_user_tenant"})
    # Platform account: invisible to a tenant administrator.
    status, _ = await _post_role(client, world["platform_user"], {"role": "auditor"})
    assert status == 404
    # Granting system_admin to an own-tenant user is impossible.
    assert await _post_role(client, world["user_a"], {"role": "system_admin"}) == (
        422,
        {"detail": "tenant_account_cannot_be_system_admin"},
    )
