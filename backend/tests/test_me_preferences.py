"""Personal UI preferences: defaults, partial update, validation, CSRF and per-account scope."""

import pytest
from httpx import AsyncClient
from sqlalchemy import update

from app.auth.cookies import CSRF_HEADER
from app.models import Role, User
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

DEFAULTS = {"theme": "system", "table_density": "compact"}


@pytest.fixture
async def alice(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    tenant = await factory.tenant("Acme")
    await factory.user("alice", tenant=tenant, roles=[(Role.READONLY, None)])
    client = make_client()
    await login(client, "alice")
    return client


async def test_defaults(alice: AsyncClient) -> None:
    response = await alice.get("/api/me")
    assert response.status_code == 200
    assert response.json()["preferences"] == DEFAULTS


async def test_partial_update_and_read_back(alice: AsyncClient) -> None:
    response = await alice.patch("/api/me/preferences", json={"theme": "dark"})
    assert response.status_code == 200, response.text
    assert response.json() == {"theme": "dark", "table_density": "compact"}

    response = await alice.patch("/api/me/preferences", json={"table_density": "comfortable"})
    assert response.json() == {"theme": "dark", "table_density": "comfortable"}

    me = (await alice.get("/api/me")).json()
    assert me["preferences"] == {"theme": "dark", "table_density": "comfortable"}


@pytest.mark.parametrize(
    "body",
    [
        {"theme": "neon"},
        {"table_density": "tiny"},
        {"theme": 1},
    ],
)
async def test_invalid_value_rejected(alice: AsyncClient, body: dict[str, object]) -> None:
    response = await alice.patch("/api/me/preferences", json=body)
    assert response.status_code == 422
    assert (await alice.get("/api/me")).json()["preferences"] == DEFAULTS


async def test_unknown_field_rejected(alice: AsyncClient) -> None:
    response = await alice.patch("/api/me/preferences", json={"theme": "dark", "sidebar": "x"})
    assert response.status_code == 422
    assert (await alice.get("/api/me")).json()["preferences"] == DEFAULTS


async def test_csrf_token_required(alice: AsyncClient) -> None:
    del alice.headers[CSRF_HEADER]
    response = await alice.patch("/api/me/preferences", json={"theme": "dark"})
    assert response.status_code == 403
    assert response.json()["detail"] == "csrf_failed"
    assert (await alice.get("/api/me")).json()["preferences"] == DEFAULTS


async def test_requires_login(client: AsyncClient) -> None:
    response = await client.patch("/api/me/preferences", json={"theme": "dark"})
    assert response.status_code == 401


async def test_only_own_account_changes(
    alice: AsyncClient, make_client: ClientFactory, factory: Factory
) -> None:
    other_tenant = await factory.tenant("Globex")
    await factory.user("bob", tenant=other_tenant, roles=[(Role.READONLY, None)])
    bob = make_client()
    await login(bob, "bob")
    await bob.patch("/api/me/preferences", json={"theme": "light"})

    await alice.patch("/api/me/preferences", json={"theme": "dark", "table_density": "comfortable"})

    # Each account sees only its own preferences; the other tenant's account is untouched.
    assert (await bob.get("/api/me")).json()["preferences"] == {
        "theme": "light",
        "table_density": "compact",
    }
    assert (await factory.by_username("bob")).preferences == {
        "theme": "light",
        "table_density": "compact",
    }
    assert (await factory.by_username("alice")).preferences == {
        "theme": "dark",
        "table_density": "comfortable",
    }


async def test_allowed_during_password_change_restriction(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("carol", must_change_password=True)
    client = make_client()
    await login(client, "carol")
    response = await client.patch("/api/me/preferences", json={"theme": "light"})
    assert response.status_code == 200, response.text


async def test_invalid_stored_values_fall_back_to_defaults(
    alice: AsyncClient, factory: Factory
) -> None:
    async with factory.sessionmaker() as db:
        await db.execute(
            update(User)
            .where(User.username == "alice")
            .values(preferences={"theme": "neon", "table_density": "comfortable", "old": 1})
        )
        await db.commit()
    me = (await alice.get("/api/me")).json()
    assert me["preferences"] == {"theme": "system", "table_density": "comfortable"}
