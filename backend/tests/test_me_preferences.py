"""Personal UI preferences: defaults, partial update, validation, CSRF and per-account scope."""

from typing import Any

import pytest
from httpx import AsyncClient
from sqlalchemy import update

from app.auth.cookies import CSRF_HEADER
from app.models import Role, User
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

DEFAULTS: dict[str, Any] = {
    "theme": "system",
    "table_density": "compact",
    "sidebar_collapsed": False,
    "topology_zoom": "fit",
    "tables": {},
    # Set by POST /api/notifications/seen only (UI v2 WP-5).
    "notifications_seen_at": None,
}
AUDIT_LAYOUT: dict[str, Any] = {
    "columns": [
        {"key": "ts", "visible": True, "export": True},
        {"key": "hash", "visible": False, "export": True},
        {"key": "action", "visible": True, "export": False},
    ],
    "widths": {"ts": 180, "action": 240},
}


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
    assert response.json() == {**DEFAULTS, "theme": "dark"}

    response = await alice.patch("/api/me/preferences", json={"table_density": "comfortable"})
    assert response.json() == {**DEFAULTS, "theme": "dark", "table_density": "comfortable"}

    me = (await alice.get("/api/me")).json()
    assert me["preferences"] == {**DEFAULTS, "theme": "dark", "table_density": "comfortable"}


async def test_sidebar_collapsed_is_saved_and_read_back(alice: AsyncClient) -> None:
    response = await alice.patch("/api/me/preferences", json={"sidebar_collapsed": True})
    assert response.status_code == 200, response.text
    assert response.json() == {**DEFAULTS, "sidebar_collapsed": True}
    # Other changes keep it.
    await alice.patch("/api/me/preferences", json={"theme": "dark"})
    me = (await alice.get("/api/me")).json()
    assert me["preferences"] == {**DEFAULTS, "theme": "dark", "sidebar_collapsed": True}

    response = await alice.patch("/api/me/preferences", json={"sidebar_collapsed": False})
    assert response.json()["sidebar_collapsed"] is False


async def test_topology_zoom_is_saved_and_read_back(alice: AsyncClient) -> None:
    """How the certificate topology opens: "fit" or a percentage set with "set current zoom as
    default" (M5 WP-2f K-1, WP-2g G-1); not audited like the others (M1e)."""
    response = await alice.patch("/api/me/preferences", json={"topology_zoom": 80})
    assert response.status_code == 200, response.text
    assert response.json() == {**DEFAULTS, "topology_zoom": 80}
    await alice.patch("/api/me/preferences", json={"theme": "dark"})
    me = (await alice.get("/api/me")).json()
    assert me["preferences"] == {**DEFAULTS, "theme": "dark", "topology_zoom": 80}
    for limit in (20, 200):
        response = await alice.patch("/api/me/preferences", json={"topology_zoom": limit})
        assert response.json()["topology_zoom"] == limit
    response = await alice.patch("/api/me/preferences", json={"topology_zoom": "fit"})
    assert response.json()["topology_zoom"] == "fit"


@pytest.mark.parametrize(("stored", "read"), [("75", 75), ("100", 100), (500, "fit"), ("x", "fit")])
async def test_stored_topology_zoom_from_wp2f_still_reads(
    alice: AsyncClient, factory: Factory, stored: object, read: object
) -> None:
    """WP-2f stored "75" / "100" as text; they read as the same percentage. Anything else that
    no longer validates falls back to "fit"."""
    async with factory.sessionmaker() as db:
        await db.execute(
            update(User)
            .where(User.username == "alice")
            .values(preferences={"topology_zoom": stored})
        )
        await db.commit()
    me = (await alice.get("/api/me")).json()
    assert me["preferences"]["topology_zoom"] == read


async def test_table_layouts_merge_per_list_and_null_resets(alice: AsyncClient) -> None:
    other = {"columns": [{"key": "name", "visible": True}], "widths": {}}
    response = await alice.patch(
        "/api/me/preferences", json={"tables": {"audit_log": AUDIT_LAYOUT, "users": other}}
    )
    assert response.status_code == 200, response.text
    assert response.json()["tables"] == {
        "audit_log": AUDIT_LAYOUT,
        "users": {"columns": [{"key": "name", "visible": True, "export": None}], "widths": {}},
    }

    # Changing the theme leaves the layouts alone.
    await alice.patch("/api/me/preferences", json={"theme": "light"})
    # Mentioning one list replaces only that list; null restores its defaults.
    response = await alice.patch("/api/me/preferences", json={"tables": {"users": None}})
    assert response.json()["tables"] == {"audit_log": AUDIT_LAYOUT}
    assert response.json()["theme"] == "light"
    assert (await alice.get("/api/me")).json()["preferences"]["tables"] == {
        "audit_log": AUDIT_LAYOUT
    }


@pytest.mark.parametrize(
    "body",
    [
        {"theme": "neon"},
        {"table_density": "tiny"},
        {"theme": 1},
        {"sidebar_collapsed": "yes"},
        {"sidebar_collapsed": 1},
        {"topology_zoom": 19},
        {"topology_zoom": 201},
        {"topology_zoom": 80.5},
        {"topology_zoom": "big"},
        {"tables": {"Audit-Log": {"columns": []}}},
        {"tables": {"audit_log": {"columns": [{"key": "ts"}]}}},
        {"tables": {"audit_log": {"columns": [], "widths": {"ts": 10}}}},
        {"tables": {"audit_log": {"columns": [], "widths": {"ts": 5000}}}},
        {"tables": {"audit_log": {"columns": [], "sort": "ts"}}},
        {
            "tables": {
                "audit_log": {
                    "columns": [{"key": "ts", "visible": True}, {"key": "ts", "visible": False}]
                }
            }
        },
        {
            "tables": {
                "audit_log": {"columns": [{"key": f"c{i}", "visible": True} for i in range(65)]}
            }
        },
        {"tables": {f"t{i}": {"columns": []} for i in range(21)}},
    ],
)
async def test_invalid_value_rejected(alice: AsyncClient, body: dict[str, object]) -> None:
    response = await alice.patch("/api/me/preferences", json=body)
    assert response.status_code == 422
    assert (await alice.get("/api/me")).json()["preferences"] == DEFAULTS


async def test_table_layout_count_limit_applies_after_merge(alice: AsyncClient) -> None:
    first = {f"a{i}": {"columns": []} for i in range(15)}
    assert (await alice.patch("/api/me/preferences", json={"tables": first})).status_code == 200
    more = {f"b{i}": {"columns": []} for i in range(6)}
    response = await alice.patch("/api/me/preferences", json={"tables": more})
    assert response.status_code == 422
    assert response.json()["detail"] == "too_many_table_layouts"
    assert len((await alice.get("/api/me")).json()["preferences"]["tables"]) == 15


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

    await alice.patch(
        "/api/me/preferences",
        json={
            "theme": "dark",
            "table_density": "comfortable",
            "tables": {"audit_log": AUDIT_LAYOUT},
        },
    )

    # Each account sees only its own preferences; the other tenant's account is untouched.
    bob_prefs = {**DEFAULTS, "theme": "light"}
    alice_prefs = {
        "theme": "dark",
        "table_density": "comfortable",
        "sidebar_collapsed": False,
        "topology_zoom": "fit",
        "tables": {"audit_log": AUDIT_LAYOUT},
        "notifications_seen_at": None,
    }
    assert (await bob.get("/api/me")).json()["preferences"] == bob_prefs
    assert (await factory.by_username("bob")).preferences == bob_prefs
    assert (await factory.by_username("alice")).preferences == alice_prefs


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
            .values(
                preferences={
                    "theme": "neon",
                    "table_density": "comfortable",
                    "sidebar_collapsed": "true",
                    "topology_zoom": 5,
                    "old": 1,
                    # One valid layout survives; the broken ones are dropped individually.
                    "tables": {
                        "audit_log": AUDIT_LAYOUT,
                        "users": {"columns": "nope"},
                        "BAD KEY": {"columns": []},
                    },
                }
            )
        )
        await db.commit()
    me = (await alice.get("/api/me")).json()
    assert me["preferences"] == {
        "theme": "system",
        "table_density": "comfortable",
        "sidebar_collapsed": False,
        "topology_zoom": "fit",
        "tables": {"audit_log": AUDIT_LAYOUT},
        "notifications_seen_at": None,
    }


async def test_stored_tables_not_a_dict_fall_back(alice: AsyncClient, factory: Factory) -> None:
    async with factory.sessionmaker() as db:
        await db.execute(
            update(User).where(User.username == "alice").values(preferences={"tables": [1, 2]})
        )
        await db.commit()
    assert (await alice.get("/api/me")).json()["preferences"] == DEFAULTS
