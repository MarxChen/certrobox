"""Editing trusted IP lists: limits, validation, who may edit, lock-out protection, audit."""

import pytest
from httpx import AsyncClient
from sqlalchemy.dialects.postgresql import insert

from app.models import AuditResult, Role, SystemSetting, User
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

ME = "203.0.113.20"


def _entries(*networks: str) -> dict[str, object]:
    return {"entries": [{"network": n, "note": f"note {n}"} for n in networks]}


async def _setting(factory: Factory, key: str, value: object) -> None:
    async with factory.sessionmaker() as db:
        stmt = insert(SystemSetting).values(key=key, value=value)
        await db.execute(stmt.on_conflict_do_update(index_elements=["key"], set_={"value": value}))
        await db.commit()


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client(ME)
    await login(client, "root")
    return client


async def test_replace_and_read_back(root: AsyncClient, factory: Factory) -> None:
    target = await factory.user("bob")
    response = await root.put(
        f"/api/users/{target.id}/trusted-ips", json=_entries("10.0.0.0/8", "2001:db8::/32", ME)
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert [e["network"] for e in body["entries"]] == ["10.0.0.0/8", "2001:db8::/32", f"{ME}/32"]
    assert body["max_entries"] == 10
    (row,) = await factory.audit("trusted_ip.replace")
    assert row.result is AuditResult.SUCCESS
    assert row.details["before"] == []
    assert row.details["after"] == ["10.0.0.0/8", "2001:db8::/32", f"{ME}/32"]


async def test_limit_is_ten_by_default_and_configurable(
    root: AsyncClient, factory: Factory
) -> None:
    target = await factory.user("bob")
    url = f"/api/users/{target.id}/trusted-ips"
    ten = [f"10.0.{i}.0/24" for i in range(10)]
    assert (await root.put(url, json=_entries(*ten))).status_code == 200
    eleven = await root.put(url, json=_entries(*ten, "10.0.99.0/24"))
    assert eleven.status_code == 422
    assert eleven.json() == {"detail": "too_many_entries"}

    assert (
        await root.patch("/api/settings", json={"trusted_ip_max_per_user": 3})
    ).status_code == 200
    assert (await root.put(url, json=_entries(*ten[:4]))).status_code == 422
    assert (await root.put(url, json=_entries(*ten[:3]))).status_code == 200


@pytest.mark.parametrize(
    ("network", "code"),
    [
        ("10.0.0.5/24", "invalid_network"),  # host bits set
        ("not-an-ip", "invalid_network"),
        ("10.0.0.0/33", "invalid_network"),
        ("::ffff:10.0.0.1/128", "use_ipv4_notation"),
    ],
)
async def test_invalid_entries(
    root: AsyncClient, factory: Factory, network: str, code: str
) -> None:
    target = await factory.user("bob")
    response = await root.put(f"/api/users/{target.id}/trusted-ips", json=_entries(network))
    assert response.status_code == 422
    assert response.json() == {"detail": code}
    (row,) = await factory.audit("trusted_ip.replace")
    assert row.result is AuditResult.FAILURE


async def test_duplicates_rejected(root: AsyncClient, factory: Factory) -> None:
    target = await factory.user("bob")
    response = await root.put(
        f"/api/users/{target.id}/trusted-ips", json=_entries("10.0.0.1", "10.0.0.1/32")
    )
    assert response.json() == {"detail": "duplicate_entry"}


async def test_lockout_protection_on_own_list(root: AsyncClient, factory: Factory) -> None:
    elsewhere = _entries("198.51.100.0/24")
    first = await root.put("/api/me/trusted-ips", json=elsewhere)
    assert first.status_code == 409
    assert first.json() == {"detail": "lockout_confirmation_required"}
    assert (await root.get("/api/me/trusted-ips")).json()["entries"] == []

    # Including the current source needs no confirmation.
    assert (await root.put("/api/me/trusted-ips", json=_entries(f"{ME}/32"))).status_code == 200

    # Confirmed: saved, and the very next request from this source is logged out.
    confirmed = await root.put("/api/me/trusted-ips", json={**elsewhere, "confirm_lockout": True})
    assert confirmed.status_code == 200
    assert (await root.get("/api/me")).status_code == 401
    rows = await factory.audit("trusted_ip.replace")
    assert rows[-1].details["lockout_confirmed"] is True


async def test_self_edit_needs_permission_flag(
    make_client: ClientFactory, factory: Factory
) -> None:
    tenant = await factory.tenant("T")
    await factory.user("plain", tenant=tenant, roles=[(Role.READONLY, None)])
    await factory.user(
        "trusted", tenant=tenant, roles=[(Role.READONLY, None)], can_edit_own_trusted_ips=True
    )
    plain = make_client(ME)
    await login(plain, "plain")
    view = (await plain.get("/api/me/trusted-ips")).json()
    assert view["can_edit"] is False
    assert view["client_ip"] == ME
    assert (await plain.put("/api/me/trusted-ips", json=_entries(ME))).status_code == 403

    trusted = make_client(ME)
    await login(trusted, "trusted")
    assert (await trusted.get("/api/me/trusted-ips")).json()["can_edit"] is True
    assert (await trusted.put("/api/me/trusted-ips", json=_entries(ME))).status_code == 200


async def test_tenant_admin_scope(make_client: ClientFactory, factory: Factory) -> None:
    a, b = await factory.tenant("A"), await factory.tenant("B")
    await factory.user("admin-a", tenant=a, roles=[(Role.TENANT_ADMIN, None)])
    own = await factory.user("own", tenant=a)
    foreign = await factory.user("foreign", tenant=b)
    platform = await factory.user("platform", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client(ME)
    await login(client, "admin-a")
    assert (
        await client.put(f"/api/users/{own.id}/trusted-ips", json=_entries(ME))
    ).status_code == 200
    for other in (foreign, platform):
        response = await client.put(f"/api/users/{other.id}/trusted-ips", json=_entries(ME))
        assert response.status_code == 404
        assert (await client.get(f"/api/users/{other.id}/trusted-ips")).status_code == 404


async def _admin_with_ips(factory: Factory, name: str, *ips: str) -> User:
    return await factory.user(name, roles=[(Role.SYSTEM_ADMIN, None)], trusted_ips=ips)


async def test_require_admin_trusted_ip(root: AsyncClient, factory: Factory) -> None:
    # Cannot be enabled while an active system administrator has an empty list (root has none).
    enable = await root.patch("/api/settings", json={"require_admin_trusted_ip": True})
    assert enable.status_code == 409
    assert enable.json() == {"detail": "system_admin_without_trusted_ip"}

    assert (await root.put("/api/me/trusted-ips", json=_entries(ME))).status_code == 200
    assert (
        await root.patch("/api/settings", json={"require_admin_trusted_ip": True})
    ).status_code == 200

    # A system administrator's list can no longer be emptied...
    cleared = await root.put("/api/me/trusted-ips", json={"entries": []})
    assert cleared.status_code == 409
    assert cleared.json() == {"detail": "trusted_ip_required_for_system_admin"}
    # ...but other accounts' lists can.
    bob = await factory.user("bob")
    assert (
        await root.put(f"/api/users/{bob.id}/trusted-ips", json={"entries": []})
    ).status_code == 200
    # Promoting an account without a list to system_admin is refused.
    response = await root.post(f"/api/users/{bob.id}/roles", json={"role": "system_admin"})
    assert response.status_code == 409


async def test_rescue_cli_clears_list(factory: Factory) -> None:
    from app.cli import reset_trusted_ips

    user = await _admin_with_ips(factory, "locked", "198.51.100.0/24")
    before = await reset_trusted_ips(factory.sessionmaker, "locked", "operator rescue")
    assert before == ["198.51.100.0/24"]
    async with factory.sessionmaker() as db:
        from app.auth.trusted_ip import load_networks

        assert await load_networks(db, user.id) == []
    (row,) = await factory.audit("trusted_ip.reset")
    assert row.actor_label == "system:cli"
    assert row.reason == "operator rescue"
