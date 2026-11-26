"""Generated passwords on admin reset: satisfy the policy, shown once, never logged or audited."""

import logging

import pytest
from httpx import AsyncClient

from app.auth import password_policy
from app.auth.password_policy import PolicyRules, check_password
from app.models import AuditResult, Role, Tenant
from app.services import passwords as password_service
from tests.conftest import ClientFactory
from tests.helpers import Factory, login


@pytest.fixture
async def acme(factory: Factory) -> Tenant:
    return await factory.tenant("Acme")


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


async def _audit_text(factory: Factory) -> str:
    return "\n".join(
        f"{r.action} {r.reason} {r.details} {r.actor_label} {r.object_id}"
        for r in await factory.audit()
    )


async def test_generated_password_meets_policy_and_logs_in(
    root: AsyncClient,
    make_client: ClientFactory,
    factory: Factory,
    acme: Tenant,
    caplog: pytest.LogCaptureFixture,
) -> None:
    caplog.set_level(logging.DEBUG)
    strict = await factory.policy(
        "Strict", tenant=acme, min_length=24, min_upper=2, min_digit=3, min_symbol=2
    )
    bob = await factory.user("bob", tenant=acme, password_policy=strict)
    response = await root.post(f"/api/users/{bob.id}/password", json={"generate": True})
    assert response.status_code == 200, response.text
    assert response.headers["cache-control"] == "no-store"
    generated = response.json()["generated_password"]
    assert isinstance(generated, str)
    assert len(generated) == 24
    assert check_password(PolicyRules.from_model(strict), generated, "bob") == []

    # Works for logging in; the account must change it first (default).
    client = make_client()
    await login(client, "bob", generated)
    assert (await client.get("/api/me")).json()["restriction"] == "password_change_required"

    (row,) = await factory.audit("user.password_reset")
    assert row.result is AuditResult.SUCCESS
    assert row.details == {
        "generated": True,
        "require_change": True,
        "policy_id": str(strict.id),
    }
    assert generated not in await _audit_text(factory)
    assert generated not in caplog.text
    for record in caplog.records:
        assert generated not in record.getMessage()


async def test_generated_password_can_skip_the_change_requirement(
    root: AsyncClient, make_client: ClientFactory, factory: Factory
) -> None:
    bob = await factory.user("bob", roles=[(Role.AUDITOR, None)])
    response = await root.post(
        f"/api/users/{bob.id}/password",
        json={"generate": True, "require_password_change": False},
    )
    generated = response.json()["generated_password"]
    client = make_client()
    await login(client, "bob", generated)
    assert (await client.get("/api/me")).json()["restriction"] is None


async def test_each_generation_is_different(root: AsyncClient, factory: Factory) -> None:
    bob = await factory.user("bob")
    seen = set()
    for _ in range(3):
        response = await root.post(f"/api/users/{bob.id}/password", json={"generate": True})
        seen.add(response.json()["generated_password"])
    assert len(seen) == 3


async def test_failure_after_generation_leaks_nothing(
    root: AsyncClient,
    factory: Factory,
    caplog: pytest.LogCaptureFixture,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """A step after generating the password fails: the password is in no log, no traceback,
    no response and no audit record, and nothing changed."""
    caplog.set_level(logging.DEBUG)
    bob = await factory.user("bob")
    before = (await factory.reload(bob)).password_hash
    captured: list[str] = []
    real_generate = password_policy.generate_password

    def spy(rules: PolicyRules, username: str) -> str:
        value = real_generate(rules, username)
        captured.append(value)
        return value

    async def explode(*_: object, **__: object) -> None:
        raise RuntimeError("history storage failed")

    monkeypatch.setattr("app.api.routes.users.generate_password", spy)
    monkeypatch.setattr(password_service, "record_history", explode)

    with pytest.raises(RuntimeError) as excinfo:
        await root.post(f"/api/users/{bob.id}/password", json={"generate": True})
    (generated,) = captured
    # The exception and its formatted traceback (what the server log records) do not contain it.
    assert generated not in str(excinfo.value)
    assert generated not in str(excinfo.getrepr(showlocals=False, style="long"))

    (row,) = await factory.audit("user.password_reset")
    assert row.result is AuditResult.FAILURE
    assert row.reason == "error:RuntimeError"
    assert generated not in await _audit_text(factory)
    assert generated not in caplog.text
    for record in caplog.records:
        assert generated not in record.getMessage()
        if record.exc_info:
            assert generated not in logging.Formatter().formatException(record.exc_info)
    assert (await factory.reload(bob)).password_hash == before


async def test_tenant_admin_can_generate_only_inside_own_tenant(
    make_client: ClientFactory, factory: Factory, acme: Tenant
) -> None:
    globex = await factory.tenant("Globex")
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    outsider = await factory.user("outsider", tenant=globex)
    client = make_client()
    await login(client, "acme-admin")
    response = await client.post(f"/api/users/{outsider.id}/password", json={"generate": True})
    assert response.status_code == 404
    assert "generated_password" not in response.text
    assert (await factory.reload(outsider)).must_change_password is False
