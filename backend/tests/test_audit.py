"""Audit log: written on success and failure, hash-chained, append-only, never holds secrets."""

import uuid

import pytest
from sqlalchemy import text
from sqlalchemy.exc import DBAPIError

from app.audit.log import AuditEntry, append, mask_details, verify_chain
from app.models import AuditResult, Role
from tests.conftest import ClientFactory
from tests.helpers import PASSWORD, Factory, login


async def test_success_and_failure_are_both_recorded(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    assert (await client.post("/api/tenants", json={"name": "A"})).status_code == 201
    assert (await client.post("/api/tenants", json={"name": "A"})).status_code == 409
    missing = uuid.uuid4()
    assert (await client.patch(f"/api/sites/{missing}", json={"name": "x"})).status_code == 404

    created = await factory.audit("tenant.create")
    assert [(r.result, r.reason) for r in created] == [
        (AuditResult.SUCCESS, None),
        (AuditResult.FAILURE, "tenant_name_taken"),
    ]
    (site_update,) = await factory.audit("site.update")
    assert site_update.result is AuditResult.FAILURE
    assert site_update.reason == "not_found"
    assert site_update.object_id == str(missing)
    # Failed actions leave no partial change behind.
    assert len((await client.get("/api/tenants")).json()) == 1


async def test_chain_verifies_and_detects_tampering(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    for name in ("A", "B", "C"):
        await client.post("/api/tenants", json={"name": name})

    async with factory.sessionmaker() as db:
        report = await verify_chain(db)
    assert report.ok
    assert report.checked == len(await factory.audit())

    # Tamper by bypassing the trigger as a superuser would (session_replication_role).
    async with factory.sessionmaker() as db:
        await db.execute(text("SET session_replication_role = replica"))
        await db.execute(text("UPDATE audit_log SET reason = 'edited' WHERE id = 2"))
        await db.commit()
    async with factory.sessionmaker() as db:
        report = await verify_chain(db)
    assert not report.ok
    assert report.first_bad_id == 2


@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE audit_log SET reason = 'x'",
        "DELETE FROM audit_log",
        "TRUNCATE audit_log",
    ],
)
async def test_audit_log_is_append_only(factory: Factory, statement: str) -> None:
    async with factory.sessionmaker() as db:
        await append(db, AuditEntry(action="test", result=AuditResult.SUCCESS))
        await db.commit()
    async with factory.sessionmaker() as db:
        with pytest.raises(DBAPIError, match="append-only"):
            await db.execute(text(statement))


async def test_no_passwords_or_totp_secrets_in_audit(
    make_client: ClientFactory, factory: Factory
) -> None:
    user = await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)], totp_enabled=True)
    client = make_client()
    await login(client, "root", factory=factory, user=user)
    new_password = "another long password"
    bob = await factory.user("bob")
    too_short = await client.post(
        f"/api/users/{bob.id}/password", json={"new_password": "Zq9#tiny"}
    )
    assert too_short.status_code == 422
    ok = await client.post(f"/api/users/{bob.id}/password", json={"new_password": new_password})
    assert ok.status_code == 200
    assert ok.json() == {"generated_password": None}
    await make_client().post(
        "/api/auth/login", json={"username": "root", "password": "guess me plz"}
    )

    dump = str([(r.reason, r.details, r.actor_label) for r in await factory.audit()])
    for secret in (
        PASSWORD,
        new_password,
        "Zq9#tiny",
        "guess me plz",
        factory.totp_secrets[user.id],
    ):
        assert secret not in dump


def test_mask_details() -> None:
    masked = mask_details(
        {
            "password": "p",
            "new_password": "p",
            "client_secret": "s",
            "api-token": "t",
            "private_key": "k",
            "totp_code": "c",
            "nested": {"passphrase": "x", "keep": 1},
            "list": [{"secret": "y"}],
            "require_admin_totp": True,  # a setting name, not a secret
            "trusted_ip_max_per_user": 10,
        }
    )
    assert masked == {
        "password": "***",
        "new_password": "***",
        "client_secret": "***",
        "api-token": "***",
        "private_key": "***",
        "totp_code": "***",
        "nested": {"passphrase": "***", "keep": 1},
        "list": [{"secret": "***"}],
        "require_admin_totp": True,
        "trusted_ip_max_per_user": 10,
    }


async def test_audit_query_filters_and_pagination(
    make_client: ClientFactory, factory: Factory
) -> None:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    for i in range(5):
        await client.post("/api/tenants", json={"name": f"T{i}"})
    await client.post("/api/tenants", json={"name": "T0"})  # failure

    page = (await client.get("/api/audit-logs?action=tenant.create&limit=2")).json()
    assert len(page["items"]) == 2
    assert page["next_before_id"] == page["items"][-1]["id"]
    seen = [i["id"] for i in page["items"]]
    while page["next_before_id"]:
        page = (
            await client.get(
                f"/api/audit-logs?action=tenant.create&limit=2&before_id={page['next_before_id']}"
            )
        ).json()
        seen += [i["id"] for i in page["items"]]
    assert len(seen) == 6
    assert seen == sorted(seen, reverse=True)

    failures = (await client.get("/api/audit-logs?result=failure")).json()["items"]
    assert [i["reason"] for i in failures] == ["tenant_name_taken"]
