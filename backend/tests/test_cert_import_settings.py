"""Certificate import limits as system settings (M2-Q23): defaults, allowed ranges, audit."""

import pytest
from httpx import AsyncClient

from app.models import AuditResult, Role
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

DEFAULTS = {
    "cert_import_max_bytes": 1_048_576,
    "cert_import_max_files": 10,
    "cert_import_max_certs": 16,
    "cert_rsa_max_bits": 8192,
    "cert_pbkdf2_max_iterations": 1_000_000,
    "cert_scrypt_max_n_log2": 20,
    "cert_scrypt_max_r": 8,
    "cert_scrypt_max_p": 1,
    "cert_password_max_length": 1024,
}

# (key, lowest allowed, highest allowed)
RANGES = [
    ("cert_import_max_bytes", 65_536, 1_048_576),
    ("cert_import_max_files", 1, 50),
    ("cert_import_max_certs", 2, 64),
    ("cert_rsa_max_bits", 4096, 16_384),
    ("cert_pbkdf2_max_iterations", 10_000, 10_000_000),
    ("cert_scrypt_max_n_log2", 14, 20),
    ("cert_scrypt_max_r", 1, 16),
    ("cert_scrypt_max_p", 1, 4),
    ("cert_password_max_length", 64, 4096),
]


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


async def test_defaults(root: AsyncClient) -> None:
    body = (await root.get("/api/settings")).json()
    assert {k: body[k] for k in DEFAULTS} == DEFAULTS


@pytest.mark.parametrize(("key", "low", "high"), RANGES)
async def test_out_of_range_is_rejected(
    root: AsyncClient, factory: Factory, key: str, low: int, high: int
) -> None:
    for value in (low - 1, high + 1):
        response = await root.patch("/api/settings", json={key: value})
        assert response.status_code == 422, (key, value)
    for value in (low, high):
        response = await root.patch("/api/settings", json={key: value})
        assert response.status_code == 200, (key, value)
        assert response.json()[key] == value
    assert (await root.get("/api/settings")).json()[key] == high


async def test_only_system_admin_can_change_and_changes_are_audited(
    make_client: ClientFactory, factory: Factory, root: AsyncClient
) -> None:
    tenant = await factory.tenant("T")
    await factory.user("tadmin", tenant=tenant, roles=[(Role.TENANT_ADMIN, None)])
    tadmin = make_client()
    await login(tadmin, "tadmin")
    assert (await tadmin.get("/api/settings")).status_code == 403
    denied = await tadmin.patch("/api/settings", json={"cert_import_max_files": 3})
    assert denied.status_code == 403

    response = await root.patch(
        "/api/settings", json={"cert_import_max_files": 3, "cert_rsa_max_bits": 4096}
    )
    assert response.status_code == 200
    rows = await factory.audit("settings.update")
    assert [(r.actor_label, r.result) for r in rows] == [
        ("tadmin", AuditResult.FAILURE),
        ("root", AuditResult.SUCCESS),
    ]
    assert rows[1].details == {
        "changes": {
            "cert_import_max_files": {"old": 10, "new": 3},
            "cert_rsa_max_bits": {"old": 8192, "new": 4096},
        }
    }
    assert (await root.get("/api/settings")).json()["cert_import_max_files"] == 3
