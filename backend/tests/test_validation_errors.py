"""Request validation errors (422) never echo the submitted values (RSK-01).

Every request below fails validation and carries ``DUMMY``; no response may contain it.
"""

from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient, Response

from app.api.errors import SAFE_ERROR_KEYS, sanitize_validation_errors
from app.main import create_app
from app.models import Role, Tenant
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

DUMMY = "DUMMY-NOT-A-REAL-PASSWORD"
TOO_LONG = DUMMY + "x" * 5000


def _assert_redacted(response: Response) -> list[dict[str, Any]]:
    assert response.status_code == 422, response.text
    assert DUMMY not in response.text
    detail = response.json()["detail"]
    # Still a list: the frontend maps an array detail to "validation_error".
    assert isinstance(detail, list)
    assert detail
    for error in detail:
        assert set(error) <= set(SAFE_ERROR_KEYS)
        assert {"type", "loc", "msg"} <= set(error)
    return detail  # type: ignore[no-any-return]


def test_sanitize_keeps_only_safe_keys() -> None:
    errors = [
        {
            "type": "missing",
            "loc": ("body", "password"),
            "msg": "Field required",
            "input": {"username": "alice", "pw": DUMMY},
            "ctx": {"error": ValueError(DUMMY)},
            "url": "https://errors.pydantic.dev/",
            "future_key": DUMMY,
        },
        {"type": "string_too_short", "loc": ("body", "username"), "msg": "short"},
    ]
    assert sanitize_validation_errors(errors) == [
        {"type": "missing", "loc": ("body", "password"), "msg": "Field required"},
        {"type": "string_too_short", "loc": ("body", "username"), "msg": "short"},
    ]


# --- unauthenticated endpoints (no database needed) ------------------------------------


@pytest.fixture
async def anon() -> Any:
    transport = ASGITransport(app=create_app())
    async with AsyncClient(transport=transport, base_url="https://crx.test") as client:
        yield client


@pytest.mark.parametrize(
    "body",
    [
        # Missing field: the default response echoed the whole body.
        {"username": "repro-nobody", "pw": DUMMY},
        # Too long: the default response echoed the password itself.
        {"username": "repro-nobody", "password": TOO_LONG},
        {"username": "", "password": DUMMY},
    ],
)
async def test_login_validation_error_hides_input(anon: AsyncClient, body: dict[str, str]) -> None:
    detail = _assert_redacted(await anon.post("/api/auth/login", json=body))
    assert detail[0]["loc"][0] == "body"


async def test_login_missing_field_keeps_type_loc_msg(anon: AsyncClient) -> None:
    response = await anon.post("/api/auth/login", json={"username": "u", "pw": DUMMY})
    assert _assert_redacted(response) == [
        {"type": "missing", "loc": ["body", "password"], "msg": "Field required"}
    ]


async def test_malformed_json_hides_input(anon: AsyncClient) -> None:
    response = await anon.post(
        "/api/auth/login",
        content='{"username": "u", "password": "' + DUMMY + '"',
        headers={"Content-Type": "application/json"},
    )
    _assert_redacted(response)


async def test_totp_login_validation_error_hides_input(anon: AsyncClient) -> None:
    response = await anon.post("/api/auth/login/totp", json={"challenge_token": DUMMY})
    _assert_redacted(response)


# --- authenticated endpoints -----------------------------------------------------------


@pytest.fixture
async def acme(factory: Factory) -> Tenant:
    return await factory.tenant("Acme")


@pytest.fixture
async def root(make_client: ClientFactory, factory: Factory) -> AsyncClient:
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    client = make_client()
    await login(client, "root")
    return client


async def test_password_change_validation_error_hides_input(root: AsyncClient) -> None:
    missing = await root.post("/api/me/password", json={"current_password": DUMMY})
    _assert_redacted(missing)
    too_long = await root.post(
        "/api/me/password", json={"current_password": DUMMY, "new_password": TOO_LONG}
    )
    _assert_redacted(too_long)


async def test_password_reset_validation_error_hides_input(
    root: AsyncClient, factory: Factory, acme: Tenant
) -> None:
    alice = await factory.user("alice", tenant=acme)
    # Both sources given: the model validator's error carried the whole body as input.
    response = await root.post(
        f"/api/users/{alice.id}/password", json={"new_password": DUMMY, "generate": True}
    )
    _assert_redacted(response)


async def test_user_create_validation_error_hides_input(root: AsyncClient, acme: Tenant) -> None:
    body = {
        "username": "bob",
        "tenant_id": str(acme.id),
        "password": DUMMY,
        "generate_password": True,
    }
    _assert_redacted(await root.post("/api/users", json=body))


async def test_idp_secret_validation_error_hides_input(root: AsyncClient, acme: Tenant) -> None:
    created = await root.post(
        "/api/identity-providers",
        json={"type": "oidc", "name": "SSO", "tenant_id": str(acme.id)},
    )
    assert created.status_code == 201, created.text
    response = await root.patch(
        f"/api/identity-providers/{created.json()['id']}", json={"client_secret": TOO_LONG}
    )
    _assert_redacted(response)
