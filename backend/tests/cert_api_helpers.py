"""Helpers for the certificate library API tests (M2 WP-3)."""

import base64
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from httpx import AsyncClient, Response

from app.core.config import Settings
from tests import cert_fixtures as f


def key_upload_on(settings: Settings) -> Settings:
    """The test settings with private key upload switched on (it is off by default)."""
    return settings.model_copy(update={"cert_key_upload_enabled": True})


def files(*data: bytes) -> list[dict[str, str]]:
    return [{"data": base64.b64encode(d).decode()} for d in data]


def hierarchy(**leaf_options: Any) -> f.Hierarchy:
    """Root -> intermediate -> leaf, valid around the real current time (the API checks
    validity against the clock, unlike the WP-2 unit tests' fixed ``NOW``)."""
    now = datetime.now(UTC)
    start, end = now - timedelta(days=1), now + timedelta(days=365)
    root_key, inter_key, leaf_key = f.ec_key(), f.ec_key(), f.ec_key()
    root = f.make_cert(
        "Test Root CA",
        root_key.public_key(),
        issuer_key=root_key,
        ca=True,
        san=None,
        not_before=start,
        not_after=end,
    )
    inter = f.make_cert(
        "Test Issuing CA",
        inter_key.public_key(),
        issuer=root,
        issuer_key=root_key,
        ca=True,
        san=None,
        not_before=start,
        not_after=end,
    )
    leaf = f.make_cert(
        "www.example.com",
        leaf_key.public_key(),
        issuer=inter,
        issuer_key=inter_key,
        **{"not_before": now - timedelta(days=1), "not_after": now + timedelta(days=90)}
        | leaf_options,
    )
    return f.Hierarchy(root_key, root, inter_key, inter, leaf_key, leaf)


def bundle(h: f.Hierarchy | None = None) -> tuple[f.Hierarchy, list[dict[str, str]]]:
    """Leaf + intermediate (PEM) and the leaf key: the usual upload."""
    h = h or hierarchy()
    return h, files(f.pem(h.leaf, h.inter), f.key_bytes(h.leaf_key))


def renewal(h: f.Hierarchy, *, same_key: bool = True, days: int = 180) -> f.Hierarchy:
    """A renewed leaf from the same intermediate, with the same key unless told otherwise."""
    key = h.leaf_key if same_key else f.ec_key()
    leaf = f.make_cert(
        "www.example.com",
        key.public_key(),
        issuer=h.inter,
        issuer_key=h.inter_key,
        not_before=datetime.now(UTC) - timedelta(days=1),
        not_after=datetime.now(UTC) + timedelta(days=days),
    )
    return f.Hierarchy(h.root_key, h.root, h.inter_key, h.inter, key, leaf)


async def create(
    client: AsyncClient,
    name: str,
    site_ids: Sequence[uuid.UUID | str] = (),
    *,
    tenant_id: uuid.UUID | None = None,
    upload: list[dict[str, str]] | None = None,
    **extra: Any,
) -> Response:
    body: dict[str, Any] = {
        "name": name,
        "site_ids": [str(s) for s in site_ids],
        "files": upload if upload is not None else bundle()[1],
        **extra,
    }
    if tenant_id is not None:
        body["tenant_id"] = str(tenant_id)
    return await client.post("/api/certificates", json=body)


async def created_id(client: AsyncClient, name: str, site_ids: Sequence[uuid.UUID] = ()) -> str:
    response = await create(client, name, site_ids)
    assert response.status_code == 201, response.text
    cert_id: str = response.json()["certificate"]["id"]
    return cert_id
