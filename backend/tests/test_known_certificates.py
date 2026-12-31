"""The certificates of a target's last device read that are in the certificate library (M5 WP-4j
P-8): matched by public key, a renewed one with the same key by the expiry date in its name on the
device. Only certificates a binding of the target could have and the caller can read; anything
else stays unknown."""

from datetime import timedelta
from typing import Any

from app.certs.parse import public_key_pin
from app.connectors.base import PUBLIC_KEY_DETAIL
from app.core.config import Settings
from app.models import Site, Tenant
from tests import cert_fixtures as f
from tests.cert_api_helpers import bundle, create, files, hierarchy, renewal
from tests.conftest import ClientFactory
from tests.helpers import Factory
from tests.test_topology_usage import (  # noqa: F401
    as_user,
    devices,
    new_target,
    settings,
    sites,
    store_read,
)


def option(name: str, leaf: Any, member: int = 1) -> dict[str, Any]:
    return {
        "scope": {"group": "sites", "member": member, "vdom": "root"},
        "details": {"certificate": name, PUBLIC_KEY_DETAIL: public_key_pin(leaf)},
        "used_by": ["vs"],
    }


def read_of(*options: dict[str, Any]) -> dict[str, Any]:
    return {"scopes": {"cert_group": list(options)}, "objects": [], "truncated": False}


def device_name(leaf: Any, short: str = "www") -> str:
    return f"{short}-{leaf.not_valid_after_utc:%Y%m%d}"


async def test_matches_the_certificate_and_its_version(
    make_client: ClientFactory,
    factory: Factory,
    settings: Settings,  # noqa: F811
    sites: tuple[Site, Site],  # noqa: F811
) -> None:
    site, _ = sites
    admin = await as_user(make_client, "acme-admin")
    h, upload = bundle()
    created = await create(admin, "www.example.com", upload=upload)
    certificate_id = created.json()["certificate"]["id"]
    # The same key, a later expiry.
    renewed = renewal(h)
    response = await admin.post(
        f"/api/certificates/{certificate_id}/versions",
        json={"files": files(f.pem(renewed.leaf, renewed.inter), f.key_bytes(renewed.leaf_key))},
    )
    assert response.status_code == 201, response.text

    # Another certificate, not in the library.
    stranger = hierarchy().leaf
    target = await new_target(admin, site, "fadc")
    other_day = f"www-{h.leaf.not_valid_after_utc + timedelta(days=1):%Y%m%d}"
    in_vdom = f"www_804-vd1_{renewed.leaf.not_valid_after_utc:%Y%m%d}"
    await store_read(
        factory,
        target,
        read_of(
            option(device_name(h.leaf), h.leaf),
            option(device_name(renewed.leaf), renewed.leaf, 2),
            option("by-hand", h.leaf, 3),
            option(device_name(stranger), stranger, 4),
            option(other_day, h.leaf, 5),
            # In a VDOM of FortiADC (M5 WP-4s).
            option(in_vdom, renewed.leaf, 7),
            # A kind that does not report the key.
            {"scope": {"group": "g", "member": 6}, "details": {"certificate": "x"}, "used_by": []},
        ),
    )
    response = await admin.get(f"/api/targets/{target}/inventory")
    assert response.status_code == 200, response.text
    known = {c["object_name"]: c for c in response.json()["certificates"]}
    assert {name: c["version_no"] for name, c in known.items()} == {
        device_name(h.leaf): 1,
        device_name(renewed.leaf): 2,
        in_vdom: 2,
        # The name does not tell which version; the certificate is known.
        "by-hand": None,
    }
    assert {(c["certificate_id"], c["certificate_name"]) for c in known.values()} == {
        (certificate_id, "www.example.com")
    }


async def test_only_what_the_target_and_the_caller_may_use(
    make_client: ClientFactory,
    factory: Factory,
    settings: Settings,  # noqa: F811
    sites: tuple[Site, Site],  # noqa: F811
) -> None:
    _, beta_site = sites
    admin = await as_user(make_client, "acme-admin")
    beta = await as_user(make_client, "beta-admin")
    site_admin = await as_user(make_client, "beta-site")

    h, upload = bundle()
    read = read_of(option(device_name(h.leaf), h.leaf))

    async def known(client: Any, target: str) -> list[str]:
        response = await client.get(f"/api/targets/{target}/inventory")
        assert response.status_code == 200, response.text
        return [c["certificate_name"] for c in response.json()["certificates"]]

    # Acme has the certificate, Beta's device uses it: Beta learns nothing about it.
    assert (await create(admin, "acme-name", upload=upload)).status_code == 201
    beta_target = await new_target(beta, beta_site, "fadc-beta")
    await store_read(factory, beta_target, read)
    assert await known(beta, beta_target) == []
    assert (await admin.get(f"/api/targets/{beta_target}/inventory")).status_code == 404

    # Beta's own, linked to another Site of Beta: no binding of this target could have it.
    async with factory.sessionmaker() as db:
        organization = await db.get_one(Tenant, beta_site.tenant_id)
    other_site = await factory.site(organization, "Beta DC2")
    response = await create(beta, "beta-name", [other_site.id], upload=upload)
    assert response.status_code == 201, response.text
    assert await known(beta, beta_target) == []
    assert await known(site_admin, beta_target) == []

    # Linked to the target's Site: known to everyone who can read it.
    url = f"/api/certificates/{response.json()['certificate']['id']}"
    response = await beta.patch(url, json={"site_ids": [str(beta_site.id)]})
    assert response.status_code == 200, response.text
    assert await known(beta, beta_target) == ["beta-name"]
    assert await known(site_admin, beta_target) == ["beta-name"]

    # The same certificate twice in the library: which one is meant cannot be told.
    assert (await create(beta, "beta-twin", upload=upload)).status_code == 201
    assert await known(beta, beta_target) == []
