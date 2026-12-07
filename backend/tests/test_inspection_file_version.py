"""File and library-version inspections (M3 WP-4b): the isolated file reader, private key
pairing and M3-Q19, version scope, the worker, audit and isolation.

The worker runs in-process (``InlineEgressClient``). Nothing connects anywhere: the test
certificates carry no AIA, OCSP or CRL addresses.
"""

import json
import uuid
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from fastapi import FastAPI
from httpx import AsyncClient
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.certs.errors import IssueCode
from app.certs.inspect_file import FileRequest, read_file
from app.certs.limits import ImportLimits
from app.core.config import Settings
from app.egress import inspection
from app.egress.client import InlineEgressClient
from app.models import (
    AuditResult,
    InspectionKind,
    InspectionStatus,
    ProbeResultRecord,
    Role,
    Site,
    Tenant,
)
from tests import cert_fixtures as f
from tests.cert_api_helpers import bundle, create, files, hierarchy, key_upload_on
from tests.conftest import ClientFactory
from tests.helpers import Factory, login

FILE = "/api/inspections/file"
VERSION = "/api/inspections/version"


@pytest.fixture
def settings(settings: Settings) -> Settings:
    return key_upload_on(settings)


@dataclass
class World:
    acme: Tenant
    beta: Tenant
    site1: Site
    site2: Site


@pytest.fixture
async def world(factory: Factory) -> World:
    acme = await factory.tenant("Acme")
    beta = await factory.tenant("Beta")
    site1 = await factory.site(acme, "DC1")
    site2 = await factory.site(acme, "DC2")
    await factory.user("root", roles=[(Role.SYSTEM_ADMIN, None)])
    await factory.user("acme-admin", tenant=acme, roles=[(Role.TENANT_ADMIN, None)])
    await factory.user("acme-ro", tenant=acme, roles=[(Role.READONLY, None)])
    await factory.user("site1-admin", tenant=acme, roles=[(Role.SITE_ADMIN, site1)])
    await factory.user("beta-admin", tenant=beta, roles=[(Role.TENANT_ADMIN, None)])
    return World(acme, beta, site1, site2)


async def as_user(make_client: ClientFactory, username: str) -> AsyncClient:
    client = make_client()
    await login(client, username)
    return client


def audit_text(rows: list[Any]) -> str:
    return json.dumps([r.details for r in rows], ensure_ascii=False) + "".join(
        str(r.reason) for r in rows
    )


# --- the file reader (child process work) ----------------------------------------------------


def test_read_file_keeps_only_public_material() -> None:
    h = hierarchy()
    outcome = read_file(
        FileRequest((f.pem(h.leaf, h.inter), f.key_bytes(h.leaf_key)), None, ImportLimits())
    )
    assert outcome.certificates == (f.der(h.leaf), f.der(h.inter))
    assert (outcome.has_private_key, outcome.key_matches) == (True, True)
    assert "key" in outcome.formats
    assert not any(isinstance(v, bytes) and b"PRIVATE" in v for v in outcome.certificates)

    other = f.ec_key()
    outcome = read_file(FileRequest((f.pem(h.leaf), f.key_bytes(other)), None, ImportLimits()))
    assert (outcome.has_private_key, outcome.key_matches) == (True, False)

    # A key without one leaf to compare with: no answer.
    outcome = read_file(FileRequest((f.pem(h.inter), f.key_bytes(other)), None, ImportLimits()))
    assert (outcome.has_private_key, outcome.key_matches) == (True, None)

    outcome = read_file(FileRequest((b"garbage",), None, ImportLimits()))
    assert outcome.certificates == ()
    assert [x.code for x in outcome.findings] == [IssueCode.UNPARSEABLE]

    limits = ImportLimits(max_files=1)
    outcome = read_file(FileRequest((f.pem(h.leaf), f.pem(h.inter)), None, limits))
    assert [x.code for x in outcome.findings] == [IssueCode.TOO_MANY_FILES]


# --- file inspections ------------------------------------------------------------------------


async def test_file_with_matching_key(
    make_client: ClientFactory, world: World, factory: Factory
) -> None:
    h, upload = bundle()
    client = await as_user(make_client, "acme-admin")
    response = await client.post(FILE, json={"files": upload})
    assert response.status_code == 202, response.text
    [item] = response.json()["items"]
    assert (item["kind"], item["status"], item["key_pair_result"]) == ("file", "done", "match")
    assert item["tenant_id"] == str(world.acme.id)
    assert item["target"] is None
    # No target, so lists name the result by its leaf (WP-6b).
    assert item["leaf_name"] == "www.example.com"
    [listed] = (await client.get("/api/inspections")).json()["items"]
    assert listed["leaf_name"] == "www.example.com"
    detail = (await client.get(f"/api/inspections/{item['id']}")).json()
    assert detail["leaf_name"] == "www.example.com"
    [address] = detail["report"]["addresses"]
    assert address["probe_result"] == "file"
    assert "private_key_mismatch" not in [x["code"] for x in address["findings"]]
    sent = [c["sha256"] for c in address["certificates"]]
    assert len(sent) == 2

    # The fullchain of a file result: leaf and intermediate.
    chain = await client.get(f"/api/inspections/{item['id']}/fullchain")
    assert chain.status_code == 200, chain.text
    pems = x509.load_pem_x509_certificates(chain.content)
    assert [p.public_bytes(serialization.Encoding.DER) for p in pems] == [
        f.der(h.leaf),
        f.der(h.inter),
    ]

    [run] = await factory.audit("inspection.run")
    assert run.result == AuditResult.SUCCESS
    assert run.details["kind"] == "file"
    assert run.details["files"] == 2
    assert run.details["certificates"] == 2
    assert run.details["pairing"] == "match"
    assert "key" in run.details["formats"]
    [complete] = await factory.audit("inspection.complete")
    assert (complete.result, complete.details["kind"]) == (AuditResult.SUCCESS, "file")


async def test_file_with_another_key_is_a_mismatch(
    make_client: ClientFactory, world: World
) -> None:
    h = hierarchy()
    client = await as_user(make_client, "acme-admin")
    upload = files(f.pem(h.leaf, h.inter), f.key_bytes(f.ec_key()))
    [item] = (await client.post(FILE, json={"files": upload})).json()["items"]
    assert (item["key_pair_result"], item["verdict"]) == ("mismatch", "error")
    detail = (await client.get(f"/api/inspections/{item['id']}")).json()
    codes = [x["code"] for x in detail["report"]["addresses"][0]["findings"]]
    assert "private_key_mismatch" in codes


async def test_pfx_password_never_kept(
    make_client: ClientFactory,
    world: World,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    h = hierarchy()
    upload = files(f.pfx(h.leaf_key, h.leaf, [h.inter]))
    client = await as_user(make_client, "root")
    response = await client.post(FILE, json={"files": upload, "password": f.PASSWORD})
    assert response.status_code == 202, response.text
    [item] = response.json()["items"]
    assert (item["status"], item["key_pair_result"], item["tenant_id"]) == ("done", "match", None)
    async with sessionmaker() as db:
        row = await db.get(ProbeResultRecord, uuid.UUID(item["id"]))
        assert row is not None
        assert row.input_der == [f.der(h.leaf), f.der(h.inter)]
        stored = json.dumps(row.report, ensure_ascii=False)
    key_pem = f.key_bytes(h.leaf_key).decode()
    everything = stored + audit_text(await factory.audit())
    assert f.PASSWORD not in everything
    assert key_pem.splitlines()[1] not in everything

    # Wrong password: the file cannot be read.
    response = await client.post(FILE, json={"files": upload, "password": "not-the-pfx-pw-7731"})
    assert response.status_code == 422
    assert response.json()["detail"]["code"] == "inspection_file_rejected"
    assert "not-the-pfx-pw-7731" not in audit_text(await factory.audit())


async def test_key_refused_when_key_upload_is_off(
    make_client: ClientFactory,
    world: World,
    app: FastAPI,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    app.state.resources.settings.cert_key_upload_enabled = False
    client = await as_user(make_client, "acme-admin")
    options = (await client.get("/api/inspections/options")).json()
    assert options["private_key_upload_enabled"] is False
    assert (options["file_max_bytes"], options["file_max_files"]) == (1_048_576, 10)

    h, upload = bundle()
    response = await client.post(FILE, json={"files": upload})
    assert (response.status_code, response.json()["detail"]) == (
        422,
        "private_key_upload_disabled",
    )
    [failed] = await factory.audit("inspection.run")
    assert (failed.result, failed.reason) == (AuditResult.FAILURE, "private_key_upload_disabled")
    async with sessionmaker() as db:
        assert (await db.scalars(select(ProbeResultRecord))).all() == []

    # Certificates alone are fine.
    response = await client.post(FILE, json={"files": files(f.pem(h.leaf, h.inter))})
    assert response.status_code == 202, response.text
    [item] = response.json()["items"]
    assert (item["status"], item["key_pair_result"]) == ("done", None)


async def test_file_formats_and_rejections(
    make_client: ClientFactory, world: World, factory: Factory
) -> None:
    h = hierarchy()
    client = await as_user(make_client, "acme-admin")
    for upload in (
        files(f.der(h.leaf)),
        files(f.p7b(h.leaf, h.inter, encoding=serialization.Encoding.DER)),
    ):
        response = await client.post(FILE, json={"files": upload})
        assert response.status_code == 202, response.text
        assert response.json()["items"][0]["status"] == "done"

    response = await client.post(FILE, json={"files": files(b"not a certificate")})
    assert response.status_code == 422
    assert response.json()["detail"] == {
        "code": "inspection_file_rejected",
        "findings": [
            {
                "code": "unparseable",
                "severity": "reject",
                "fingerprint": None,
                "detail": {"file": 0},
            }
        ],
    }
    failed = (await factory.audit("inspection.run"))[-1]
    assert (failed.result, failed.reason) == (AuditResult.FAILURE, "inspection_file_rejected")

    response = await client.post(
        FILE,
        content=b"{}",
        headers={"content-type": "application/json", "content-length": str(3 * 1024 * 1024)},
    )
    assert response.status_code == 413


async def test_file_permissions_and_isolation(make_client: ClientFactory, world: World) -> None:
    _, upload = bundle()
    readonly = await as_user(make_client, "acme-ro")
    assert (await readonly.post(FILE, json={"files": upload})).status_code == 403
    beta = await as_user(make_client, "beta-admin")
    response = await beta.post(FILE, json={"files": upload, "tenant_id": str(world.acme.id)})
    assert response.status_code == 404
    [item] = (await beta.post(FILE, json={"files": upload})).json()["items"]
    acme = await as_user(make_client, "acme-admin")
    assert (await acme.get(f"/api/inspections/{item['id']}")).status_code == 404
    assert (await readonly.get(f"/api/inspections/{item['id']}")).status_code == 404
    assert (await beta.get(f"/api/inspections/{item['id']}")).status_code == 200


# --- version inspections ---------------------------------------------------------------------


async def library_version(
    client: AsyncClient, name: str, sites: Sequence[Site] = ()
) -> tuple[str, str]:
    response = await create(client, name, [s.id for s in sites])
    assert response.status_code == 201, response.text
    body = response.json()
    return body["certificate"]["id"], body["version"]["id"]


async def test_version_inspection(
    make_client: ClientFactory, world: World, factory: Factory
) -> None:
    acme = await as_user(make_client, "acme-admin")
    cert_id, version_id = await library_version(acme, "web")
    response = await acme.post(VERSION, json={"certificate_id": cert_id, "version_id": version_id})
    assert response.status_code == 202, response.text
    [item] = response.json()["items"]
    assert (item["kind"], item["status"]) == ("version", "done")
    assert item["leaf_name"] == "www.example.com"
    assert (item["certificate_id"], item["version_id"]) == (cert_id, version_id)
    assert (item["tenant_id"], item["site_id"]) == (str(world.acme.id), None)
    detail = (await acme.get(f"/api/inspections/{item['id']}")).json()
    assert detail["report"]["addresses"][0]["probe_result"] == "file"
    assert len(detail["report"]["addresses"][0]["certificates"]) == 2

    [run] = await factory.audit("inspection.run")
    assert (run.details["certificate_id"], run.details["version_id"]) == (cert_id, version_id)
    [complete] = await factory.audit("inspection.complete")
    assert complete.details["version_id"] == version_id

    # A system administrator's version inspection belongs to the certificate's tenant.
    root = await as_user(make_client, "root")
    [item] = (
        await root.post(VERSION, json={"certificate_id": cert_id, "version_id": version_id})
    ).json()["items"]
    assert item["tenant_id"] == str(world.acme.id)


async def test_version_scope(make_client: ClientFactory, world: World) -> None:
    acme = await as_user(make_client, "acme-admin")
    dc1 = await library_version(acme, "dc1", [world.site1])
    dc2 = await library_version(acme, "dc2", [world.site2])
    shared = await library_version(acme, "shared")

    def body(ids: tuple[str, str], **extra: str) -> dict[str, str]:
        return {"certificate_id": ids[0], "version_id": ids[1], **extra}

    site1 = await as_user(make_client, "site1-admin")
    for ids in (dc1, shared):
        response = await site1.post(VERSION, json=body(ids))
        assert response.status_code == 202, response.text
        assert response.json()["items"][0]["site_id"] == str(world.site1.id)
    assert (await site1.post(VERSION, json=body(dc2))).status_code == 404

    beta = await as_user(make_client, "beta-admin")
    assert (await beta.post(VERSION, json=body(dc1))).status_code == 404
    readonly = await as_user(make_client, "acme-ro")
    assert (await readonly.post(VERSION, json=body(dc1))).status_code == 403

    # The version must belong to the certificate.
    assert (await acme.post(VERSION, json=body((dc1[0], dc2[1])))).status_code == 404
    response = await acme.post(VERSION, json=body(dc1, site_id=str(world.site2.id)))
    assert (response.status_code, response.json()["detail"]) == (422, "certificate_not_in_site")
    response = await acme.post(VERSION, json=body(shared, site_id=str(world.site2.id)))
    assert response.status_code == 202


async def test_version_deleted_before_the_worker(
    world: World,
    egress: InlineEgressClient,
    factory: Factory,
    sessionmaker: async_sessionmaker[AsyncSession],
) -> None:
    async with sessionmaker() as db:
        row = ProbeResultRecord(
            tenant_id=world.acme.id,
            kind=InspectionKind.VERSION,
            certificate_id=uuid.uuid4(),
            version_id=uuid.uuid4(),
            status=InspectionStatus.QUEUED,
        )
        db.add(row)
        await db.commit()
        row_id = row.id
    assert egress.deps is not None
    result = await inspection.run_stored(egress.deps, {"id": str(row_id)})
    assert result == {"status": "failed"}
    async with sessionmaker() as db:
        stored = await db.get(ProbeResultRecord, row_id)
        assert stored is not None
        assert stored.error_code == "inspection_version_not_found"
    [complete] = await factory.audit("inspection.complete")
    assert (complete.result, complete.reason) == (
        AuditResult.FAILURE,
        "inspection_version_not_found",
    )
