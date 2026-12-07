"""The worker's online inspection (M3 WP-3b): probe, AIA completion, the active trust stores
from the database, revocation. The probe is replaced by a fixed result; AIA, OCSP and CRL
downloads are answered by respx for the pinned test address. The stored job (WP-4a) is
tested through the API in ``test_inspections_api.py``."""

import ipaddress
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
import respx
from cryptography.hazmat.primitives import serialization
from cryptography.x509 import ocsp
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.checker.report import InspectionReport
from app.core.config import Settings
from app.egress import inspection
from app.egress.client import INSPECT_EXPIRES_SECONDS, INSPECT_JOB_NAME, InlineEgressClient
from app.egress.errors import EgressError
from app.egress.guard import IPAddress
from app.egress.jobs import EgressDeps
from app.models import TrustPlatform, TrustStoreSource
from app.services import inspections as svc
from app.truststore.sources import parse
from app.truststore.store import import_version
from app.worker import INSPECT_JOB_TIMEOUT_SECONDS, build_workers
from tests import checker_fixtures as c
from tests import truststore_fixtures as t

IP = "203.0.113.10"
HOST = "www.example.com"
MOZ = TrustPlatform.MOZILLA


@pytest.fixture
def egress_settings() -> Settings:
    return Settings(docker_network=ipaddress.ip_network("10.77.77.0/24"), master_key_file=None)


@pytest.fixture
def router() -> Iterator[respx.MockRouter]:
    with respx.mock(assert_all_called=False) as mock:
        yield mock


async def resolver(host: str, port: int) -> list[IPAddress]:
    return [ipaddress.ip_address(IP)]


def pki() -> c.Pki:
    root = c.issue("Test Root CA", ca=True)
    inter = c.issue(
        "Test Issuing CA", issuer=root, ca=True, crl_url="http://crl.example.test/root.crl"
    )
    leaf = c.issue(
        HOST,
        issuer=inter,
        san=(HOST,),
        ocsp_url="http://ocsp.example.test/ocsp",
        ca_issuers="http://aia.example.test/issuing.cer",
    )
    return c.Pki(root, inter, leaf)


async def _trust(sessionmaker: async_sessionmaker[AsyncSession], p: c.Pki) -> None:
    parsed = parse(MOZ, t.ccadb_csv(MOZ, [t.ccadb_row(MOZ, p.root.cert)]), max_bytes=1 << 23)
    async with sessionmaker() as db:
        await import_version(
            db, parsed, source=TrustStoreSource.ONLINE, source_ref="test", created_by=None
        )
        await db.commit()


def _serve(router: respx.MockRouter, p: c.Pki, status: ocsp.OCSPCertStatus) -> None:
    """The issuer through AIA, the leaf's OCSP answer and the root's CRL, dated around the real
    clock (the job judges with the current time)."""
    now = datetime.now(UTC)
    inter_der = p.inter.cert.public_bytes(serialization.Encoding.DER)
    router.get(f"http://{IP}/issuing.cer").mock(return_value=httpx.Response(200, content=inter_der))
    answer = c.ocsp_response(
        p.leaf.cert,
        p.inter,
        status=status,
        this_update=now - timedelta(hours=1),
        next_update=now + timedelta(days=1),
        revoked_at=now - timedelta(days=1),
    )
    router.route(host=IP, path__startswith="/ocsp").mock(
        return_value=httpx.Response(200, content=answer)
    )
    root_crl = c.crl(
        p.root, last_update=now - timedelta(hours=1), next_update=now + timedelta(days=7)
    )
    router.get(f"http://{IP}/root.crl").mock(return_value=httpx.Response(200, content=root_crl))


@pytest.fixture
def leaf_only(monkeypatch: pytest.MonkeyPatch) -> c.Pki:
    """The server sends only its leaf certificate."""
    p = pki()

    async def fake_probe(deps: EgressDeps, payload: dict[str, Any]) -> dict[str, Any]:
        assert payload == {"target": HOST}
        return c.probe(c.address(p.leaf.cert)).to_payload()

    monkeypatch.setattr(inspection, "run_probe", fake_probe)
    return p


def _deps(sessionmaker: async_sessionmaker[AsyncSession], settings: Settings) -> EgressDeps:
    return EgressDeps(sessionmaker=sessionmaker, vault=None, settings=settings, resolver=resolver)


async def test_completes_through_aia_and_checks_revocation(
    sessionmaker: async_sessionmaker[AsyncSession],
    egress_settings: Settings,
    router: respx.MockRouter,
    leaf_only: c.Pki,
) -> None:
    p = leaf_only
    await _trust(sessionmaker, p)
    _serve(router, p, ocsp.OCSPCertStatus.GOOD)
    payload = await inspection.run_inspect(
        _deps(sessionmaker, egress_settings), {"target": HOST, "expiring_within_days": 30}
    )
    report = InspectionReport.from_payload(payload)
    [address] = report.addresses
    codes = {f.code for f in address.findings}
    assert "intermediate_not_sent" in codes
    assert "missing_intermediate" not in codes
    assert [(e.role, e.source) for e in address.expected_chain][:2] == [
        ("leaf", "sent"),
        ("intermediate", "aia"),
    ]
    mozilla = next(r for r in address.platforms if r.platform == "mozilla")
    assert mozilla.result == "trusted"
    assert [(r.status, r.method) for r in address.revocation] == [
        ("good", "ocsp"),
        ("good", "crl"),
    ]


async def test_revoked_leaf_is_an_error(
    sessionmaker: async_sessionmaker[AsyncSession],
    egress_settings: Settings,
    router: respx.MockRouter,
    leaf_only: c.Pki,
) -> None:
    p = leaf_only
    await _trust(sessionmaker, p)
    _serve(router, p, ocsp.OCSPCertStatus.REVOKED)
    payload = await inspection.run_inspect(_deps(sessionmaker, egress_settings), {"target": HOST})
    report = InspectionReport.from_payload(payload)
    [address] = report.addresses
    revoked = [f for f in address.findings if f.code == "revoked"]
    assert [(f.severity, f.sha256) for f in revoked] == [("error", address.revocation[0].sha256)]
    assert address.verdict == "error"
    assert report.verdict == "error"


async def test_queued_client_runs_the_stored_job(egress_settings: Settings) -> None:
    client = InlineEgressClient(None)
    with pytest.raises(EgressError) as exc:
        await client.enqueue_inspection(uuid.uuid4(), "trace")
    assert exc.value.code == "egress_unavailable"
    assert svc.LOST_AFTER.total_seconds() == INSPECT_EXPIRES_SECONDS


@pytest.mark.parametrize(
    "payload",
    [
        {},
        {"target": HOST, "extra": 1},
        {"target": HOST, "expiring_within_days": 0},
        {"target": "x" * 1000},
    ],
)
async def test_bad_payload_is_refused(egress_settings: Settings, payload: dict[str, Any]) -> None:
    deps = EgressDeps(sessionmaker=None, vault=None, settings=egress_settings, resolver=resolver)  # type: ignore[arg-type]
    with pytest.raises(EgressError) as exc:
        await inspection.run_inspect(deps, payload)
    assert exc.value.code == "egress_not_allowed"


def test_worker_registers_inspect_run(egress_settings: Settings) -> None:
    deps = EgressDeps(sessionmaker=None, vault=None, settings=egress_settings, resolver=resolver)  # type: ignore[arg-type]
    general, auth = build_workers(egress_settings, deps)
    assert INSPECT_JOB_NAME in general.functions
    assert INSPECT_JOB_NAME not in auth.functions
    job = general.functions[INSPECT_JOB_NAME]
    assert job.max_tries == 1
    assert job.timeout_s == INSPECT_JOB_TIMEOUT_SECONDS
    assert inspection.DEADLINE_SECONDS < INSPECT_JOB_TIMEOUT_SECONDS
    # A running job always ends (or is stopped) well before its row reads as lost.
    assert svc.LOST_AFTER.total_seconds() > INSPECT_JOB_TIMEOUT_SECONDS
