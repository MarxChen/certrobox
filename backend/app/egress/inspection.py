"""One online inspection, run by the worker (M3 WP-3b, 02 section 5.2): probe, complete missing
intermediates through AIA, judge with the platforms' active trust stores, check revocation.

The queue carries only the target text and the expiry threshold; the worker parses the target
again and applies the address guard to every connection (probe, AIA, OCSP, CRL). Reads the
trust stores; writes nothing: storing results, permissions and audit records are the
inspection API's (WP-4).
"""

import asyncio
from datetime import UTC, datetime
from typing import Any

from cryptography import x509
from pydantic import BaseModel, ConfigDict, Field

from app.certs.parse import fingerprint
from app.checker import evaluate_probe
from app.checker.evaluate import apply_revocation, revocation_pairs
from app.checker.order import MISSING_INTERMEDIATE
from app.checker.report import InspectionReport
from app.egress import aia, revocation
from app.egress.errors import EGRESS_NOT_ALLOWED, EgressError
from app.egress.jobs import EgressDeps, run_probe
from app.probe import ProbeResult, tls
from app.probe.target import TARGET_MAX
from app.truststore.anchors import active_stores

# Probe (its own deadline), AIA completion, revocation, and a little for the judging.
DEADLINE_SECONDS = tls.DEADLINE_SECONDS + aia.JOB_SECONDS + revocation.JOB_SECONDS + 10


class InspectRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target: str = Field(max_length=TARGET_MAX)
    # The tenant's expiry threshold (Q-27), decided by the API; None: no expiry warning.
    expiring_within_days: int | None = Field(default=None, ge=1, le=365)


async def _complete(
    deps: EgressDeps, report: InspectionReport
) -> dict[str, list[x509.Certificate]]:
    """AIA downloads for the addresses whose chain does not reach a root (one download per
    distinct top certificate)."""
    tops: dict[str, x509.Certificate] = {}
    wanted: dict[str, str] = {}
    for address in report.addresses:
        if not any(f.code == MISSING_INTERMEDIATE for f in address.findings):
            continue
        pairs = revocation_pairs(address)
        if not pairs:
            continue
        top = pairs[-1][0]
        tops.setdefault(fingerprint(top), top)
        wanted[address.ip or ""] = fingerprint(top)
    found: dict[str, list[x509.Certificate]] = {}
    for fp, top in tops.items():
        result = await aia.fetch_issuers(top, settings=deps.settings, resolver=deps.resolver)
        found[fp] = list(result.certificates)
    return {ip: found[fp] for ip, fp in wanted.items() if found.get(fp)}


async def inspect(deps: EgressDeps, req: InspectRequest) -> InspectionReport:
    probe = ProbeResult.from_payload(await run_probe(deps, {"target": req.target}))
    async with deps.sessionmaker() as db:
        stores = await active_stores(db)
    now = datetime.now(UTC)
    report = evaluate_probe(
        probe, stores=stores, now=now, expiring_within_days=req.expiring_within_days
    )
    completed = await _complete(deps, report)
    if completed:
        report = evaluate_probe(
            probe,
            stores=stores,
            now=now,
            expiring_within_days=req.expiring_within_days,
            completed=completed,
        )
    chains = {a.ip or "": revocation_pairs(a) for a in report.addresses if a.expected_chain}
    results = await revocation.check_chains(
        chains, settings=deps.settings, resolver=deps.resolver, now=now
    )
    return apply_revocation(report, results)


async def run_inspect(deps: EgressDeps, payload: dict[str, Any]) -> dict[str, Any]:
    """Job entry point: returns ``InspectionReport`` as JSON. Raises EgressError(code)."""
    try:
        req = InspectRequest.model_validate(payload)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    async with asyncio.timeout(DEADLINE_SECONDS):
        report = await inspect(deps, req)
    return report.to_payload()
