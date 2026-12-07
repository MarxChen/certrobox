"""Replacement policy rules (M3 WP-5, ``app.checker.policy``): applicability by issuer, done and
the reasons for not done, per address. Local test PKI, no network."""

from datetime import timedelta

from app.checker import evaluate_certificates, evaluate_probe
from app.checker.policy import (
    CHAIN_HAS_ERRORS,
    CHAIN_MISMATCH,
    ISSUED_TOO_EARLY,
    OLD_INTERMEDIATE,
    Policy,
    apply_policies,
)
from app.checker.report import InspectionReport
from tests import checker_fixtures as c
from tests.checker_fixtures import NOW


def _report(pki: c.Pki, *, host: str = "www.example.com") -> InspectionReport:
    probe = c.probe(c.address(pki.leaf.cert, pki.inter.cert), host=host)
    return evaluate_probe(probe, stores=c.stores(pki.root.cert), now=NOW, expiring_within_days=30)


def _results(report: InspectionReport) -> list[tuple[str, str, list[str]]]:
    return [(p.name, p.status, p.reasons) for a in report.addresses for p in a.policies]


def test_done_when_new_intermediate_chain_and_date_hold() -> None:
    pki = c.pki()
    report = _report(pki)
    assert report.verdict == "ok"
    policy = Policy.of(
        id="p1",
        name="2026 SubCA",
        new=[pki.inter.cert],
        expected_chain=[pki.inter.cert, pki.root.cert],
        issued_after=NOW - timedelta(days=60),
    )
    result = apply_policies(report, [policy])
    assert _results(result) == [("2026 SubCA", "done", [])]
    # The verdict is not touched (M3-Q23).
    assert result.verdict == report.verdict
    assert result.addresses[0].findings == report.addresses[0].findings


def test_old_intermediate_is_not_done() -> None:
    pki, other = c.pki(), c.pki()
    policy = Policy.of(id="p1", name="change", new=[other.inter.cert], old=[pki.inter.cert])
    result = apply_policies(_report(pki), [policy])
    assert _results(result) == [("change", "not_done", [OLD_INTERMEDIATE])]


def test_policy_for_another_issuer_does_not_apply() -> None:
    pki, other, third = c.pki(), c.pki(), c.pki()
    policy = Policy.of(id="p1", name="x", new=[other.inter.cert], old=[third.inter.cert])
    assert _results(apply_policies(_report(pki), [policy])) == []


def test_chain_mismatch_and_issue_date() -> None:
    pki = c.pki()
    policy = Policy.of(
        id="p1",
        name="strict",
        new=[pki.inter.cert],
        # The root is missing from the policy's chain.
        expected_chain=[pki.inter.cert],
        # The leaf was issued 30 days before NOW.
        issued_after=NOW - timedelta(days=10),
    )
    result = apply_policies(_report(pki), [policy])
    assert _results(result) == [("strict", "not_done", [CHAIN_MISMATCH, ISSUED_TOO_EARLY])]


def test_errors_on_the_address_make_it_not_done() -> None:
    pki = c.pki()
    report = _report(pki, host="other.example.com")
    assert report.verdict == "error"
    policy = Policy.of(id="p1", name="change", new=[pki.inter.cert])
    assert _results(apply_policies(report, [policy])) == [
        ("change", "not_done", [CHAIN_HAS_ERRORS])
    ]


def test_each_address_is_judged_on_its_own() -> None:
    new, old = c.pki(), c.pki()
    # Same root for both intermediates is not needed: each address has its own chain.
    probe = c.probe(
        c.address(new.leaf.cert, new.inter.cert, ip="192.0.2.10"),
        c.address(old.leaf.cert, old.inter.cert, ip="192.0.2.11"),
    )
    report = evaluate_probe(
        probe, stores=c.stores(new.root.cert, old.root.cert), now=NOW, expiring_within_days=30
    )
    policy = Policy.of(id="p1", name="change", new=[new.inter.cert], old=[old.inter.cert])
    result = apply_policies(report, [policy])
    by_ip = {a.ip: [(p.status, p.reasons) for p in a.policies] for a in result.addresses}
    assert by_ip["192.0.2.10"] == [("done", [])]
    assert by_ip["192.0.2.11"] == [("not_done", [OLD_INTERMEDIATE])]


def test_file_reports_and_no_policies() -> None:
    pki = c.pki()
    report = evaluate_certificates(
        [pki.leaf.cert, pki.inter.cert],
        stores=c.stores(pki.root.cert),
        now=NOW,
        expiring_within_days=30,
    )
    assert apply_policies(report, []) is report
    policy = Policy.of(id="p1", name="change", new=[pki.inter.cert])
    [address] = apply_policies(report, [policy]).addresses
    assert address.ip is None
    assert [(p.policy_id, p.status) for p in address.policies] == [("p1", "done")]
    # Stored reports round-trip through JSON with their policies.
    stored = InspectionReport.from_payload(apply_policies(report, [policy]).to_payload())
    assert stored.addresses[0].policies[0].name == "change"
