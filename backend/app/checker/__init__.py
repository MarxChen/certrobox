"""Rule engine of the inspection (M3 WP-3): judges what the TLS probe collected.

A library with no API, database or queue dependency (M3-Q01): the worker uses it now, the
crx-agent's checks around a push later (D2).
"""

from app.checker.evaluate import evaluate_address, evaluate_certificates, evaluate_probe
from app.checker.report import AddressReport, CheckFinding, InspectionReport, PlatformResult
from app.checker.trust import PLATFORMS, Anchor, PlatformStore

__all__ = [
    "PLATFORMS",
    "AddressReport",
    "Anchor",
    "CheckFinding",
    "InspectionReport",
    "PlatformResult",
    "PlatformStore",
    "evaluate_address",
    "evaluate_certificates",
    "evaluate_probe",
]
