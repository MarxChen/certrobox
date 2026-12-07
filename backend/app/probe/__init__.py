"""TLS Probe (M3 WP-2): connect to a server and report what it actually sends.

A library with no API, database or queue dependency (M3-Q01 W1), so the worker uses it for
inspections and the crx-agent (M4) for the checks before and after a push (D2). It never
verifies the server's certificate: it only collects the chain, the TLS versions and a little
HTTP information; judging them is the checker's job (WP-3).
"""

from app.probe.result import AddressResult, HttpInfo, ProbeResult, SentCert
from app.probe.target import Target, TargetError, parse_target
from app.probe.tls import probe

__all__ = [
    "AddressResult",
    "HttpInfo",
    "ProbeResult",
    "SentCert",
    "Target",
    "TargetError",
    "parse_target",
    "probe",
]
