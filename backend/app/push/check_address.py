"""Where a binding's SSL Check connects, and what the last check says (M4 WP-4c).

A binding's "SSL Check address" (``binding.confirm``, ``app.probe`` target format) is where the
service presents its certificate. Left empty (decided 2026-12-09 11:02):

- the device's management service is checked on the target's own address and port (the
  management API presents that certificate), so a push to it is checked before and after and
  rolled back on failure;
- any other service is not checked ("not set"): its certificate is served elsewhere (another
  port or address) and checking the management port would compare the wrong certificate.
"""

import ipaddress
from enum import StrEnum

from app.connectors.devices import DeviceDefinition
from app.models import Binding, Target

# check_result for a measurement that answered (app.probe's codes otherwise).
CHECK_OK = "ok"


class CheckState(StrEnum):
    """The binding's SSL Check state, as listed with it (F-5)."""

    MATCH = "match"  # the device presents the certificate's current version
    OLDER = "older"  # another version of the bound certificate
    MISMATCH = "mismatch"  # some other certificate
    UNREACHABLE = "unreachable"  # the last check measured nothing (check_result says why)
    NOT_CHECKED = "not_checked"  # never measured
    NOT_SET = "not_set"  # no SSL Check address, and not the management service


def _address(host: str) -> str:
    """``host`` for app.probe: an IPv6 literal goes in brackets."""
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return host
    return f"[{ip}]" if ip.version == 6 else str(ip)


def target_address(target: Target) -> str:
    """The target's management address in app.probe's format: ``host:port``, or
    ``host@ip:port`` when a host name has a registered IP (connect there, SNI = host)."""
    if target.ip is None:
        return f"{_address(target.host)}:{target.port}"
    return f"{target.host}@{_address(str(target.ip))}:{target.port}"


def check_address(
    binding: Binding, target: Target, definition: DeviceDefinition | None
) -> str | None:
    """The address a push's checks and "SSL Check now" use, or None for not set."""
    if binding.confirm:
        return binding.confirm
    if definition is not None and definition.management_service == binding.service:
        return target_address(target)
    return None


def check_state(
    binding: Binding,
    *,
    configured: bool,
    current_fingerprint: str | None,
    version_fingerprints: frozenset[str],
) -> CheckState:
    """``current_fingerprint``: the certificate's current version; ``version_fingerprints``:
    all versions of the bound certificate."""
    if not configured:
        return CheckState.NOT_SET
    failed = binding.check_result is not None and binding.check_result != CHECK_OK
    if (
        failed
        and binding.checked_at is not None
        and (binding.observed_at is None or binding.checked_at >= binding.observed_at)
    ):
        return CheckState.UNREACHABLE
    observed = binding.observed_fingerprint
    if observed is None:
        return CheckState.NOT_CHECKED
    if observed == current_fingerprint:
        return CheckState.MATCH
    if observed in version_fingerprints:
        return CheckState.OLDER
    return CheckState.MISMATCH
