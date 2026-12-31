"""Where a binding's SSL Check connects, and what the last check says (M4 WP-4c).

A binding's "SSL Check address" (``binding.confirm``, ``app.probe`` target format) is where the
service presents its certificate. Left empty (decided 2026-12-09 11:02):

- the device's management service is checked on the target's own address and port (the
  management API presents that certificate), so a push to it is checked before and after and
  rolled back on failure;
- any other service is not checked ("not set"): its certificate is served elsewhere (another
  port or address) and checking the management port would compare the wrong certificate.

A certificate no client of the device sees (``DeviceDefinition.unseen``, M5 WP-4n) has no address
and is never checked.

A certificate that several servers of the device present (``DeviceDefinition.checks_per_server``,
FortiADC virtual servers; M5 WP-4m) has an address and a last check for each in ``binding_check``,
and ``binding.confirm`` is empty.
"""

import ipaddress
import uuid
from collections.abc import Collection
from enum import StrEnum

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.devices import DeviceDefinition
from app.models import Binding, BindingCheck, Target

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
    if definition is not None and binding.service in definition.unseen:
        return None
    if binding.confirm:
        return binding.confirm
    if definition is not None and definition.management_service == binding.service:
        return target_address(target)
    return None


async def server_checks(
    db: AsyncSession, binding_ids: Collection[uuid.UUID]
) -> dict[uuid.UUID, list[BindingCheck]]:
    """The checks per server of the bindings that have them (M5 WP-4m), by server name. The
    caller has already checked that the bindings can be read."""
    found: dict[uuid.UUID, list[BindingCheck]] = {}
    if binding_ids:
        rows = await db.scalars(
            select(BindingCheck)
            .where(BindingCheck.binding_id.in_(binding_ids))
            .order_by(BindingCheck.server)
        )
        for row in rows:
            found.setdefault(row.binding_id, []).append(row)
    return found


# A binding's state from its servers': the first of these that one of them has.
_WORST = (
    CheckState.MISMATCH,
    CheckState.OLDER,
    CheckState.UNREACHABLE,
    CheckState.NOT_CHECKED,
    CheckState.MATCH,
)


def worst_state(states: Collection[CheckState]) -> CheckState:
    """What the one-line views (topology) show for a binding with a check per server."""
    return next((state for state in _WORST if state in states), CheckState.NOT_SET)


def check_state(
    binding: Binding | BindingCheck,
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
