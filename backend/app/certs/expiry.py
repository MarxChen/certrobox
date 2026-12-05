"""Expiry status of a certificate in the library (M2 WP-7, Q-27 E2, decided 2026-12-05).

* threshold: the certificate's ``expiry_notify_days``, else the tenant's
  ``expiry_threshold_days`` (design v5; default 30);
* urgent days: the tenant's ``expiry_urgent_days`` (default 7, DS v1.3); never above the
  tenant's threshold, but a certificate's own threshold may be smaller, which leaves no
  "soon" band;
* remaining days: whole days until the current version's ``not_after``, rounded down, so a
  certificate that expired an hour ago has -1 days left.

Site overrides of the threshold are not part of M2 (Q-27). The SQL form in
``app.services.cert_list`` must give the same answers as :func:`expiry_status`.
"""

import math
from datetime import datetime
from enum import StrEnum

DEFAULT_URGENT_DAYS = 7
SECONDS_PER_DAY = 86400


class ExpiryStatus(StrEnum):
    EXPIRED = "expired"
    URGENT = "urgent"
    SOON = "soon"
    VALID = "valid"
    # No current version yet (a certificate created with a CSR, M2 WP-6).
    NO_VERSION = "no_version"


def default_urgent_days(threshold_days: int) -> int:
    """Urgent days of a new tenant that did not choose any."""
    return min(DEFAULT_URGENT_DAYS, threshold_days)


def days_remaining(not_after: datetime, now: datetime) -> int:
    return math.floor((not_after - now).total_seconds() / SECONDS_PER_DAY)


def expiry_status(days: int | None, threshold_days: int, urgent_days: int) -> ExpiryStatus:
    if days is None:
        return ExpiryStatus.NO_VERSION
    if days < 0:
        return ExpiryStatus.EXPIRED
    if days <= urgent_days:
        return ExpiryStatus.URGENT
    if days <= threshold_days:
        return ExpiryStatus.SOON
    return ExpiryStatus.VALID
