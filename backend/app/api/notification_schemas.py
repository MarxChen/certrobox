"""Notification bell (UI v2 WP-5, V2-Q6 A, approved 2026-12-12 / 2026-12-14): built from
existing data until the M7 notification centre exists."""

import uuid
from datetime import datetime

from pydantic import BaseModel

from app.api.push_schemas import PushJobOut
from app.certs.expiry import ExpiryStatus


class ExpiryNotice(BaseModel):
    certificate_id: uuid.UUID
    name: str
    expiry_status: ExpiryStatus
    days_remaining: int | None
    not_after: datetime
    # When the certificate entered its status (expired: not_after; urgent: computed from the
    # tenant's urgent days).
    since: datetime


class PushNotices(BaseModel):
    items: list[PushJobOut]
    total: int
    unread: int


class ExpiryNotices(BaseModel):
    items: list[ExpiryNotice]
    total: int
    unread: int


class PinNotice(BaseModel):
    """A job pinned a new management certificate of the target by itself (M5 WP-4t, T-11)."""

    target_id: uuid.UUID
    name: str
    kind: str
    changed_at: datetime


class PinNotices(BaseModel):
    items: list[PinNotice]
    total: int
    unread: int


class Notifications(BaseModel):
    """At most ``limit`` items per group; ``total`` and ``unread`` count them all."""

    push: PushNotices
    expiry: ExpiryNotices
    pins: PinNotices
    seen_at: datetime | None
    limit: int
    push_days: int


class NotificationsSeen(BaseModel):
    seen_at: datetime
