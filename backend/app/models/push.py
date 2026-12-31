"""Push jobs and their steps (M4 WP-2b).

Fields approved by the project owner with AUTH-WP-2 on 2026-12-08 (M4-Q03), plus ``job_type``
(decided 2026-12-08 13:39 for the delayed cleanup, M4-Q09): a cleanup is a job too, so it
shares the one-job-per-target rule, the step log and the audit records.

Jobs outlive their targets and bindings (like ``audit_log``): ``target_id`` and ``binding_id``
have no foreign key, and the target's name, kind and the service are kept as a snapshot. The
version pushed is a real foreign key (versions are never deleted).
"""

import uuid
from datetime import datetime
from enum import StrEnum
from typing import Any

from sqlalchemy import (
    CHAR,
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    PrimaryKeyConstraint,
    String,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.agent.protocol import Outcome
from app.db.base import Base, created_at, str_enum, uuid_pk
from app.models.target import KIND_MAX, NAME_MAX, SERVICE_MAX

CODE_MAX = 64
DETAIL_MAX = 200
TRACE_ID_MAX = 64


class PushJobType(StrEnum):
    PUSH = "push"
    CLEANUP = "cleanup"
    # Take the certificate off the device when its binding is deleted (WP-7, migration 0018).
    REMOVE = "remove"


class PushStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    DONE = "done"


class PushTrigger(StrEnum):
    # "Push now" by a person.
    MANUAL = "manual"
    # The one automatic retry after a temporary failure (W2-d).
    RETRY = "retry"
    # Started by the platform's schedule (delayed cleanup, M4-Q09).
    SCHEDULE = "schedule"


ACTIVE = (PushStatus.QUEUED.value, PushStatus.RUNNING.value)


class PushJob(Base):
    __tablename__ = "push_job"
    __table_args__ = (
        ForeignKeyConstraint(
            ["certificate_id", "tenant_id"],
            ["certificate.id", "certificate.tenant_id"],
            name="fk_push_job_certificate_tenant",
            ondelete="RESTRICT",
        ),
        ForeignKeyConstraint(
            ["version_id", "certificate_id"],
            ["cert_version.id", "cert_version.certificate_id"],
            name="fk_push_job_version_certificate",
            ondelete="RESTRICT",
        ),
        # One job at a time per target (pushes and cleanups alike).
        Index(
            "uq_push_job_target_active",
            "target_id",
            unique=True,
            postgresql_where=text("status IN ('queued', 'running')"),
        ),
        Index("ix_push_job_binding_id_created_at", "binding_id", "created_at"),
        Index(
            "ix_push_job_next_retry_at",
            "next_retry_at",
            postgresql_where=text("next_retry_at IS NOT NULL"),
        ),
        CheckConstraint("attempt >= 1", name="attempt"),
        CheckConstraint("(status = 'done') = (outcome IS NOT NULL)", name="outcome_when_done"),
        CheckConstraint(
            "pre_fingerprint IS NULL OR pre_fingerprint ~ '^[0-9a-f]{64}$'",
            name="pre_fingerprint_hex",
        ),
        CheckConstraint(
            "post_fingerprint IS NULL OR post_fingerprint ~ '^[0-9a-f]{64}$'",
            name="post_fingerprint_hex",
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID] = mapped_column(index=True)
    # Copied from the target: Site-scoped reads filter on it.
    site_id: Mapped[uuid.UUID] = mapped_column(index=True)
    job_type: Mapped[PushJobType] = mapped_column(
        str_enum(PushJobType, "push_job_type"), server_default=PushJobType.PUSH.value
    )
    # No foreign keys: records outlive targets and bindings (W2-h).
    target_id: Mapped[uuid.UUID] = mapped_column(index=True)
    binding_id: Mapped[uuid.UUID] = mapped_column()
    target_name: Mapped[str] = mapped_column(String(NAME_MAX))
    target_kind: Mapped[str] = mapped_column(String(KIND_MAX))
    service: Mapped[str] = mapped_column(String(SERVICE_MAX))
    # The binding's scope when the job was created (M5 WP-1, W1-d), kept with the snapshot.
    scope: Mapped[dict[str, Any]] = mapped_column(
        JSONB, server_default=text("'{}'::jsonb"), default=dict
    )
    certificate_id: Mapped[uuid.UUID] = mapped_column(index=True)
    # The version pushed (cleanup: the version whose objects are kept).
    version_id: Mapped[uuid.UUID] = mapped_column()
    status: Mapped[PushStatus] = mapped_column(str_enum(PushStatus, "push_status"))
    outcome: Mapped[Outcome | None] = mapped_column(str_enum(Outcome, "push_outcome"))
    # Why: the agent's or the Connector's code, or the console's (``worker_lost`` ...).
    code: Mapped[str | None] = mapped_column(String(CODE_MAX))
    trigger: Mapped[PushTrigger] = mapped_column(str_enum(PushTrigger, "push_trigger"))
    # No foreign key (audit_log style): the account may be deleted later.
    requested_by: Mapped[uuid.UUID | None] = mapped_column()
    retry_of: Mapped[uuid.UUID | None] = mapped_column()
    attempt: Mapped[int] = mapped_column(Integer, server_default=text("1"), default=1)
    trace_id: Mapped[str | None] = mapped_column(String(TRACE_ID_MAX))
    # The person accepted pushing although no rollback may be possible (M4-Q15, WP-5a).
    accept_no_rollback: Mapped[bool] = mapped_column(
        Boolean, server_default=text("false"), default=False
    )
    # Force push (M5 WP-4t): the SSL Check neither stopped nor rolled back the push.
    force: Mapped[bool] = mapped_column(Boolean, server_default=text("false"), default=False)
    # Leaf fingerprints measured before / after.
    pre_fingerprint: Mapped[str | None] = mapped_column(CHAR(64))
    post_fingerprint: Mapped[str | None] = mapped_column(CHAR(64))
    # The agent's ResultMessage (no secrets).
    result: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    next_retry_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = created_at()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class PushJobStep(Base):
    """The job's log (G-19 / Q-33): one row per agent step, no device response text."""

    __tablename__ = "push_job_step"
    __table_args__ = (PrimaryKeyConstraint("job_id", "seq"),)

    job_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("push_job.id", ondelete="CASCADE"))
    seq: Mapped[int] = mapped_column(Integer)
    step: Mapped[str] = mapped_column(String(32))
    started_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    ok: Mapped[bool] = mapped_column(Boolean)
    code: Mapped[str | None] = mapped_column(String(CODE_MAX))
    detail: Mapped[str | None] = mapped_column(String(DETAIL_MAX))
