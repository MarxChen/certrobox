"""Inspection results (M3 WP-4): one row per inspected target, file or library version.

Field definitions were approved by the project owner with AUTH-WP-4 on 2026-12-07 (M3-Q06,
``docs/decisions.md`` "M3 WP-4a"). The table keeps design 01 §4.1's name ``probe_result``: the
push post-check (M4) and the periodic scan (M7) will store their results here too.

A row is created ``queued`` by the API and completed by the worker. ``tenant_id`` NULL is a
platform-level inspection (system administrators only, M3-Q15). Tenant consistency of the Site
is enforced by a composite foreign key, as for certificates; deleting a Site or a tenant
deletes its results (the audit log keeps the record of every inspection).
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import (
    CheckConstraint,
    DateTime,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    LargeBinary,
    String,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, created_at, str_enum, uuid_pk
from app.models.enums import InspectionKind, InspectionStatus, InspectionVerdict, KeyPairResult

TARGET_MAX = 300
ERROR_CODE_MAX = 64
LEAF_NAME_MAX = 255


class ProbeResultRecord(Base):
    __tablename__ = "probe_result"
    __table_args__ = (
        ForeignKeyConstraint(
            ["site_id", "tenant_id"],
            ["site.id", "site.tenant_id"],
            name="fk_probe_result_site_tenant",
            ondelete="CASCADE",
        ),
        CheckConstraint("site_id IS NULL OR tenant_id IS NOT NULL", name="site_needs_tenant"),
        CheckConstraint("(kind = 'online') = (target IS NOT NULL)", name="target_only_for_online"),
        CheckConstraint(
            "(kind = 'version') = (version_id IS NOT NULL AND certificate_id IS NOT NULL)",
            name="version_only_for_version",
        ),
        CheckConstraint("(kind = 'file') = (input_der IS NOT NULL)", name="input_only_for_file"),
        CheckConstraint(
            "(status = 'done') = (report IS NOT NULL AND verdict IS NOT NULL)",
            name="done_has_report",
        ),
        CheckConstraint("(status = 'failed') = (error_code IS NOT NULL)", name="failed_has_code"),
        CheckConstraint("report IS NULL OR jsonb_typeof(report) = 'object'", name="report_object"),
        Index("ix_probe_result_tenant_id_created_at", "tenant_id", text("created_at DESC")),
        Index("ix_probe_result_status_created_at", "status", "created_at"),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(ForeignKey("tenant.id", ondelete="CASCADE"))
    site_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    # Rows sent together (one online request with several targets).
    batch_id: Mapped[uuid.UUID | None] = mapped_column(index=True)
    kind: Mapped[InspectionKind] = mapped_column(str_enum(InspectionKind, "inspection_kind"))
    # Online: one target after wildcard expansion, as ``app.probe.parse_target`` reads it.
    target: Mapped[str | None] = mapped_column(String(TARGET_MAX))
    # Version inspection (WP-4b). No foreign keys: the result outlives the version.
    certificate_id: Mapped[uuid.UUID | None] = mapped_column()
    version_id: Mapped[uuid.UUID | None] = mapped_column()
    # File inspection (WP-4b): the uploaded public certificates only, never a private key.
    input_der: Mapped[list[bytes] | None] = mapped_column(ARRAY(LargeBinary))
    key_pair_result: Mapped[KeyPairResult | None] = mapped_column(
        str_enum(KeyPairResult, "key_pair_result")
    )
    status: Mapped[InspectionStatus] = mapped_column(
        str_enum(InspectionStatus, "inspection_status")
    )
    verdict: Mapped[InspectionVerdict | None] = mapped_column(
        str_enum(InspectionVerdict, "inspection_verdict")
    )
    # Why the row failed: an egress / probe code, never exception text.
    error_code: Mapped[str | None] = mapped_column(String(ERROR_CODE_MAX))
    # ``app.checker.report.InspectionReport`` as JSON.
    report: Mapped[dict[str, Any] | None] = mapped_column(JSONB)
    # The leaf's common name (else first SAN) from the report, for lists and titles (WP-6b).
    leaf_name: Mapped[str | None] = mapped_column(String(LEAF_NAME_MAX))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("app_user.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = created_at()
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
