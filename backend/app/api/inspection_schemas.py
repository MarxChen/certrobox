"""Request / response models for the inspection API (M3 WP-4)."""

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.api.cert_schemas import _Upload
from app.checker.report import InspectionReport
from app.models import InspectionKind, InspectionStatus, InspectionVerdict, KeyPairResult
from app.probe.target import TARGET_MAX
from app.services.inspections import MAX_LINES


class OnlineInspectionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # One target per item: "example.com", "example.com:8443", "example.com@192.0.2.10",
    # an IP address, or "*.example.com" for the configured subdomains. Empty items are ignored;
    # the length limits here only bound the request, the counted limits answer 422 by code.
    targets: list[Annotated[str, StringConstraints(max_length=TARGET_MAX + 10)]] = Field(
        min_length=1, max_length=MAX_LINES * 5
    )
    # Owner of the results. Omitted: the caller's only tenant (and Site); for a system
    # administrator, a platform-level inspection (M3-Q15).
    tenant_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None


class FileInspectionCreate(_Upload):
    """A certificate file in the import formats, with an optional private key (only where
    private-key upload is on, M3-Q19) and its password; neither is stored."""

    model_config = ConfigDict(extra="forbid")

    tenant_id: uuid.UUID | None = None
    site_id: uuid.UUID | None = None


class VersionInspectionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    certificate_id: uuid.UUID
    version_id: uuid.UUID
    # The result belongs to the certificate's tenant; a Site is optional for tenant-wide
    # callers and needed for Site-scoped callers with several Sites.
    site_id: uuid.UUID | None = None


class InspectionOut(BaseModel):
    id: uuid.UUID
    batch_id: uuid.UUID | None
    kind: InspectionKind
    target: str | None
    certificate_id: uuid.UUID | None
    version_id: uuid.UUID | None
    tenant_id: uuid.UUID | None
    site_id: uuid.UUID | None
    # A queued or running inspection older than ten minutes reads as failed
    # ("inspection_lost").
    status: InspectionStatus
    verdict: InspectionVerdict | None
    error_code: str | None
    key_pair_result: KeyPairResult | None
    # The leaf's common name (else first SAN), once done; set from WP-6b on, older results
    # are filled in by migration 0013.
    leaf_name: str | None
    created_by: uuid.UUID | None
    created_at: datetime
    started_at: datetime | None
    finished_at: datetime | None


class InspectionDetail(InspectionOut):
    report: InspectionReport | None


class InspectionPage(BaseModel):
    items: list[InspectionOut]
    total: int


class BatchQueued(BaseModel):
    batch_id: uuid.UUID
    items: list[InspectionOut]


class InspectionOptions(BaseModel):
    wildcard_subdomains: list[str]
    max_lines: int
    max_targets: int
    max_outstanding: int
    # File inspections use the import limits (M2-Q23 settings).
    file_max_bytes: int
    file_max_files: int
    file_max_certs: int
    private_key_upload_enabled: bool
