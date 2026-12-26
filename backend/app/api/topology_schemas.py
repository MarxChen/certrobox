"""Certificate topology (UI v2 WP-4, approved 2026-12-13 as W4-Q2 A): read-only views of one
certificate or one push target with their bindings, for the topology canvas."""

import uuid
from datetime import datetime

from pydantic import BaseModel

from app.agent.protocol import Outcome
from app.api.cert_schemas import CertificateOut
from app.api.target_schemas import BindingOut, TargetOut
from app.models.push import PushStatus


class TopologyJob(BaseModel):
    """The binding's most recent push job (cleanup and remove jobs are not counted)."""

    id: uuid.UUID
    status: PushStatus
    outcome: Outcome | None
    code: str | None
    created_at: datetime
    finished_at: datetime | None


class TopologyBinding(BindingOut):
    last_job: TopologyJob | None


class TopologySite(BaseModel):
    id: uuid.UUID
    name: str


class CertificateTopology(BaseModel):
    """Certificate → bindings → targets, limited to the targets the caller can read."""

    certificate: CertificateOut
    bindings: list[TopologyBinding]
    targets: list[TargetOut]
    sites: list[TopologySite]


class OverviewTopology(BaseModel):
    """Every binding the caller can read (the page's default view, owner request 2026-12-13),
    at most ``limit`` of them by certificate name, target name and service. ``total`` counts
    them all; ``certificates`` holds the bound certificates the caller can read."""

    bindings: list[TopologyBinding]
    certificates: list[CertificateOut]
    targets: list[TargetOut]
    sites: list[TopologySite]
    total: int
    limit: int


class TargetTopology(BaseModel):
    """Target → bindings → certificates. ``certificates`` holds the bound certificates the
    caller can read; a binding whose certificate is not among them shows its name only."""

    target: TargetOut
    bindings: list[TopologyBinding]
    certificates: list[CertificateOut]
    sites: list[TopologySite]
