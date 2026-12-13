"""Global search (UI v2 WP-5, W5-Q1 A, approved 2026-12-14): the top bar's grouped results.

Only display fields: no device parameters, credentials, keys or certificate bodies.
"""

import uuid
from typing import Literal

from pydantic import BaseModel

from app.certs.expiry import ExpiryStatus


class SearchCertificate(BaseModel):
    id: uuid.UUID
    name: str
    tenant_id: uuid.UUID
    tenant_name: str
    # Subject DN of the current version; None without a version.
    subject_dn: str | None
    expiry_status: ExpiryStatus
    days_remaining: int | None


class SearchTarget(BaseModel):
    id: uuid.UUID
    name: str
    kind: str
    host: str
    port: int
    tenant_id: uuid.UUID
    tenant_name: str
    site_id: uuid.UUID
    site_name: str


class SearchOrganization(BaseModel):
    """A tenant or a Site; ``tenant_name`` is the Site's tenant (None for a tenant)."""

    kind: Literal["tenant", "site"]
    id: uuid.UUID
    name: str
    tenant_id: uuid.UUID
    tenant_name: str | None


class CertificateHits(BaseModel):
    items: list[SearchCertificate]
    total: int


class TargetHits(BaseModel):
    items: list[SearchTarget]
    total: int


class OrganizationHits(BaseModel):
    items: list[SearchOrganization]
    total: int


class SearchResult(BaseModel):
    """At most ``limit`` items per group; ``total`` counts every match in the caller's scope.
    ``organizations`` is null for tenant accounts (only platform accounts get it, W5-Q2 A)."""

    q: str
    limit: int
    certificates: CertificateHits
    targets: TargetHits
    organizations: OrganizationHits | None
