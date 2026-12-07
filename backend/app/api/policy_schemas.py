"""Request / response models for replacement policies (M3 WP-5)."""

import uuid
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

from app.api.cert_schemas import Base64Bytes
from app.models.replacement_policy import CERTS_MAX, DESCRIPTION_MAX, NAME_MAX

PolicyName = Annotated[
    str, StringConstraints(strip_whitespace=True, min_length=1, max_length=NAME_MAX)
]
Description = Annotated[str, StringConstraints(strip_whitespace=True, max_length=DESCRIPTION_MAX)]
# One CA certificate per item, PEM or DER, base64-encoded (size checked by the route).
CertList = list[Base64Bytes]


class _PolicyFields(BaseModel):
    description: Description | None = None
    enabled: bool | None = None
    old_intermediates: CertList | None = Field(default=None, max_length=CERTS_MAX)
    # The chain above the leaf, the new intermediate first; [] or null on update clears it.
    expected_chain: CertList | None = Field(default=None, max_length=CERTS_MAX)
    # The leaf must be issued (notBefore) after this time.
    issued_after: datetime | None = None


class PolicyCreate(_PolicyFields):
    model_config = ConfigDict(extra="forbid")

    # Omitted: the caller's only tenant; for a system administrator, a platform policy.
    tenant_id: uuid.UUID | None = None
    name: PolicyName
    new_intermediates: CertList = Field(min_length=1, max_length=CERTS_MAX)


class PolicyUpdate(_PolicyFields):
    """Absent fields stay; ``expected_chain: []`` and ``issued_after: null`` with
    ``clear_issued_after`` remove those checks."""

    model_config = ConfigDict(extra="forbid")

    name: PolicyName | None = None
    new_intermediates: CertList | None = Field(default=None, min_length=1, max_length=CERTS_MAX)
    clear_issued_after: bool = False


class PolicyCert(BaseModel):
    sha256: str
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    pem: str


class PolicyOut(BaseModel):
    id: uuid.UUID
    tenant_id: uuid.UUID | None
    name: str
    description: str | None
    enabled: bool
    new_intermediates: list[PolicyCert]
    old_intermediates: list[PolicyCert]
    expected_chain: list[PolicyCert] | None
    issued_after: datetime | None
    created_by: uuid.UUID | None
    created_at: datetime
    updated_at: datetime
