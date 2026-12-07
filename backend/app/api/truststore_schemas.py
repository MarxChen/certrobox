"""Request / response models for the trust store API (M3 WP-1)."""

import base64
import binascii
import uuid
from datetime import datetime
from typing import Annotated

from pydantic import BaseModel, BeforeValidator, ConfigDict

from app.models import TrustPlatform, TrustRefreshResult, TrustStoreSource

# Largest uploaded list. Published lists are a few hundred KB to a few MB; the JSON body (base64)
# must also stay under nginx's general 10 MB body limit.
UPLOAD_MAX_BYTES = 7 * 1024 * 1024
_B64_MAX = UPLOAD_MAX_BYTES * 4 // 3 + 64 * 1024


def _decode_b64(value: object) -> bytes:
    # Fixed messages: the validation error handler never echoes the input either.
    if not isinstance(value, str):
        raise ValueError("expected a base64 string")
    if len(value) > _B64_MAX:
        raise ValueError("file too large")
    try:
        return base64.b64decode("".join(value.split()), validate=True)
    except (binascii.Error, ValueError):
        raise ValueError("invalid base64") from None


Base64Bytes = Annotated[bytes, BeforeValidator(_decode_b64)]


class TrustStoreUpload(BaseModel):
    """A published list (CCADB CSV; Android: the AOSP archive or PEM text), base64-encoded.
    The file name is not taken."""

    model_config = ConfigDict(extra="forbid")

    content: Base64Bytes


class ActiveVersionOut(BaseModel):
    id: uuid.UUID
    created_at: datetime
    source: TrustStoreSource
    root_count: int


class TrustStorePlatformOut(BaseModel):
    platform: TrustPlatform
    source_url: str
    active: ActiveVersionOut | None
    version_count: int
    refresh_requested_at: datetime | None
    # An update was asked for and has not finished yet (nor been dropped: see the API).
    refresh_pending: bool
    last_checked_at: datetime | None
    last_result: TrustRefreshResult | None
    last_error_code: str | None


class TrustStoresOut(BaseModel):
    auto_update: bool
    max_bytes: int
    upload_max_bytes: int
    # The viewer may update, upload and switch versions (system administrators).
    can_manage: bool
    platforms: list[TrustStorePlatformOut]


class TrustStoreVersionOut(BaseModel):
    id: uuid.UUID
    platform: TrustPlatform
    created_at: datetime
    source: TrustStoreSource
    source_ref: str
    root_count: int
    skipped_count: int
    invalid_count: int
    is_active: bool
    created_by: str | None


class TrustRootOut(BaseModel):
    sha256: str
    subject: str
    issuer: str
    not_before: datetime
    not_after: datetime
    attrs: dict[str, str]


class TrustStoreImportOut(BaseModel):
    result: TrustRefreshResult
    version_id: uuid.UUID | None
    root_count: int
    skipped_count: int
    invalid_count: int


class RefreshQueuedOut(BaseModel):
    queued: bool
