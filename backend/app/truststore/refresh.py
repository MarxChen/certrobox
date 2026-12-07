"""Worker job: download one platform's trust store list and store it (M3-Q01 W1, M3-Q03 S1).

The API (an administrator's "update now") and the scheduler (weekly) only name a platform;
the URL comes from ``SOURCE_URLS`` in this module, never from a request. The download goes
through ``app.egress.aia.fetch``: the address guard, redirects checked hop by hop, a size cap
(system setting ``truststore_max_bytes``) and a timeout. No database session is held while
connecting out.

Scheduled runs (no requesting user) are skipped when ``truststore_auto_update`` is off, or when
the platform was checked successfully less than ``STALE_AFTER`` ago; the scheduler asks daily,
so a new installation is filled within a day and the lists are refreshed weekly.

Every run that does not skip writes one ``truststore.update`` audit record (success or failure),
with the requesting user, or ``system`` for scheduled runs, and the API request's trace id.
"""

import asyncio
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select

from app.audit.log import SYSTEM_ACTOR, AuditEntry, append
from app.egress import aia
from app.egress.errors import EGRESS_NOT_ALLOWED, EgressError
from app.egress.jobs import EgressDeps
from app.models import (
    AuditResult,
    TrustPlatform,
    TrustRefreshResult,
    TrustStoreSource,
    TrustStoreStatus,
    User,
)
from app.services.system_settings import load_settings
from app.truststore import sources, store

_CCADB = "https://ccadb.my.salesforce-sites.com/ccadb/Report?Name="
SOURCE_URLS: dict[TrustPlatform, str] = {
    TrustPlatform.MICROSOFT: _CCADB + "MicrosoftTLSServerAuthenticationCSV",
    TrustPlatform.APPLE: _CCADB + "AppleTLSServerAuthenticationCSV",
    TrustPlatform.CHROME: _CCADB + "ChromeTLSServerAuthenticationCSV",
    TrustPlatform.MOZILLA: _CCADB + "MozillaTLSServerAuthenticationCSV",
    # gitiles serves a directory as a gzip tar archive under +archive/.
    TrustPlatform.ANDROID: (
        "https://android.googlesource.com/platform/external/conscrypt/"
        "+archive/refs/heads/main/apex/ca-certificates/files.tar.gz"
    ),
}

FETCH_TIMEOUT_SECONDS = 60.0
# The whole job (download, parse, store); arq stops it a little later at most.
JOB_SECONDS = 150.0
STALE_AFTER = timedelta(days=6)
AUDIT_ACTION = "truststore.update"
TRACE_ID_MAX = 64
SKIPPED = "skipped"


class RefreshRequest(BaseModel):
    """What goes over the queue: a platform, who asked, and the request's trace id."""

    model_config = ConfigDict(extra="forbid")

    platform: TrustPlatform
    requested_by: uuid.UUID | None = None
    trace_id: str | None = Field(default=None, max_length=TRACE_ID_MAX)


def failure_code(code: str) -> str:
    """Download failures reuse the AIA codes; record them under the trust store prefix."""
    return code.replace("aia_", "truststore_", 1)


async def _should_skip(deps: EgressDeps, req: RefreshRequest) -> bool:
    if req.requested_by is not None:
        return False
    async with deps.sessionmaker() as db:
        if not (await load_settings(db)).truststore_auto_update:
            return True
        status = await db.scalar(
            select(TrustStoreStatus).where(TrustStoreStatus.platform == req.platform)
        )
    if status is None or status.last_checked_at is None:
        return False
    if status.last_result is TrustRefreshResult.FAILED:
        return False
    return datetime.now(UTC) - status.last_checked_at < STALE_AFTER


async def run_truststore_refresh(deps: EgressDeps, payload: dict[str, Any]) -> dict[str, Any]:
    try:
        req = RefreshRequest.model_validate(payload)
    except ValueError:
        raise EgressError(EGRESS_NOT_ALLOWED) from None
    if await _should_skip(deps, req):
        return {"result": SKIPPED}
    async with deps.sessionmaker() as db:
        max_bytes = (await load_settings(db)).truststore_max_bytes
        user = await db.get(User, req.requested_by) if req.requested_by else None
        actor = (user.id, user.username) if user is not None else (None, SYSTEM_ACTOR)
    url = SOURCE_URLS[req.platform]
    parsed: sources.ParsedStore | None = None
    error: str | None = None
    try:
        async with asyncio.timeout(JOB_SECONDS):
            body = await aia.fetch(
                url,
                deps.settings,
                deps.resolver,
                max_bytes=max_bytes,
                timeout_seconds=FETCH_TIMEOUT_SECONDS,
            )
            parsed = await asyncio.to_thread(sources.parse, req.platform, body, max_bytes=max_bytes)
    except aia.AiaFailure as exc:
        error = failure_code(exc.code)
    except sources.TrustStoreError as exc:
        error = exc.code
    except TimeoutError:
        error = failure_code(aia.TIMEOUT)

    def entry(result: AuditResult, reason: str | None, details: dict[str, Any]) -> AuditEntry:
        return AuditEntry(
            action=AUDIT_ACTION,
            result=result,
            actor_label=actor[1],
            actor_user_id=actor[0],
            trace_id=req.trace_id,
            object_type="trust_store",
            object_id=req.platform.value,
            reason=reason,
            details={"platform": req.platform.value, "source": "online", **details},
        )

    async with deps.sessionmaker() as db:
        if parsed is None:
            await store.mark_checked(db, req.platform, TrustRefreshResult.FAILED, error)
            await append(db, entry(AuditResult.FAILURE, error, {}))
            await db.commit()
            return {"result": TrustRefreshResult.FAILED.value, "code": error}
        outcome = await store.import_version(
            db,
            parsed,
            source=TrustStoreSource.ONLINE,
            source_ref=url,
            created_by=actor[0],
        )
        await store.mark_checked(db, req.platform, outcome.result)
        await append(db, entry(AuditResult.SUCCESS, None, outcome.details()))
        await db.commit()
    return outcome.details()
