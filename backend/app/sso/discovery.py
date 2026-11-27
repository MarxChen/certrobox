"""Login page: which sign-in method an identifier leads to, and its rate limit.

Order: an existing account (username, or email when it is unique) decides — local accounts
get the password field, external ones their source; otherwise an email domain registered to
an enabled source leads there; everything else (unknown identifiers included) gets the
password field, indistinguishable from a local account. The same queries run every time, so
the response time does not depend on whether the account exists.
"""

import datetime as dt
import uuid
from dataclasses import dataclass

from sqlalchemy import delete, exists, func, or_, select
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import AccountType, RateLimitCounter, TenantIdp, TenantIdpDomain, User, UserIdentity
from app.sso.config import email_domain

MAX_IDENTIFIER = 320
_NO_ID = uuid.UUID(int=0)


@dataclass(frozen=True)
class Discovered:
    idp: TenantIdp | None  # None: show the password field


async def sso_enabled(db: AsyncSession) -> bool:
    return bool(await db.scalar(select(exists().where(TenantIdp.enabled.is_(True)))))


async def discover(db: AsyncSession, identifier: str) -> Discovered:
    ident = identifier.strip()[:MAX_IDENTIFIER]
    domain = email_domain(ident) or ""
    users = list(
        await db.scalars(
            select(User).where(or_(User.username == ident, User.email == ident)).limit(5)
        )
    )
    by_name = next((u for u in users if u.username.lower() == ident.lower()), None)
    by_email = [u for u in users if u.email and u.email.lower() == ident.lower()]
    account = by_name or (by_email[0] if len(by_email) == 1 else None)

    domain_idp = await db.scalar(
        select(TenantIdp)
        .join(TenantIdpDomain, TenantIdpDomain.idp_id == TenantIdp.id)
        .where(TenantIdpDomain.domain == domain, TenantIdp.enabled.is_(True))
    )
    # The account's most recently used enabled source (queried for every identifier).
    bound_idp = await db.scalar(
        select(TenantIdp)
        .join(UserIdentity, UserIdentity.provider_id == TenantIdp.id)
        .where(
            UserIdentity.user_id == (account.id if account else _NO_ID),
            TenantIdp.enabled.is_(True),
        )
        .order_by(UserIdentity.last_login_at.desc().nulls_last())
        .limit(1)
    )
    account_domain = (email_domain(account.email) if account and account.email else None) or ""
    account_domain_idp = await db.scalar(
        select(TenantIdp)
        .join(TenantIdpDomain, TenantIdpDomain.idp_id == TenantIdp.id)
        .where(
            TenantIdpDomain.domain == account_domain,
            TenantIdp.enabled.is_(True),
            TenantIdp.tenant_id.is_not_distinct_from(account.tenant_id if account else _NO_ID),
        )
    )

    if account is not None:
        if account.account_type is AccountType.LOCAL:
            return Discovered(None)
        return Discovered(bound_idp or account_domain_idp)
    return Discovered(domain_idp)


@dataclass(frozen=True)
class RateDecision:
    allowed: bool
    # True only for the first request over the limit in this window (audited once).
    first_rejection: bool


async def hit(db: AsyncSession, bucket: str, limit: int, window_seconds: int = 60) -> (
    RateDecision
):
    """Count one request in a fixed window shared by every API instance (in the DB)."""
    now = dt.datetime.now(dt.UTC)
    epoch = int(now.timestamp())
    window = dt.datetime.fromtimestamp(epoch - epoch % window_seconds, dt.UTC)
    stmt = insert(RateLimitCounter).values(bucket=bucket[:100], window_start=window, count=1)
    count = await db.scalar(
        stmt.on_conflict_do_update(
            index_elements=["bucket", "window_start"],
            set_={"count": RateLimitCounter.count + 1},
        ).returning(RateLimitCounter.count)
    )
    await db.execute(
        delete(RateLimitCounter).where(
            RateLimitCounter.window_start < func.now() - dt.timedelta(minutes=10)
        )
    )
    await db.commit()
    n = int(count or 0)
    return RateDecision(allowed=n <= limit, first_rejection=n == limit + 1)
