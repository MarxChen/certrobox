"""Server-side sessions and pending second-factor login challenges. Only token hashes are stored."""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String, text
from sqlalchemy.dialects.postgresql import INET, JSONB
from sqlalchemy.orm import Mapped, mapped_column

from app.auth.client_ip import IPAddress
from app.db.base import Base, created_at, uuid_pk


class UserSession(Base):
    __tablename__ = "user_session"

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("app_user.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    csrf_token_hash: Mapped[str] = mapped_column(String(64))
    # Session issued only so the account can enrol TOTP (require_admin_totp policy).
    totp_enrollment_only: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    login_provider: Mapped[str] = mapped_column(String(32))
    # External account source used for this login (NULL for local logins).
    login_idp_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("tenant_idp.id", ondelete="SET NULL")
    )
    login_ip: Mapped[IPAddress | None] = mapped_column(INET)
    user_agent: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = created_at()
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    totp_verified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Password re-verification (local accounts without TOTP); accepted only for private key
    # download (M2-Q03 C), never in place of totp_verified_at.
    password_reauth_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoked_reason: Mapped[str | None] = mapped_column(String(64))


class LoginChallenge(Base):
    """Primary authentication succeeded; waiting for the TOTP code."""

    __tablename__ = "login_challenge"

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("app_user.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    login_provider: Mapped[str] = mapped_column(String(32))
    login_idp_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("tenant_idp.id", ondelete="CASCADE")
    )
    client_ip: Mapped[IPAddress | None] = mapped_column(INET)
    # Policy violation codes of the password used in the first step (never the password).
    password_violations: Mapped[list[str]] = mapped_column(
        JSONB, server_default=text("'[]'::jsonb"), default=list
    )
    created_at: Mapped[datetime] = created_at()
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
