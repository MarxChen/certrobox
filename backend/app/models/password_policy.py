"""Password policies (system level or per tenant) and the per-account password history."""

import uuid
from datetime import datetime

from sqlalchemy import (
    Boolean,
    CheckConstraint,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, created_at, uuid_pk

# Bounds shared by the API schemas and the CHECK constraints.
MIN_LENGTH_RANGE = (8, 128)
CLASS_MIN_RANGE = (0, 32)
MAX_AGE_RANGE = (0, 3650)
REMINDER_RANGE = (0, 90)
HISTORY_RANGE = (0, 24)
LOCKOUT_FAILURES_RANGE = (1, 100)
LOCKOUT_MINUTES_RANGE = (1, 1440)
NAME_MAX = 200
DESCRIPTION_MAX = 1000


def _between(column: str, bounds: tuple[int, int]) -> str:
    return f"{column} BETWEEN {bounds[0]} AND {bounds[1]}"


POLICY_CHECKS = {
    "min_length": _between("min_length", MIN_LENGTH_RANGE),
    "min_upper": _between("min_upper", CLASS_MIN_RANGE),
    "min_lower": _between("min_lower", CLASS_MIN_RANGE),
    "min_digit": _between("min_digit", CLASS_MIN_RANGE),
    "min_symbol": _between("min_symbol", CLASS_MIN_RANGE),
    "class_sum": "min_upper + min_lower + min_digit + min_symbol <= min_length",
    "max_age_days": _between("max_age_days", MAX_AGE_RANGE),
    "reminder_days": (
        f"{_between('expiry_reminder_days', REMINDER_RANGE)}"
        " AND (max_age_days = 0 OR expiry_reminder_days < max_age_days)"
    ),
    "history_count": _between("history_count", HISTORY_RANGE),
    "lockout_max_failures": _between("lockout_max_failures", LOCKOUT_FAILURES_RANGE),
    "lockout_minutes": _between("lockout_minutes", LOCKOUT_MINUTES_RANGE),
}


class PasswordPolicy(Base):
    __tablename__ = "password_policy"
    __table_args__ = (
        *(CheckConstraint(sql, name=name) for name, sql in POLICY_CHECKS.items()),
        UniqueConstraint(
            "tenant_id",
            "name",
            name="uq_password_policy_tenant_name",
            postgresql_nulls_not_distinct=True,
        ),
        # At most one default per level (one system default, one per tenant).
        Index(
            "uq_password_policy_default",
            "tenant_id",
            unique=True,
            postgresql_where=text("is_default"),
            postgresql_nulls_not_distinct=True,
        ),
    )

    id: Mapped[uuid.UUID] = uuid_pk()
    # NULL = system level (usable by every account; managed by system administrators only).
    tenant_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("tenant.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(NAME_MAX))
    description: Mapped[str | None] = mapped_column(String(DESCRIPTION_MAX))
    min_length: Mapped[int] = mapped_column(Integer)
    min_upper: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    min_lower: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    min_digit: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    min_symbol: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    # 0 = passwords never expire.
    max_age_days: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    expiry_reminder_days: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    # Number of most recent passwords (including the current one) that cannot be reused.
    history_count: Mapped[int] = mapped_column(Integer, server_default=text("0"))
    lockout_max_failures: Mapped[int] = mapped_column(Integer)
    lockout_minutes: Mapped[int] = mapped_column(Integer)
    check_common_passwords: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    # The password may not contain the username.
    check_username: Mapped[bool] = mapped_column(Boolean, server_default=text("true"))
    # Local accounts must enrol TOTP before they can use the application.
    require_totp: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    is_default: Mapped[bool] = mapped_column(Boolean, server_default=text("false"))
    created_at: Mapped[datetime] = created_at()
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), server_default=func.now(), onupdate=func.now()
    )


class PasswordHistory(Base):
    """argon2 hashes of the account's most recent passwords (the current one included)."""

    __tablename__ = "password_history"

    id: Mapped[uuid.UUID] = uuid_pk()
    user_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("app_user.id", ondelete="CASCADE"), index=True
    )
    password_hash: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = created_at()
