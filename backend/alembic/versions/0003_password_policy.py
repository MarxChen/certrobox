"""Password policies, password history, the per-account policy assignment, and the login
challenge's record of first-step password policy violations.

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-26
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0003"
down_revision: str | Sequence[str] | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Range checks as of this revision (mirrors app.models.password_policy.POLICY_CHECKS).
POLICY_CHECKS = {
    "min_length": "min_length BETWEEN 8 AND 128",
    "min_upper": "min_upper BETWEEN 0 AND 32",
    "min_lower": "min_lower BETWEEN 0 AND 32",
    "min_digit": "min_digit BETWEEN 0 AND 32",
    "min_symbol": "min_symbol BETWEEN 0 AND 32",
    "class_sum": "min_upper + min_lower + min_digit + min_symbol <= min_length",
    "max_age_days": "max_age_days BETWEEN 0 AND 3650",
    "reminder_days": (
        "expiry_reminder_days BETWEEN 0 AND 90"
        " AND (max_age_days = 0 OR expiry_reminder_days < max_age_days)"
    ),
    "history_count": "history_count BETWEEN 0 AND 24",
    "lockout_max_failures": "lockout_max_failures BETWEEN 1 AND 100",
    "lockout_minutes": "lockout_minutes BETWEEN 1 AND 1440",
}

# An account may only use a system-level policy or one of its own tenant's policies; a policy
# never moves between tenants. Together these mean deleting a tenant (which cascades to its
# policies) can never be blocked by another tenant's or a platform account's assignment.
POLICY_TENANT_SQL = (
    """
CREATE FUNCTION crx_app_user_policy_tenant_match() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    policy_tenant uuid;
BEGIN
    IF NEW.password_policy_id IS NULL THEN
        RETURN NEW;
    END IF;
    SELECT tenant_id INTO policy_tenant FROM password_policy WHERE id = NEW.password_policy_id;
    IF NOT FOUND THEN
        RETURN NEW;  -- the foreign key reports the missing policy
    END IF;
    IF policy_tenant IS NOT NULL AND policy_tenant IS DISTINCT FROM NEW.tenant_id THEN
        RAISE EXCEPTION 'password policy belongs to another tenant'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
""",
    """
CREATE TRIGGER app_user_policy_tenant_match
    BEFORE INSERT OR UPDATE OF password_policy_id ON app_user
    FOR EACH ROW EXECUTE FUNCTION crx_app_user_policy_tenant_match();
""",
    """
CREATE FUNCTION crx_password_policy_tenant_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
        RAISE EXCEPTION 'password_policy.tenant_id cannot be changed'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
""",
    """
CREATE TRIGGER password_policy_tenant_immutable BEFORE UPDATE OF tenant_id ON password_policy
    FOR EACH ROW EXECUTE FUNCTION crx_password_policy_tenant_immutable();
""",
)

# Built-in system default following NIST SP 800-63B (see docs/design.md, 密碼政策, and
# docs/decisions.md, M1d). TOTP is not required by default.
SEED_DEFAULT_SQL = """
INSERT INTO password_policy (
    tenant_id, name, description, min_length, min_upper, min_lower, min_digit, min_symbol,
    max_age_days, expiry_reminder_days, history_count, lockout_max_failures, lockout_minutes,
    check_common_passwords, check_username, require_totp, is_default
) VALUES (
    NULL, 'predefined-pwd-rule', '依據 NIST SP 800-63B', 12, 0, 0, 0, 0,
    0, 0, 0, 5, 15,
    true, true, false, true
)
"""


def upgrade() -> None:
    op.create_table(
        "password_policy",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=True),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("description", sa.String(length=1000), nullable=True),
        sa.Column("min_length", sa.Integer(), nullable=False),
        sa.Column("min_upper", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("min_lower", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("min_digit", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("min_symbol", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("max_age_days", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column(
            "expiry_reminder_days", sa.Integer(), server_default=sa.text("0"), nullable=False
        ),
        sa.Column("history_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("lockout_max_failures", sa.Integer(), nullable=False),
        sa.Column("lockout_minutes", sa.Integer(), nullable=False),
        sa.Column(
            "check_common_passwords", sa.Boolean(), server_default=sa.text("true"), nullable=False
        ),
        sa.Column("check_username", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("require_totp", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("is_default", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        *(
            sa.CheckConstraint(sql, name=op.f(f"ck_password_policy_{name}"))
            for name, sql in POLICY_CHECKS.items()
        ),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenant.id"],
            name=op.f("fk_password_policy_tenant_id_tenant"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_password_policy")),
        sa.UniqueConstraint(
            "tenant_id",
            "name",
            name="uq_password_policy_tenant_name",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(
        op.f("ix_password_policy_tenant_id"), "password_policy", ["tenant_id"], unique=False
    )
    op.create_index(
        "uq_password_policy_default",
        "password_policy",
        ["tenant_id"],
        unique=True,
        postgresql_where=sa.text("is_default"),
        postgresql_nulls_not_distinct=True,
    )

    op.create_table(
        "password_history",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("user_id", sa.Uuid(), nullable=False),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["app_user.id"],
            name=op.f("fk_password_history_user_id_app_user"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_password_history")),
    )
    op.create_index(
        op.f("ix_password_history_user_id"), "password_history", ["user_id"], unique=False
    )

    op.add_column("app_user", sa.Column("password_policy_id", sa.Uuid(), nullable=True))
    # Existing accounts start counting from the upgrade, so the upgrade expires nobody.
    op.add_column(
        "app_user",
        sa.Column(
            "password_changed_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
    )
    op.create_foreign_key(
        op.f("fk_app_user_password_policy_id_password_policy"),
        "app_user",
        "password_policy",
        ["password_policy_id"],
        ["id"],
        ondelete="RESTRICT",
    )
    op.create_index(
        op.f("ix_app_user_password_policy_id"), "app_user", ["password_policy_id"], unique=False
    )
    for statement in POLICY_TENANT_SQL:
        op.execute(statement)
    op.execute(SEED_DEFAULT_SQL)
    # Violation codes of the first-step password, applied once the TOTP step completes.
    op.add_column(
        "login_challenge",
        sa.Column(
            "password_violations",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
    )


def downgrade() -> None:
    op.drop_column("login_challenge", "password_violations")
    op.execute("DROP TRIGGER IF EXISTS password_policy_tenant_immutable ON password_policy")
    op.execute("DROP FUNCTION IF EXISTS crx_password_policy_tenant_immutable()")
    op.execute("DROP TRIGGER IF EXISTS app_user_policy_tenant_match ON app_user")
    op.execute("DROP FUNCTION IF EXISTS crx_app_user_policy_tenant_match()")
    op.drop_index(op.f("ix_app_user_password_policy_id"), table_name="app_user")
    op.drop_constraint(
        op.f("fk_app_user_password_policy_id_password_policy"), "app_user", type_="foreignkey"
    )
    op.drop_column("app_user", "password_changed_at")
    op.drop_column("app_user", "password_policy_id")
    op.drop_index(op.f("ix_password_history_user_id"), table_name="password_history")
    op.drop_table("password_history")
    op.drop_index("uq_password_policy_default", table_name="password_policy")
    op.drop_index(op.f("ix_password_policy_tenant_id"), table_name="password_policy")
    op.drop_table("password_policy")
