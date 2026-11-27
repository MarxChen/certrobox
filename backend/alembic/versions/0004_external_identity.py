"""External account sources (SAML / OIDC), account types, identity bindings and SSO login state.

Revision ID: 0004
Revises: 0003
Create Date: 2026-11-27
"""

from collections.abc import Sequence

import sqlalchemy as sa
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "0004"
down_revision: str | Sequence[str] | None = "0003"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Mirrors app.models.idp.DEFAULT_ROLES at this revision.
DEFAULT_ROLE_CHECK = "default_role IN ('readonly', 'operator', 'auditor')"

TRIGGERS_SQL = (
    # A binding's source must be of the same type and tenant as the account, and the account
    # must be external: tenant A's source can never sign anyone in to tenant B or the platform.
    """
CREATE FUNCTION crx_user_identity_match() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    idp_tenant uuid;
    idp_type varchar;
    user_tenant uuid;
    user_type varchar;
BEGIN
    SELECT tenant_id, type INTO idp_tenant, idp_type FROM tenant_idp WHERE id = NEW.provider_id;
    IF NOT FOUND THEN
        RETURN NEW;  -- the foreign key reports the missing source
    END IF;
    SELECT tenant_id, account_type INTO user_tenant, user_type FROM app_user
        WHERE id = NEW.user_id;
    IF NOT FOUND THEN
        RETURN NEW;
    END IF;
    IF idp_tenant IS DISTINCT FROM user_tenant THEN
        RAISE EXCEPTION 'identity source belongs to another tenant'
            USING ERRCODE = 'check_violation';
    END IF;
    IF idp_type IS DISTINCT FROM NEW.provider_type THEN
        RAISE EXCEPTION 'identity provider_type must match the source type'
            USING ERRCODE = 'check_violation';
    END IF;
    IF user_type <> 'external' THEN
        RAISE EXCEPTION 'only external accounts have identity bindings'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
""",
    """
CREATE TRIGGER user_identity_match BEFORE INSERT OR UPDATE ON user_identity
    FOR EACH ROW EXECUTE FUNCTION crx_user_identity_match();
""",
    """
CREATE FUNCTION crx_tenant_idp_tenant_immutable() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id OR NEW.type IS DISTINCT FROM OLD.type THEN
        RAISE EXCEPTION 'tenant_idp tenant and type cannot be changed'
            USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
""",
    """
CREATE TRIGGER tenant_idp_tenant_immutable BEFORE UPDATE OF tenant_id, type ON tenant_idp
    FOR EACH ROW EXECUTE FUNCTION crx_tenant_idp_tenant_immutable();
""",
    # System administrators always keep local login (password + TOTP).
    """
CREATE FUNCTION crx_system_admin_is_local() RETURNS trigger LANGUAGE plpgsql AS $$
DECLARE
    user_type varchar;
BEGIN
    IF NEW.role <> 'system_admin' THEN
        RETURN NEW;
    END IF;
    SELECT account_type INTO user_type FROM app_user WHERE id = NEW.user_id;
    IF FOUND AND user_type <> 'local' THEN
        RAISE EXCEPTION 'system_admin requires a local account' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
""",
    """
CREATE TRIGGER role_assignment_system_admin_local BEFORE INSERT OR UPDATE ON role_assignment
    FOR EACH ROW EXECUTE FUNCTION crx_system_admin_is_local();
""",
    """
CREATE FUNCTION crx_app_user_type_keeps_admin_local() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.account_type <> 'local' AND EXISTS (
        SELECT 1 FROM role_assignment WHERE user_id = NEW.id AND role = 'system_admin'
    ) THEN
        RAISE EXCEPTION 'system_admin requires a local account' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NEW;
END;
$$;
""",
    """
CREATE TRIGGER app_user_type_keeps_admin_local BEFORE UPDATE OF account_type ON app_user
    FOR EACH ROW EXECUTE FUNCTION crx_app_user_type_keeps_admin_local();
""",
)


def _ts(name: str, *, nullable: bool = False, now: bool = False) -> sa.Column:  # type: ignore[type-arg]
    return sa.Column(
        name,
        sa.DateTime(timezone=True),
        server_default=sa.func.now() if now else None,
        nullable=nullable,
    )


def upgrade() -> None:
    op.create_table(
        "tenant_idp",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("tenant_id", sa.Uuid(), nullable=True),
        sa.Column(
            "type",
            sa.Enum(
                "saml",
                "oidc",
                name="idp_type",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            nullable=False,
        ),
        sa.Column("name", sa.String(length=200), nullable=False),
        sa.Column("enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "config",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("secrets_enc", sa.LargeBinary(), nullable=True),
        sa.Column(
            "secrets_set",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("auto_create", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "default_role", sa.String(length=32), server_default="readonly", nullable=False
        ),
        sa.Column(
            "role_mappings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("require_totp", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        _ts("cert_not_after", nullable=True),
        _ts("created_at", now=True),
        _ts("updated_at", now=True),
        sa.CheckConstraint(
            "tenant_id IS NOT NULL OR NOT auto_create",
            name=op.f("ck_tenant_idp_system_no_auto_create"),
        ),
        sa.CheckConstraint(DEFAULT_ROLE_CHECK, name=op.f("ck_tenant_idp_default_role")),
        sa.ForeignKeyConstraint(
            ["tenant_id"],
            ["tenant.id"],
            name=op.f("fk_tenant_idp_tenant_id_tenant"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_tenant_idp")),
        sa.UniqueConstraint(
            "tenant_id",
            "name",
            name="uq_tenant_idp_tenant_name",
            postgresql_nulls_not_distinct=True,
        ),
    )
    op.create_index(op.f("ix_tenant_idp_tenant_id"), "tenant_idp", ["tenant_id"], unique=False)

    op.create_table(
        "tenant_idp_domain",
        sa.Column("domain", postgresql.CITEXT(), nullable=False),
        sa.Column("idp_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["idp_id"],
            ["tenant_idp.id"],
            name=op.f("fk_tenant_idp_domain_idp_id_tenant_idp"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("domain", name=op.f("pk_tenant_idp_domain")),
    )
    op.create_index(
        op.f("ix_tenant_idp_domain_idp_id"), "tenant_idp_domain", ["idp_id"], unique=False
    )

    op.create_table(
        "sso_login_state",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("idp_id", sa.Uuid(), nullable=False),
        sa.Column("state_hash", sa.String(length=64), nullable=False),
        sa.Column("binding_hash", sa.String(length=64), nullable=False),
        sa.Column("request_id", sa.String(length=100), nullable=True),
        sa.Column("nonce", sa.String(length=100), nullable=True),
        sa.Column("code_verifier_enc", sa.LargeBinary(), nullable=True),
        sa.Column("redirect", sa.String(length=500), nullable=True),
        sa.Column("client_ip", postgresql.INET(), nullable=True),
        _ts("created_at", now=True),
        _ts("expires_at"),
        _ts("consumed_at", nullable=True),
        sa.ForeignKeyConstraint(
            ["idp_id"],
            ["tenant_idp.id"],
            name=op.f("fk_sso_login_state_idp_id_tenant_idp"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sso_login_state")),
        sa.UniqueConstraint("state_hash", name=op.f("uq_sso_login_state_state_hash")),
    )
    op.create_index(
        op.f("ix_sso_login_state_idp_id"), "sso_login_state", ["idp_id"], unique=False
    )

    op.create_table(
        "sso_ticket",
        sa.Column("id", sa.Uuid(), server_default=sa.text("uuidv7()"), nullable=False),
        sa.Column("state_id", sa.Uuid(), nullable=False),
        sa.Column("idp_id", sa.Uuid(), nullable=False),
        sa.Column("ticket_hash", sa.String(length=64), nullable=False),
        sa.Column("identity", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("client_ip", postgresql.INET(), nullable=True),
        _ts("created_at", now=True),
        _ts("expires_at"),
        sa.ForeignKeyConstraint(
            ["idp_id"],
            ["tenant_idp.id"],
            name=op.f("fk_sso_ticket_idp_id_tenant_idp"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["state_id"],
            ["sso_login_state.id"],
            name=op.f("fk_sso_ticket_state_id_sso_login_state"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sso_ticket")),
        sa.UniqueConstraint("ticket_hash", name=op.f("uq_sso_ticket_ticket_hash")),
    )
    op.create_index(op.f("ix_sso_ticket_idp_id"), "sso_ticket", ["idp_id"], unique=False)
    op.create_index(op.f("ix_sso_ticket_state_id"), "sso_ticket", ["state_id"], unique=False)

    op.create_table(
        "saml_assertion_seen",
        sa.Column("idp_id", sa.Uuid(), nullable=False),
        sa.Column("assertion_id", sa.String(length=256), nullable=False),
        _ts("expires_at"),
        sa.ForeignKeyConstraint(
            ["idp_id"],
            ["tenant_idp.id"],
            name=op.f("fk_saml_assertion_seen_idp_id_tenant_idp"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("idp_id", "assertion_id", name=op.f("pk_saml_assertion_seen")),
    )
    op.create_index(
        op.f("ix_saml_assertion_seen_expires_at"),
        "saml_assertion_seen",
        ["expires_at"],
        unique=False,
    )

    op.create_table(
        "idp_metadata_cache",
        sa.Column("idp_id", sa.Uuid(), nullable=False),
        sa.Column("kind", sa.String(length=32), nullable=False),
        sa.Column("document", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        _ts("fetched_at"),
        _ts("expires_at"),
        _ts("last_forced_at", nullable=True),
        sa.CheckConstraint(
            "kind IN ('oidc_discovery', 'jwks')", name=op.f("ck_idp_metadata_cache_kind")
        ),
        sa.ForeignKeyConstraint(
            ["idp_id"],
            ["tenant_idp.id"],
            name=op.f("fk_idp_metadata_cache_idp_id_tenant_idp"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("idp_id", "kind", name=op.f("pk_idp_metadata_cache")),
    )

    op.create_table(
        "rate_limit_counter",
        sa.Column("bucket", sa.String(length=100), nullable=False),
        _ts("window_start"),
        sa.Column("count", sa.Integer(), nullable=False),
        sa.PrimaryKeyConstraint("bucket", "window_start", name=op.f("pk_rate_limit_counter")),
    )
    op.create_index(
        op.f("ix_rate_limit_counter_window_start"),
        "rate_limit_counter",
        ["window_start"],
        unique=False,
    )

    # Account type, backfilled from the password: accounts without one are external.
    op.add_column(
        "app_user",
        sa.Column(
            "account_type",
            sa.Enum(
                "local",
                "external",
                name="account_type",
                native_enum=False,
                create_constraint=True,
                length=32,
            ),
            server_default="local",
            nullable=False,
        ),
    )
    op.execute("UPDATE app_user SET account_type = 'external' WHERE password_hash IS NULL")
    op.create_check_constraint(
        op.f("ck_app_user_account_type_password"),
        "app_user",
        "(account_type = 'external') = (password_hash IS NULL)",
    )

    # Bindings reserved in 0001 now reference their source; rows without one cannot be used.
    op.execute("DELETE FROM user_identity WHERE provider_id IS NULL")
    op.drop_constraint("uq_user_identity_provider_subject", "user_identity", type_="unique")
    op.alter_column("user_identity", "provider_id", existing_type=sa.Uuid(), nullable=False)
    op.create_foreign_key(
        op.f("fk_user_identity_provider_id_tenant_idp"),
        "user_identity",
        "tenant_idp",
        ["provider_id"],
        ["id"],
        ondelete="CASCADE",
    )
    op.create_index(
        op.f("ix_user_identity_provider_id"), "user_identity", ["provider_id"], unique=False
    )
    op.create_unique_constraint(
        "uq_user_identity_provider_subject", "user_identity", ["provider_id", "subject"]
    )
    op.create_unique_constraint(
        "uq_user_identity_user_provider", "user_identity", ["user_id", "provider_id"]
    )

    op.add_column("user_session", sa.Column("login_idp_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_user_session_login_idp_id_tenant_idp"),
        "user_session",
        "tenant_idp",
        ["login_idp_id"],
        ["id"],
        ondelete="SET NULL",
    )
    op.add_column("login_challenge", sa.Column("login_idp_id", sa.Uuid(), nullable=True))
    op.create_foreign_key(
        op.f("fk_login_challenge_login_idp_id_tenant_idp"),
        "login_challenge",
        "tenant_idp",
        ["login_idp_id"],
        ["id"],
        ondelete="CASCADE",
    )

    for statement in TRIGGERS_SQL:
        op.execute(statement)


def downgrade() -> None:
    op.execute("DROP TRIGGER IF EXISTS app_user_type_keeps_admin_local ON app_user")
    op.execute("DROP FUNCTION IF EXISTS crx_app_user_type_keeps_admin_local()")
    op.execute("DROP TRIGGER IF EXISTS role_assignment_system_admin_local ON role_assignment")
    op.execute("DROP FUNCTION IF EXISTS crx_system_admin_is_local()")
    op.execute("DROP TRIGGER IF EXISTS tenant_idp_tenant_immutable ON tenant_idp")
    op.execute("DROP FUNCTION IF EXISTS crx_tenant_idp_tenant_immutable()")
    op.execute("DROP TRIGGER IF EXISTS user_identity_match ON user_identity")
    op.execute("DROP FUNCTION IF EXISTS crx_user_identity_match()")

    op.drop_constraint(
        op.f("fk_login_challenge_login_idp_id_tenant_idp"), "login_challenge", type_="foreignkey"
    )
    op.drop_column("login_challenge", "login_idp_id")
    op.drop_constraint(
        op.f("fk_user_session_login_idp_id_tenant_idp"), "user_session", type_="foreignkey"
    )
    op.drop_column("user_session", "login_idp_id")

    op.drop_constraint("uq_user_identity_user_provider", "user_identity", type_="unique")
    op.drop_constraint("uq_user_identity_provider_subject", "user_identity", type_="unique")
    op.drop_index(op.f("ix_user_identity_provider_id"), table_name="user_identity")
    op.drop_constraint(
        op.f("fk_user_identity_provider_id_tenant_idp"), "user_identity", type_="foreignkey"
    )
    op.alter_column("user_identity", "provider_id", existing_type=sa.Uuid(), nullable=True)
    op.create_unique_constraint(
        "uq_user_identity_provider_subject",
        "user_identity",
        ["provider_type", "provider_id", "subject"],
        postgresql_nulls_not_distinct=True,
    )

    op.drop_constraint(op.f("ck_app_user_account_type_password"), "app_user", type_="check")
    op.drop_constraint(op.f("ck_app_user_account_type"), "app_user", type_="check")
    op.drop_column("app_user", "account_type")

    op.drop_index(op.f("ix_rate_limit_counter_window_start"), table_name="rate_limit_counter")
    op.drop_table("rate_limit_counter")
    op.drop_table("idp_metadata_cache")
    op.drop_index(op.f("ix_saml_assertion_seen_expires_at"), table_name="saml_assertion_seen")
    op.drop_table("saml_assertion_seen")
    op.drop_index(op.f("ix_sso_ticket_state_id"), table_name="sso_ticket")
    op.drop_index(op.f("ix_sso_ticket_idp_id"), table_name="sso_ticket")
    op.drop_table("sso_ticket")
    op.drop_index(op.f("ix_sso_login_state_idp_id"), table_name="sso_login_state")
    op.drop_table("sso_login_state")
    op.drop_index(op.f("ix_tenant_idp_domain_idp_id"), table_name="tenant_idp_domain")
    op.drop_table("tenant_idp_domain")
    op.drop_index(op.f("ix_tenant_idp_tenant_id"), table_name="tenant_idp")
    op.drop_table("tenant_idp")
