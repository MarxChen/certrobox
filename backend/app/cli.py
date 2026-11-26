"""Operator CLI, run inside the api container (later wrapped by the host ``crx`` command).

    python -m app.cli create-admin <username> [--email E] [--trusted-ip CIDR ...]
    python -m app.cli user trusted-ip-reset <username> [--reason TEXT]
    python -m app.cli audit verify

Passwords are read interactively (or from stdin with ``--password-stdin``), never from argv.
Every action is written to the audit log with actor "system".
"""

import argparse
import asyncio
import getpass
import sys
from collections.abc import Sequence

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.audit.log import AuditEntry, append, verify_chain
from app.auth.passwords import hash_password
from app.auth.sessions import revoke_user_sessions
from app.auth.trusted_ip import TrustedIPError, load_networks, validate_entries
from app.core.config import get_settings
from app.models import AuditResult, Role, RoleAssignment, User, UserTrustedIP
from app.services.passwords import (
    check_new_password,
    record_history,
    resolve_policy,
    store_password,
)

CLI_ACTOR = "system:cli"


class CLIError(Exception):
    pass


async def create_admin(
    sessionmaker: async_sessionmaker[AsyncSession],
    username: str,
    password: str,
    *,
    email: str | None = None,
    trusted_ips: Sequence[str] = (),
) -> User:
    try:
        entries = validate_entries([(ip, "cli") for ip in trusted_ips], max_entries=100)
    except TrustedIPError as exc:
        raise CLIError(str(exc)) from None
    async with sessionmaker() as db:
        # Platform accounts follow the system default password policy.
        eff = await resolve_policy(db, None, None)
        violations = await check_new_password(db, eff.rules, password, username)
        if violations:
            raise CLIError(f"password_policy_violation: {', '.join(violations)}")
        if await db.scalar(select(User.id).where(User.username == username)):
            raise CLIError("username_taken")
        user = User(username=username, email=email)
        store_password(user, hash_password(password))
        db.add(user)
        await db.flush()
        await record_history(db, user, eff.rules.history_count)
        db.add(RoleAssignment(user_id=user.id, role=Role.SYSTEM_ADMIN))
        for entry in entries:
            db.add(UserTrustedIP(user_id=user.id, network=entry.network, note=entry.note))
        await append(
            db,
            AuditEntry(
                action="user.create",
                result=AuditResult.SUCCESS,
                actor_label=CLI_ACTOR,
                object_type="user",
                object_id=str(user.id),
                details={
                    "username": username,
                    "role": Role.SYSTEM_ADMIN,
                    "trusted_ips": [str(e.network) for e in entries],
                },
            ),
        )
        await db.commit()
        await db.refresh(user)
        return user


async def reset_trusted_ips(
    sessionmaker: async_sessionmaker[AsyncSession], username: str, reason: str
) -> list[str]:
    """Rescue: clear an account's trusted IP list (e.g. an administrator locked themselves out)."""
    async with sessionmaker() as db:
        user = await db.scalar(select(User).where(User.username == username))
        if user is None:
            raise CLIError("user_not_found")
        before = [str(n) for n in await load_networks(db, user.id)]
        await db.execute(delete(UserTrustedIP).where(UserTrustedIP.user_id == user.id))
        await revoke_user_sessions(db, user.id, "trusted_ip_reset")
        await append(
            db,
            AuditEntry(
                action="trusted_ip.reset",
                result=AuditResult.SUCCESS,
                actor_label=CLI_ACTOR,
                tenant_id=user.tenant_id,
                object_type="user",
                object_id=str(user.id),
                reason=reason,
                details={"before": before, "after": []},
            ),
        )
        await db.commit()
        return before


async def _run(args: argparse.Namespace) -> int:
    engine = create_async_engine(get_settings().database_url)
    sessionmaker = async_sessionmaker(engine, expire_on_commit=False)
    try:
        if args.command == "create-admin":
            password = _read_password(args.password_stdin)
            user = await create_admin(
                sessionmaker,
                args.username,
                password,
                email=args.email,
                trusted_ips=args.trusted_ip or (),
            )
            print(f"created system administrator {user.username} ({user.id})")
        elif args.command == "user" and args.user_command == "trusted-ip-reset":
            before = await reset_trusted_ips(sessionmaker, args.username, args.reason)
            print(f"cleared {len(before)} trusted IP entries for {args.username}")
        elif args.command == "audit" and args.audit_command == "verify":
            async with sessionmaker() as db:
                report = await verify_chain(db)
            if report.ok:
                print(f"audit chain OK ({report.checked} records)")
            else:
                print(f"audit chain BROKEN at id {report.first_bad_id}: {report.problem}")
                return 1
        return 0
    except CLIError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    finally:
        await engine.dispose()


def _read_password(from_stdin: bool) -> str:
    if from_stdin:
        return sys.stdin.readline().rstrip("\n")
    first = getpass.getpass("Password: ")
    if first != getpass.getpass("Repeat password: "):
        raise CLIError("passwords_do_not_match")
    return first


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="python -m app.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    admin = sub.add_parser("create-admin", help="create a system administrator")
    admin.add_argument("username")
    admin.add_argument("--email")
    admin.add_argument("--trusted-ip", action="append", help="IP or CIDR; repeatable")
    admin.add_argument("--password-stdin", action="store_true")

    user = sub.add_parser("user").add_subparsers(dest="user_command", required=True)
    reset = user.add_parser("trusted-ip-reset", help="clear an account's trusted IP list")
    reset.add_argument("username")
    reset.add_argument("--reason", default="rescue via CLI")

    audit = sub.add_parser("audit").add_subparsers(dest="audit_command", required=True)
    audit.add_parser("verify", help="verify the audit log hash chain")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        return asyncio.run(_run(args))
    except CLIError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
