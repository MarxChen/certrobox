"""Password policy rules: checking, generating, expiry and the tenant floor. No database access.

A tenant policy may not be looser than the system default in any rule. Tenant administrators
are stopped from saving a looser one (``looser_fields``), and because the system default can be
tightened later, ``with_floor`` also applies the stricter of the two rule by rule at run time.
"""

import gzip
import secrets
import string
from dataclasses import dataclass, fields, replace
from datetime import datetime, timedelta
from functools import cache
from importlib import resources
from typing import Protocol

from app.auth.passwords import MAX_PASSWORD_LENGTH

UPPER = string.ascii_uppercase
LOWER = string.ascii_lowercase
DIGITS = string.digits
# Any printable ASCII character that is not a letter, digit or space counts as a symbol.
SYMBOLS = string.punctuation

# Generated passwords avoid characters that are easy to confuse when read out or retyped.
_AMBIGUOUS = set("0O1lI|`'\"")
_GEN_UPPER = "".join(c for c in UPPER if c not in _AMBIGUOUS)
_GEN_LOWER = "".join(c for c in LOWER if c not in _AMBIGUOUS)
_GEN_DIGITS = "".join(c for c in DIGITS if c not in _AMBIGUOUS)
_GEN_SYMBOLS = "!#$%&*+-=?@^_~"
GENERATED_MIN_LENGTH = 20
# Usernames shorter than this are not searched for inside passwords (too many false hits).
_MIN_USERNAME_CHECK = 3


class PolicyLike(Protocol):
    min_length: int
    min_upper: int
    min_lower: int
    min_digit: int
    min_symbol: int
    max_age_days: int
    expiry_reminder_days: int
    history_count: int
    lockout_max_failures: int
    lockout_minutes: int
    check_common_passwords: bool
    check_username: bool
    require_totp: bool


@dataclass(frozen=True)
class PolicyRules:
    min_length: int = 12
    min_upper: int = 0
    min_lower: int = 0
    min_digit: int = 0
    min_symbol: int = 0
    max_age_days: int = 0
    expiry_reminder_days: int = 0
    history_count: int = 0
    lockout_max_failures: int = 5
    lockout_minutes: int = 15
    check_common_passwords: bool = True
    # The password may not contain the username.
    check_username: bool = True
    # Local accounts must enrol TOTP before they can use the application.
    require_totp: bool = False

    @classmethod
    def from_model(cls, policy: PolicyLike) -> "PolicyRules":
        return cls(**{f.name: getattr(policy, f.name) for f in fields(cls)})


RULE_FIELDS = tuple(f.name for f in fields(PolicyRules))

# --- floor -------------------------------------------------------------------------------

# Larger is stricter for these; smaller is stricter for lockout_max_failures.
_AT_LEAST = ("min_length", "min_upper", "min_lower", "min_digit", "min_symbol")
_AT_LEAST_OTHER = ("history_count", "lockout_minutes")
# On is stricter for these switches.
_SWITCHES = ("check_common_passwords", "check_username", "require_totp")


def looser_fields(rules: PolicyRules, floor: PolicyRules) -> list[str]:
    """Rules in which ``rules`` is looser than ``floor`` (the system default)."""
    out = [name for name in _AT_LEAST if getattr(rules, name) < getattr(floor, name)]
    if floor.max_age_days and not 0 < rules.max_age_days <= floor.max_age_days:
        out.append("max_age_days")
    out.extend(name for name in _AT_LEAST_OTHER if getattr(rules, name) < getattr(floor, name))
    if rules.lockout_max_failures > floor.lockout_max_failures:
        out.append("lockout_max_failures")
    out.extend(name for name in _SWITCHES if getattr(floor, name) and not getattr(rules, name))
    return out


def with_floor(rules: PolicyRules, floor: PolicyRules) -> PolicyRules:
    """The stricter of the two in every rule (``rules`` unchanged if it is not looser)."""
    if not looser_fields(rules, floor):
        return rules
    max_age = rules.max_age_days
    if floor.max_age_days and not 0 < max_age <= floor.max_age_days:
        max_age = floor.max_age_days
    merged = replace(
        rules,
        **{name: max(getattr(rules, name), getattr(floor, name)) for name in _AT_LEAST},
        max_age_days=max_age,
        history_count=max(rules.history_count, floor.history_count),
        lockout_minutes=max(rules.lockout_minutes, floor.lockout_minutes),
        lockout_max_failures=min(rules.lockout_max_failures, floor.lockout_max_failures),
        **{name: getattr(rules, name) or getattr(floor, name) for name in _SWITCHES},
    )
    reminder = merged.expiry_reminder_days
    if merged.max_age_days and reminder >= merged.max_age_days:
        reminder = merged.max_age_days - 1
    # Class minimums from both sides may now exceed the length; lengthen to fit.
    classes = merged.min_upper + merged.min_lower + merged.min_digit + merged.min_symbol
    return replace(
        merged,
        expiry_reminder_days=reminder,
        min_length=max(merged.min_length, classes),
    )


# --- checking ------------------------------------------------------------------------------


@cache
def common_passwords() -> frozenset[str]:
    """Lowercased common passwords of 8+ characters (see app/auth/data/README.md)."""
    data = resources.files("app.auth").joinpath("data/common-passwords.txt.gz").read_bytes()
    return frozenset(gzip.decompress(data).decode().split("\n")) - {""}


def _count(password: str, alphabet: str) -> int:
    return sum(1 for c in password if c in alphabet)


def _username_parts(username: str) -> list[str]:
    name = username.lower()
    parts = [name]
    if "@" in name:
        parts.append(name.split("@", 1)[0])
    return [p for p in parts if len(p) >= _MIN_USERNAME_CHECK]


def check_password(rules: PolicyRules, password: str, username: str) -> list[str]:
    """Every violation code (empty when acceptable). History is checked by the caller."""
    out: list[str] = []
    if len(password) < rules.min_length:
        out.append("too_short")
    if len(password) > MAX_PASSWORD_LENGTH:
        out.append("too_long")
    for code, alphabet, needed in (
        ("needs_upper", UPPER, rules.min_upper),
        ("needs_lower", LOWER, rules.min_lower),
        ("needs_digit", DIGITS, rules.min_digit),
        ("needs_symbol", SYMBOLS, rules.min_symbol),
    ):
        if needed and _count(password, alphabet) < needed:
            out.append(code)
    lowered = password.lower()
    if rules.check_username and any(part in lowered for part in _username_parts(username)):
        out.append("contains_username")
    if rules.check_common_passwords and lowered in common_passwords():
        out.append("common_password")
    return out


# --- generating -------------------------------------------------------------------------------


def generate_password(rules: PolicyRules, username: str) -> str:
    """A random password that satisfies ``rules`` (history aside: it is new by construction)."""
    length = max(rules.min_length, GENERATED_MIN_LENGTH)
    alphabet = _GEN_UPPER + _GEN_LOWER + _GEN_DIGITS + _GEN_SYMBOLS
    rng = secrets.SystemRandom()
    while True:
        chars = [
            *(secrets.choice(_GEN_UPPER) for _ in range(max(rules.min_upper, 1))),
            *(secrets.choice(_GEN_LOWER) for _ in range(max(rules.min_lower, 1))),
            *(secrets.choice(_GEN_DIGITS) for _ in range(max(rules.min_digit, 1))),
            *(secrets.choice(_GEN_SYMBOLS) for _ in range(max(rules.min_symbol, 1))),
        ]
        chars.extend(secrets.choice(alphabet) for _ in range(max(length - len(chars), 0)))
        rng.shuffle(chars)
        candidate = "".join(chars)
        if not check_password(rules, candidate, username):
            return candidate


# --- expiry -------------------------------------------------------------------------------------


def expires_at(rules: PolicyRules, changed_at: datetime) -> datetime | None:
    if not rules.max_age_days:
        return None
    return changed_at + timedelta(days=rules.max_age_days)


def in_reminder_window(rules: PolicyRules, changed_at: datetime, now: datetime) -> bool:
    expiry = expires_at(rules, changed_at)
    if expiry is None or not rules.expiry_reminder_days:
        return False
    return expiry - timedelta(days=rules.expiry_reminder_days) <= now < expiry
