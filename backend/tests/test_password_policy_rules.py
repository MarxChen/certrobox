"""Password policy rules without a database: checks, generator, expiry and the tenant floor."""

from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest

from app.auth.password_policy import (
    GENERATED_MIN_LENGTH,
    SYMBOLS,
    PolicyRules,
    check_password,
    common_passwords,
    expires_at,
    generate_password,
    in_reminder_window,
    looser_fields,
    with_floor,
)

NIST = PolicyRules()
STRICT = PolicyRules(
    min_length=16,
    min_upper=2,
    min_lower=2,
    min_digit=2,
    min_symbol=2,
    max_age_days=90,
    expiry_reminder_days=14,
    history_count=5,
    lockout_max_failures=3,
    lockout_minutes=30,
    check_common_passwords=True,
)


@pytest.mark.parametrize(
    ("password", "rules", "expected"),
    [
        ("correct horse battery", NIST, []),
        ("short", NIST, ["too_short"]),
        ("x" * 1025, NIST, ["too_long"]),
        ("alllowercase-long", replace(NIST, min_upper=1), ["needs_upper"]),
        ("ALLUPPERCASE-LONG", replace(NIST, min_lower=1), ["needs_lower"]),
        ("no digits at all", replace(NIST, min_digit=2), ["needs_digit"]),
        ("only1digit here", replace(NIST, min_digit=2), ["needs_digit"]),
        ("NoSymbolsHere123", replace(NIST, min_symbol=1), ["needs_symbol"]),
        ("password1234", NIST, ["common_password"]),
        ("PASSWORD1234", NIST, ["common_password"]),  # case-insensitive
        ("password1234", replace(NIST, check_common_passwords=False), []),
        ("my-alice-passphrase", NIST, ["contains_username"]),
        ("my-ALICE-passphrase", NIST, ["contains_username"]),
        ("ab", replace(NIST, min_length=8), ["too_short"]),
    ],
)
def test_check_password(password: str, rules: PolicyRules, expected: list[str]) -> None:
    assert check_password(rules, password, "alice") == expected


def test_all_violations_reported_together() -> None:
    assert check_password(STRICT, "alice", "alice") == [
        "too_short",
        "needs_upper",
        "needs_digit",
        "needs_symbol",
        "contains_username",
    ]


def test_username_local_part_and_short_usernames() -> None:
    assert check_password(NIST, "a long bob-passphrase", "bob@example.com") == ["contains_username"]
    # Usernames shorter than three characters are not searched for.
    assert check_password(NIST, "a long passphrase xy", "xy") == []


def test_every_symbol_counts() -> None:
    rules = replace(NIST, min_symbol=len(SYMBOLS), min_length=len(SYMBOLS))
    assert check_password(rules, SYMBOLS, "alice") == []


def test_common_list_is_bundled_and_lowercase() -> None:
    words = common_passwords()
    assert len(words) > 40_000
    assert all(len(w) >= 8 and w == w.lower() for w in words)


@pytest.mark.parametrize("rules", [NIST, STRICT, replace(STRICT, min_length=128, min_symbol=32)])
def test_generated_passwords_satisfy_the_policy(rules: PolicyRules) -> None:
    seen = set()
    for _ in range(500):
        password = generate_password(rules, "alice")
        assert check_password(rules, password, "alice") == []
        assert len(password) == max(rules.min_length, GENERATED_MIN_LENGTH)
        assert not set(password) & set("0O1lI|`'\"")
        seen.add(password)
    assert len(seen) == 500


def test_expiry_and_reminder_window() -> None:
    changed = datetime(2026, 1, 1, tzinfo=UTC)
    assert expires_at(NIST, changed) is None
    assert expires_at(STRICT, changed) == changed + timedelta(days=90)
    expiry = changed + timedelta(days=90)
    assert not in_reminder_window(STRICT, changed, expiry - timedelta(days=15))
    assert in_reminder_window(STRICT, changed, expiry - timedelta(days=14))
    assert in_reminder_window(STRICT, changed, expiry - timedelta(seconds=1))
    assert not in_reminder_window(STRICT, changed, expiry)  # expired, not a reminder
    assert not in_reminder_window(replace(STRICT, expiry_reminder_days=0), changed, changed)


def test_nothing_is_looser_than_itself_or_a_stricter_policy() -> None:
    assert looser_fields(NIST, NIST) == []
    assert looser_fields(STRICT, NIST) == []
    assert looser_fields(STRICT, STRICT) == []


@pytest.mark.parametrize(
    ("change", "field"),
    [
        ({"min_length": 15}, "min_length"),
        ({"min_upper": 1}, "min_upper"),
        ({"min_lower": 1}, "min_lower"),
        ({"min_digit": 1}, "min_digit"),
        ({"min_symbol": 1}, "min_symbol"),
        ({"max_age_days": 0}, "max_age_days"),  # never expires is looser than 90 days
        ({"max_age_days": 120}, "max_age_days"),
        ({"history_count": 4}, "history_count"),
        ({"lockout_max_failures": 4}, "lockout_max_failures"),
        ({"lockout_minutes": 29}, "lockout_minutes"),
        ({"check_common_passwords": False}, "check_common_passwords"),
        ({"check_username": False}, "check_username"),
        ({"require_totp": False}, "require_totp"),
    ],
)
def test_each_looser_rule_is_reported(change: dict[str, object], field: str) -> None:
    floor = replace(STRICT, require_totp=True)
    rules = replace(floor, **change)  # type: ignore[arg-type]
    assert looser_fields(rules, floor) == [field]
    floored = with_floor(rules, floor)
    assert looser_fields(floored, floor) == []
    assert getattr(floored, field) == getattr(floor, field)


def test_switches_off_in_the_floor_do_not_bind() -> None:
    floor = replace(NIST, check_username=False, check_common_passwords=False)
    assert looser_fields(replace(floor, check_username=True, require_totp=True), floor) == []
    assert looser_fields(floor, floor) == []


def test_username_check_can_be_switched_off() -> None:
    assert check_password(NIST, "my-alice-passphrase", "alice") == ["contains_username"]
    assert check_password(replace(NIST, check_username=False), "my-alice-passphrase", "alice") == []


def test_shorter_expiry_and_reminder_are_not_looser() -> None:
    assert looser_fields(replace(STRICT, max_age_days=30, expiry_reminder_days=0), STRICT) == []


def test_floor_takes_the_stricter_value_rule_by_rule() -> None:
    tenant = replace(
        NIST,
        min_length=20,  # stricter than the floor: kept
        min_symbol=3,
        max_age_days=365,
        expiry_reminder_days=30,
        history_count=1,
        lockout_max_failures=10,
        lockout_minutes=60,  # stricter: kept
    )
    floor = replace(
        NIST, min_length=14, min_upper=1, max_age_days=60, history_count=3, lockout_max_failures=4
    )
    merged = with_floor(tenant, floor)
    assert merged == replace(
        tenant,
        min_upper=1,
        max_age_days=60,
        history_count=3,
        lockout_max_failures=4,
    )


def test_floor_keeps_the_reminder_before_expiry_and_length_fits_classes() -> None:
    tenant = replace(NIST, max_age_days=0, expiry_reminder_days=0, min_length=12, min_symbol=8)
    floor = replace(NIST, max_age_days=10, min_length=12, min_upper=8)
    merged = with_floor(replace(tenant, max_age_days=300, expiry_reminder_days=30), floor)
    assert merged.max_age_days == 10
    assert merged.expiry_reminder_days == 9
    assert merged.min_length == 16  # 8 symbols + 8 uppercase
