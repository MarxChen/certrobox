"""Password hashing with argon2id. The rules a new password must meet live in password_policy."""

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

# Bound the work an attacker can force on the hasher with a huge password.
MAX_PASSWORD_LENGTH = 1024

_hasher = PasswordHasher()  # argon2id with the library's current recommended parameters

# Verified against when the account is unknown or must not be checked, so every login attempt
# costs one argon2 verification and response time does not reveal why it failed.
_DUMMY_HASH = _hasher.hash("crx-dummy-password-for-constant-time")


def hash_password(password: str) -> str:
    return _hasher.hash(password)


def verify_password(password_hash: str | None, password: str) -> bool:
    """Always runs exactly one argon2 verification, even when ``password_hash`` is ``None``."""
    target = password_hash or _DUMMY_HASH
    ok: bool
    try:
        ok = _hasher.verify(target, password)
    except (VerificationError, InvalidHashError):
        ok = False
    return ok and password_hash is not None


def needs_rehash(password_hash: str) -> bool:
    return _hasher.check_needs_rehash(password_hash)


def matches_any(password_hashes: list[str], password: str) -> bool:
    """True when ``password`` matches one of the hashes (password history check)."""
    for target in password_hashes:
        try:
            if _hasher.verify(target, password):
                return True
        except (VerificationError, InvalidHashError):
            continue
    return False
