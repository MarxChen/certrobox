"""TOTP secrets for accounts. Secrets are stored only as vault blobs bound to the account id."""

import uuid

from app.auth import totp
from app.models import User
from app.vault import Vault, VaultError


class VaultUnavailableError(Exception):
    """No master key configured (CRX_MASTER_KEY_FILE)."""


def _purpose(user_id: uuid.UUID, pending: bool) -> str:
    return f"user.totp{'.pending' if pending else ''}:{user_id}"


def _require(vault: Vault | None) -> Vault:
    if vault is None:
        raise VaultUnavailableError
    return vault


def seal_secret(vault: Vault | None, user_id: uuid.UUID, secret: str, *, pending: bool) -> bytes:
    return _require(vault).encrypt(secret.encode(), _purpose(user_id, pending))


def open_secret(vault: Vault | None, user_id: uuid.UUID, blob: bytes, *, pending: bool) -> str:
    return _require(vault).decrypt(blob, _purpose(user_id, pending)).decode()


def verify_user_code(vault: Vault | None, user: User, code: str) -> bool:
    """Check ``code`` against the enabled secret; on success record the step (no replay)."""
    if not user.totp_enabled or user.totp_secret_enc is None:
        return False
    try:
        secret = open_secret(vault, user.id, user.totp_secret_enc, pending=False)
    except VaultError:
        return False
    step = totp.verify(secret, code, user.totp_last_step)
    if step is None:
        return False
    user.totp_last_step = step
    return True
