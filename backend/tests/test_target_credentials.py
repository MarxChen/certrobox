"""Device credentials in the vault (M4 WP-2a): purpose binding and reviewed callers."""

import os
import re
import uuid
from pathlib import Path

import pytest

from app.vault import Vault, VaultError
from app.vault.target_credentials import (
    TargetCredentialRef,
    open_target_credential,
    seal_target_credential,
)

APP_DIR = Path(__file__).resolve().parents[1] / "app"
SECRET = b'{"token":"pretend-device-token"}'
# Modules allowed to take plaintext device credentials out of the vault. The push worker joins
# in WP-2b; adding a caller is a reviewed change.
# The worker's push job builds the agent's message (M4 WP-2b, reviewed in its PR).
ALLOWED_OPEN_CALLERS: frozenset[str] = frozenset({"push/run.py"})


def _ref() -> TargetCredentialRef:
    return TargetCredentialRef(tenant_id=uuid.uuid4(), target_id=uuid.uuid4())


def test_round_trip_and_purpose() -> None:
    vault = Vault(os.urandom(32))
    ref = _ref()
    assert ref.purpose == f"target.credential:{ref.tenant_id}:{ref.target_id}"
    blob = seal_target_credential(vault, ref, bytearray(SECRET))
    assert SECRET not in blob
    plain = open_target_credential(vault, ref, blob)
    assert isinstance(plain, bytearray)
    assert plain == SECRET


def test_bound_to_tenant_and_target() -> None:
    vault = Vault(os.urandom(32))
    ref = _ref()
    blob = seal_target_credential(vault, ref, SECRET)
    for wrong in (
        TargetCredentialRef(tenant_id=uuid.uuid4(), target_id=ref.target_id),
        TargetCredentialRef(tenant_id=ref.tenant_id, target_id=uuid.uuid4()),
    ):
        with pytest.raises(VaultError) as info:
            open_target_credential(vault, wrong, blob)
        assert "pretend" not in str(info.value)


def test_empty_credential_refused() -> None:
    with pytest.raises(VaultError):
        seal_target_credential(Vault(os.urandom(32)), _ref(), b"")


def test_open_callers_are_reviewed() -> None:
    pattern = re.compile(r"\bopen_target_credential\b")
    callers = {
        rel
        for path in APP_DIR.rglob("*.py")
        if (rel := path.relative_to(APP_DIR).as_posix()) != "vault/target_credentials.py"
        and pattern.search(path.read_text(encoding="utf-8"))
    }
    assert callers <= ALLOWED_OPEN_CALLERS, f"unreviewed open_target_credential callers: {callers}"
