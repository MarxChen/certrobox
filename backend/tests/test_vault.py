"""Envelope encryption: round trip, purpose binding, wrong key, tampering, key file loading."""

import base64
import os
from pathlib import Path

import pytest

from app.vault import Vault, VaultError

SECRET = b"JBSWY3DPEHPK3PXP-super-secret"


def test_round_trip_and_ciphertext_hides_plaintext() -> None:
    vault = Vault(os.urandom(32))
    blob = vault.encrypt(SECRET, "user.totp:1")
    assert SECRET not in blob
    assert vault.decrypt(blob, "user.totp:1") == SECRET
    # Fresh DEK and nonces every time.
    assert vault.encrypt(SECRET, "user.totp:1") != blob


def test_purpose_is_bound() -> None:
    vault = Vault(os.urandom(32))
    blob = vault.encrypt(SECRET, "user.totp:1")
    with pytest.raises(VaultError):
        vault.decrypt(blob, "user.totp:2")


def test_wrong_master_key() -> None:
    blob = Vault(os.urandom(32)).encrypt(SECRET, "p")
    with pytest.raises(VaultError, match="different master key"):
        Vault(os.urandom(32)).decrypt(blob, "p")


@pytest.mark.parametrize("position", [10, 30, 80, -1])
def test_tampering_is_detected(position: int) -> None:
    vault = Vault(os.urandom(32))
    blob = bytearray(vault.encrypt(SECRET, "p"))
    blob[position] ^= 0x01
    with pytest.raises(VaultError):
        vault.decrypt(bytes(blob), "p")


def test_garbage_is_rejected() -> None:
    vault = Vault(os.urandom(32))
    for blob in (b"", b"CRXV", b"not a vault blob at all" * 4):
        with pytest.raises(VaultError):
            vault.decrypt(blob, "p")


def test_key_file(tmp_path: Path) -> None:
    key = os.urandom(32)
    path = tmp_path / "master.key"
    path.write_bytes(base64.b64encode(key) + b"\n")
    vault = Vault.from_file(path)
    assert Vault(key).decrypt(vault.encrypt(SECRET, "p"), "p") == SECRET
    # repr never shows key material.
    assert base64.b64encode(key).decode() not in repr(vault)
    assert key.hex() not in repr(vault)


@pytest.mark.parametrize("content", [b"", b"!!!not base64!!!", base64.b64encode(b"short")])
def test_bad_key_files(tmp_path: Path, content: bytes) -> None:
    path = tmp_path / "master.key"
    path.write_bytes(content)
    with pytest.raises(VaultError):
        Vault.from_file(path)


def test_missing_key_file(tmp_path: Path) -> None:
    with pytest.raises(VaultError):
        Vault.from_file(tmp_path / "absent.key")
