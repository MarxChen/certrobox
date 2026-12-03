"""Certificate private keys: the only way they are sealed into, or opened from, the vault.

Each ``cert_version`` keeps its own blob (vault format v1, see ``app.vault``). The purpose
binds the tenant and the version, so a blob copied to another version, another tenant, or a row
whose ``tenant_id`` was changed fails to decrypt.

Plaintext keys leave this module only through ``open_cert_key`` with a declared ``KeyUse``.
``tests/test_cert_keys.py`` checks which modules may call it; adding a caller (download in
WP-4, push in M4) is a reviewed change to that list.
"""

import uuid
from dataclasses import dataclass
from enum import StrEnum

from app.vault import Vault, VaultError


class KeyUse(StrEnum):
    """Why a plaintext private key leaves the vault (the only two exits, design v5)."""

    DOWNLOAD = "download"
    PUSH = "push"


@dataclass(frozen=True, slots=True)
class CertKeyRef:
    """Identifies the ``cert_version`` row a private key blob belongs to."""

    tenant_id: uuid.UUID
    version_id: uuid.UUID

    @property
    def purpose(self) -> str:
        return f"cert_version.key:{self.tenant_id}:{self.version_id}"


def seal_cert_key(vault: Vault, ref: CertKeyRef, key: bytes) -> bytes:
    """Encrypt a private key (PKCS#8 DER) for ``ref``."""
    if not key:
        raise VaultError("empty private key")
    return vault.encrypt(key, ref.purpose)


def rewrap_cert_key(vault: Vault, blob: bytes, source: CertKeyRef, target: CertKeyRef) -> bytes:
    """Re-encrypt the key of ``source`` for ``target`` (``key_reused``, CSR pairing).

    The plaintext exists only inside this call; ``blob`` itself is left untouched.
    """
    return vault.encrypt(vault.decrypt(blob, source.purpose), target.purpose)


def open_cert_key(vault: Vault, ref: CertKeyRef, blob: bytes, use: KeyUse) -> bytes:
    """Decrypt the private key of ``ref`` for one of the allowed ``KeyUse`` exits."""
    if not isinstance(use, KeyUse):
        raise VaultError("private key use not allowed")
    return vault.decrypt(blob, ref.purpose)
