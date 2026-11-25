"""Envelope encryption for secrets at rest.

Used for TOTP secrets now; certificate private keys and device credentials later.

Every secret is encrypted with its own random 256-bit data key (DEK) using AES-256-GCM; the
DEK is then encrypted ("wrapped") with the master key, also AES-256-GCM. The master key is read
from a file and never stored in the database, logged or included in exception messages.

Blob layout (all fields fixed length, ``|`` is concatenation)::

    magic "CRXV" | version (1) | key_id (8) | wrap_nonce (12) | wrapped_dek (48)
    | data_nonce (12) | ciphertext + tag

``key_id`` is the first 8 bytes of SHA-256(master key), so a later key rotation can tell which
master key a blob needs. The caller-supplied ``purpose`` (for example ``user.totp:<user id>``)
is bound into both AES-GCM operations as associated data: a blob copied to another row or
column fails to decrypt.
"""

import base64
import binascii
import hashlib
import os
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

MAGIC = b"CRXV"
VERSION = 1
KEY_BYTES = 32
NONCE_BYTES = 12
KEY_ID_BYTES = 8
WRAPPED_DEK_BYTES = KEY_BYTES + 16  # AES-GCM appends a 16-byte tag
HEADER_BYTES = len(MAGIC) + 1 + KEY_ID_BYTES


class VaultError(Exception):
    """Raised for any vault failure. Messages never contain key material or plaintext."""


class Vault:
    def __init__(self, master_key: bytes) -> None:
        if len(master_key) != KEY_BYTES:
            raise VaultError("master key must be 32 bytes")
        self._master = AESGCM(master_key)
        self._key_id = hashlib.sha256(master_key).digest()[:KEY_ID_BYTES]

    def __repr__(self) -> str:
        return f"Vault(key_id={self._key_id.hex()})"

    @classmethod
    def from_file(cls, path: Path) -> "Vault":
        """Load a base64-encoded 32-byte master key (``openssl rand -base64 32``)."""
        try:
            raw = path.read_bytes()
        except OSError as exc:
            raise VaultError(f"cannot read master key file {path}") from exc
        try:
            key = base64.b64decode(raw.strip(), validate=True)
        except (binascii.Error, ValueError):
            raise VaultError("master key file is not valid base64") from None
        return cls(key)

    @property
    def key_id(self) -> str:
        return self._key_id.hex()

    def encrypt(self, plaintext: bytes, purpose: str) -> bytes:
        header = MAGIC + bytes([VERSION]) + self._key_id
        aad = header + purpose.encode()
        dek = AESGCM.generate_key(bit_length=256)
        wrap_nonce = os.urandom(NONCE_BYTES)
        wrapped_dek = self._master.encrypt(wrap_nonce, dek, b"dek|" + aad)
        data_nonce = os.urandom(NONCE_BYTES)
        ciphertext = AESGCM(dek).encrypt(data_nonce, plaintext, b"data|" + aad)
        return header + wrap_nonce + wrapped_dek + data_nonce + ciphertext

    def decrypt(self, blob: bytes, purpose: str) -> bytes:
        minimum = HEADER_BYTES + NONCE_BYTES + WRAPPED_DEK_BYTES + NONCE_BYTES + 16
        if len(blob) < minimum or blob[: len(MAGIC)] != MAGIC:
            raise VaultError("not a vault blob")
        if blob[len(MAGIC)] != VERSION:
            raise VaultError("unsupported vault blob version")
        header = blob[:HEADER_BYTES]
        if header[len(MAGIC) + 1 :] != self._key_id:
            raise VaultError("blob was encrypted with a different master key")
        aad = header + purpose.encode()
        offset = HEADER_BYTES
        wrap_nonce = blob[offset : offset + NONCE_BYTES]
        offset += NONCE_BYTES
        wrapped_dek = blob[offset : offset + WRAPPED_DEK_BYTES]
        offset += WRAPPED_DEK_BYTES
        data_nonce = blob[offset : offset + NONCE_BYTES]
        ciphertext = blob[offset + NONCE_BYTES :]
        try:
            dek = self._master.decrypt(wrap_nonce, wrapped_dek, b"dek|" + aad)
            return AESGCM(dek).decrypt(data_nonce, ciphertext, b"data|" + aad)
        except InvalidTag:
            raise VaultError("decryption failed (wrong key, purpose or tampered data)") from None
