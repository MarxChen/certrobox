"""Device credentials of push targets: the only way they are sealed into, or opened from, the
vault (M4 WP-2a).

One blob per target (vault format v1, see ``app.vault``). The purpose binds the tenant and the
target, so a blob copied to another target, or to a row whose ``tenant_id`` was changed, fails
to decrypt. The plaintext is the device definition's credential JSON
(``app.connectors.devices.credential_bytes``).

The API only writes credentials; it never reads them back. Plaintext leaves this module only
through ``open_target_credential``, for the push worker (M4 WP-2b).
``tests/test_target_credentials.py`` checks which modules may call it.
"""

import uuid
from dataclasses import dataclass

from app.vault import Vault, VaultError


@dataclass(frozen=True, slots=True)
class TargetCredentialRef:
    tenant_id: uuid.UUID
    target_id: uuid.UUID

    @property
    def purpose(self) -> str:
        return f"target.credential:{self.tenant_id}:{self.target_id}"


def seal_target_credential(
    vault: Vault, ref: TargetCredentialRef, data: bytes | bytearray
) -> bytes:
    if not data:
        raise VaultError("empty credential")
    return vault.encrypt(bytes(data), ref.purpose)


def open_target_credential(vault: Vault, ref: TargetCredentialRef, blob: bytes) -> bytearray:
    """The plaintext as a ``bytearray`` the caller wipes (``app.agent.secrets.Secret``)."""
    return bytearray(vault.decrypt(blob, ref.purpose))
