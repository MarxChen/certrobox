"""Private key download: the one place that opens a certificate key for ``KeyUse.DOWNLOAD``.

Listed in ``tests/test_cert_keys.py`` (``ALLOWED_OPEN_CALLERS``); the route checks permission,
scope, the deployment switch, re-verification and the request before calling this. The
plaintext key lives only between ``open_cert_key`` and the returned file.
"""

from app.certs.export import ExportError, ExportFile, KeyFormat, PfxAlgorithm, key_file
from app.models import Certificate, CertVersion
from app.vault import Vault, VaultError
from app.vault.cert_keys import CertKeyRef, KeyUse, open_cert_key


def build_key_file(
    vault: Vault,
    cert: Certificate,
    version: CertVersion,
    fmt: KeyFormat,
    *,
    pfx_password: str | None,
    pfx_algorithm: PfxAlgorithm,
) -> ExportFile:
    """Raise ``ExportError`` with a fixed code; never anything derived from the key."""
    ref = CertKeyRef(tenant_id=cert.tenant_id, version_id=version.id)
    try:
        key_der = open_cert_key(vault, ref, version.private_key_enc, KeyUse.DOWNLOAD)
    except VaultError:
        raise ExportError("key_unavailable") from None
    try:
        return key_file(
            fmt,
            version.leaf_der,
            list(version.chain_der),
            key_der,
            friendly_name=cert.name,
            pfx_password=pfx_password,
            pfx_algorithm=pfx_algorithm,
        )
    finally:
        del key_der
