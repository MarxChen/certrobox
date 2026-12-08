"""Certificate private keys in the vault: purpose binding, rewrap, allowed uses and callers."""

import os
import re
import uuid
from pathlib import Path

import pytest

from app.vault import Vault, VaultError
from app.vault.cert_keys import (
    CertKeyRef,
    CsrKeyRef,
    KeyUse,
    open_cert_key,
    rewrap_cert_key,
    seal_cert_key,
)

KEY = b"0\x82\x04\xbd-pretend-pkcs8-private-key-bytes"
APP_DIR = Path(__file__).resolve().parents[1] / "app"

# Modules allowed to take a plaintext private key out of the vault. Adding one (download in
# WP-4, push in M4) is a reviewed change: see app/vault/cert_keys.py.
# Reviewed exits for plaintext keys. WP-4: private key download (KeyUse.DOWNLOAD).
# Download (M2 WP-4) and the worker's push job (M4 WP-2b, KeyUse.PUSH).
ALLOWED_OPEN_CALLERS: frozenset[str] = frozenset({"services/cert_download.py", "push/run.py"})


def _ref(tenant: uuid.UUID | None = None) -> CertKeyRef:
    return CertKeyRef(tenant_id=tenant or uuid.uuid4(), version_id=uuid.uuid4())


def test_round_trip() -> None:
    vault = Vault(os.urandom(32))
    ref = _ref()
    blob = seal_cert_key(vault, ref, KEY)
    assert KEY not in blob
    assert open_cert_key(vault, ref, blob, KeyUse.DOWNLOAD) == KEY
    assert open_cert_key(vault, ref, blob, KeyUse.PUSH) == KEY


def test_purpose_names_tenant_and_version() -> None:
    ref = _ref()
    assert ref.purpose == f"cert_version.key:{ref.tenant_id}:{ref.version_id}"


def test_bound_to_tenant_and_version() -> None:
    vault = Vault(os.urandom(32))
    ref = _ref()
    blob = seal_cert_key(vault, ref, KEY)
    other_tenant = CertKeyRef(tenant_id=uuid.uuid4(), version_id=ref.version_id)
    other_version = CertKeyRef(tenant_id=ref.tenant_id, version_id=uuid.uuid4())
    for wrong in (other_tenant, other_version):
        with pytest.raises(VaultError):
            open_cert_key(vault, wrong, blob, KeyUse.DOWNLOAD)


def test_rewrap_for_another_version() -> None:
    vault = Vault(os.urandom(32))
    source = _ref()
    target = CertKeyRef(tenant_id=source.tenant_id, version_id=uuid.uuid4())
    blob = seal_cert_key(vault, source, KEY)
    rewrapped = rewrap_cert_key(vault, blob, source, target)
    assert KEY not in rewrapped
    assert open_cert_key(vault, target, rewrapped, KeyUse.PUSH) == KEY
    # The source blob still works and is not valid for the target.
    assert open_cert_key(vault, source, blob, KeyUse.PUSH) == KEY
    with pytest.raises(VaultError):
        open_cert_key(vault, target, blob, KeyUse.PUSH)


def test_rewrap_needs_the_right_source() -> None:
    vault = Vault(os.urandom(32))
    blob = seal_cert_key(vault, _ref(), KEY)
    with pytest.raises(VaultError):
        rewrap_cert_key(vault, blob, _ref(), _ref())


# --- CSR keys (M2 WP-6) -------------------------------------------------------------------


def _csr_ref(tenant: uuid.UUID | None = None) -> CsrKeyRef:
    return CsrKeyRef(tenant_id=tenant or uuid.uuid4(), csr_id=uuid.uuid4())


def test_csr_purpose_names_tenant_and_csr() -> None:
    ref = _csr_ref()
    assert ref.purpose == f"csr_request.key:{ref.tenant_id}:{ref.csr_id}"


def test_csr_key_moves_only_into_a_version() -> None:
    vault = Vault(os.urandom(32))
    csr = _csr_ref()
    blob = seal_cert_key(vault, csr, KEY)
    assert KEY not in blob
    version = CertKeyRef(tenant_id=csr.tenant_id, version_id=uuid.uuid4())
    rewrapped = rewrap_cert_key(vault, blob, csr, version)
    assert open_cert_key(vault, version, rewrapped, KeyUse.DOWNLOAD) == KEY
    # Never into another CSR.
    with pytest.raises(VaultError, match="target not allowed"):
        rewrap_cert_key(vault, blob, csr, _csr_ref(csr.tenant_id))  # type: ignore[arg-type]


def test_csr_key_has_no_exit() -> None:
    vault = Vault(os.urandom(32))
    csr = _csr_ref()
    blob = seal_cert_key(vault, csr, KEY)
    for use in KeyUse:
        with pytest.raises(VaultError, match="source not allowed"):
            open_cert_key(vault, csr, blob, use)  # type: ignore[arg-type]
    # A version reference with the CSR's id does not open it either (different purpose).
    with pytest.raises(VaultError):
        open_cert_key(vault, CertKeyRef(csr.tenant_id, csr.csr_id), blob, KeyUse.DOWNLOAD)


def test_csr_key_bound_to_tenant_and_csr() -> None:
    vault = Vault(os.urandom(32))
    csr = _csr_ref()
    blob = seal_cert_key(vault, csr, KEY)
    target = CertKeyRef(tenant_id=csr.tenant_id, version_id=uuid.uuid4())
    for wrong in (
        CsrKeyRef(tenant_id=uuid.uuid4(), csr_id=csr.csr_id),
        CsrKeyRef(tenant_id=csr.tenant_id, csr_id=uuid.uuid4()),
    ):
        with pytest.raises(VaultError):
            rewrap_cert_key(vault, blob, wrong, target)


def test_only_declared_uses() -> None:
    vault = Vault(os.urandom(32))
    ref = _ref()
    blob = seal_cert_key(vault, ref, KEY)
    with pytest.raises(VaultError, match="not allowed"):
        open_cert_key(vault, ref, blob, "debug")  # type: ignore[arg-type]


def test_empty_key_rejected() -> None:
    with pytest.raises(VaultError):
        seal_cert_key(Vault(os.urandom(32)), _ref(), b"")


def test_errors_and_repr_hold_no_key_material() -> None:
    vault = Vault(os.urandom(32))
    ref = _ref()
    blob = bytearray(seal_cert_key(vault, ref, KEY))
    blob[-1] ^= 0x01
    with pytest.raises(VaultError) as info:
        open_cert_key(vault, ref, bytes(blob), KeyUse.DOWNLOAD)
    assert KEY.hex() not in str(info.value)
    assert "pretend" not in str(info.value)
    assert "pretend" not in repr(ref)


def test_open_cert_key_callers_are_reviewed() -> None:
    """Only listed modules may take plaintext private keys out of the vault."""
    pattern = re.compile(r"\bopen_cert_key\b")
    callers = {
        rel
        for path in APP_DIR.rglob("*.py")
        if (rel := path.relative_to(APP_DIR).as_posix()) != "vault/cert_keys.py"
        and pattern.search(path.read_text(encoding="utf-8"))
    }
    assert callers <= ALLOWED_OPEN_CALLERS, f"unreviewed open_cert_key callers: {callers}"
