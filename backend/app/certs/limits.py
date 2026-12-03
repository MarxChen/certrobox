"""Import and parsing limits (M2-Q23): read from the system settings, applied before parsing."""

from dataclasses import dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from app.services.system_settings import SystemSettings

# Specification (design v5 A2, M2-Q09 #10), deliberately not a setting.
RSA_MIN_BITS = 2048


@dataclass(frozen=True, slots=True)
class ImportLimits:
    """Defaults equal the SystemSettings defaults (checked by a test)."""

    max_bytes: int = 1_048_576
    max_files: int = 10
    max_certs: int = 16
    rsa_max_bits: int = 8192
    pbkdf2_max_iterations: int = 1_000_000
    scrypt_max_n_log2: int = 20
    scrypt_max_r: int = 8
    scrypt_max_p: int = 1
    password_max_length: int = 1024

    @property
    def scrypt_max_n(self) -> int:
        return 1 << self.scrypt_max_n_log2

    @classmethod
    def from_settings(cls, settings: "SystemSettings") -> "ImportLimits":
        return cls(
            max_bytes=settings.cert_import_max_bytes,
            max_files=settings.cert_import_max_files,
            max_certs=settings.cert_import_max_certs,
            rsa_max_bits=settings.cert_rsa_max_bits,
            pbkdf2_max_iterations=settings.cert_pbkdf2_max_iterations,
            scrypt_max_n_log2=settings.cert_scrypt_max_n_log2,
            scrypt_max_r=settings.cert_scrypt_max_r,
            scrypt_max_p=settings.cert_scrypt_max_p,
            password_max_length=settings.cert_password_max_length,
        )
