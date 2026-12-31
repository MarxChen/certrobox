"""What the device says a service uses, against the certificate pushed (M5 WP-4t, T-14, T-15).

A forced push is not judged by the SSL Check but by the values read back from the device: the
SHA-256 where the device tells it, otherwise the serial number (FortiWeb 7.6), with the SHA-1 and
the SHA-256 of the public key where it tells them too (FortiADC). The object's name alone proves
nothing: an object of that name may hold another certificate.
"""

from cryptography import x509
from cryptography.hazmat.primitives import hashes

from app.certs.parse import fingerprint, public_key_pin
from app.connectors.base import PUBLIC_KEY_DETAIL, SERIAL_DETAIL, SHA1_DETAIL, DeviceBinding


def uses(binding: DeviceBinding, leaf: x509.Certificate) -> bool | None:
    """Whether the service uses ``leaf``; ``None`` when the device tells no values to compare."""
    if binding.object_name is None and binding.fingerprint is None:
        return False
    if binding.fingerprint is not None:
        return binding.fingerprint == fingerprint(leaf)
    if SERIAL_DETAIL not in binding.details:
        return None
    expected = {
        SERIAL_DETAIL: f"{leaf.serial_number:x}",
        # Only to compare with what the device reports, beside its other values.
        SHA1_DETAIL: leaf.fingerprint(hashes.SHA1()).hex(),  # noqa: S303
        PUBLIC_KEY_DETAIL: public_key_pin(leaf),
    }
    # Every value the device tells has to be the new certificate's.
    return all(binding.details.get(name, value) == value for name, value in expected.items())
