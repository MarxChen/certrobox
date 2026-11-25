"""RFC 6238 TOTP with replay protection.

30-second steps, 6 digits, SHA-1 (what authenticator apps support).
"""

import hmac
import time

import pyotp

ISSUER = "CertRoboX"
STEP_SECONDS = 30
# Accept the previous and next step to tolerate clock drift.
WINDOW = 1


def new_secret() -> str:
    return pyotp.random_base32()


def provisioning_uri(secret: str, account_name: str) -> str:
    return pyotp.TOTP(secret).provisioning_uri(name=account_name, issuer_name=ISSUER)


def current_step(now: float | None = None) -> int:
    return int((time.time() if now is None else now) // STEP_SECONDS)


def verify(secret: str, code: str, last_step: int | None, now: float | None = None) -> int | None:
    """Return the matched time step, or ``None``.

    A code whose step is not newer than ``last_step`` is rejected, so each code works once.
    """
    code = code.strip()
    if len(code) != 6 or not code.isdigit():
        return None
    totp = pyotp.TOTP(secret)
    step = current_step(now)
    for candidate in range(step - WINDOW, step + WINDOW + 1):
        if last_step is not None and candidate <= last_step:
            continue
        if hmac.compare_digest(totp.generate_otp(candidate), code):
            return candidate
    return None
