"""The single place where session and CSRF cookie attributes are defined.

Every Set-Cookie for authentication goes through :class:`CookiePolicy`. M1c (SAML POST
callback) may need ``SameSite=Lax``; that is a settings change here, not a hunt through routes.
"""

from dataclasses import dataclass
from typing import Literal

from fastapi import Response

from app.core.config import Settings

SESSION_COOKIE = "crx_session"
CSRF_COOKIE = "crx_csrf"
CSRF_HEADER = "X-CSRF-Token"


@dataclass(frozen=True)
class CookiePolicy:
    secure: bool
    samesite: Literal["strict", "lax"]
    max_age_seconds: int
    session_name: str = SESSION_COOKIE
    csrf_name: str = CSRF_COOKIE
    # The session cookie is only needed by the API; the CSRF cookie must be readable by the SPA.
    session_path: str = "/api"
    csrf_path: str = "/"

    @classmethod
    def from_settings(cls, settings: Settings) -> "CookiePolicy":
        return cls(
            secure=settings.session_cookie_secure,
            samesite=settings.session_cookie_samesite,
            max_age_seconds=settings.session_absolute_hours * 3600,
        )

    def set_session(self, response: Response, session_token: str, csrf_token: str) -> None:
        response.set_cookie(
            self.session_name,
            session_token,
            max_age=self.max_age_seconds,
            path=self.session_path,
            secure=self.secure,
            httponly=True,
            samesite=self.samesite,
        )
        response.set_cookie(
            self.csrf_name,
            csrf_token,
            max_age=self.max_age_seconds,
            path=self.csrf_path,
            secure=self.secure,
            httponly=False,
            samesite=self.samesite,
        )

    def clear(self, response: Response) -> None:
        response.delete_cookie(
            self.session_name,
            path=self.session_path,
            secure=self.secure,
            httponly=True,
            samesite=self.samesite,
        )
        response.delete_cookie(
            self.csrf_name,
            path=self.csrf_path,
            secure=self.secure,
            httponly=False,
            samesite=self.samesite,
        )
