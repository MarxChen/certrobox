"""The single place where session, CSRF and SSO cookie attributes are defined.

Every Set-Cookie for authentication goes through :class:`CookiePolicy`. SSO callbacks do not
set the session: they hand a one-time ticket to the SPA, which completes the login from our
own origin, so every cookie here can stay ``SameSite=Strict``.
"""

from dataclasses import dataclass
from typing import Literal

from fastapi import Response

from app.core.config import Settings

SESSION_COOKIE = "crx_session"
CSRF_COOKIE = "crx_csrf"
CSRF_HEADER = "X-CSRF-Token"
# Binds an SSO round trip to the browser that started it (checked when the ticket is used).
SSO_COOKIE = "crx_sso"
SSO_COOKIE_PATH = "/api/auth/sso"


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

    def set_sso_binding(self, response: Response, token: str, max_age_seconds: int) -> None:
        response.set_cookie(
            SSO_COOKIE,
            token,
            max_age=max_age_seconds,
            path=SSO_COOKIE_PATH,
            secure=self.secure,
            httponly=True,
            samesite="strict",
        )

    def clear_sso_binding(self, response: Response) -> None:
        response.delete_cookie(
            SSO_COOKIE, path=SSO_COOKIE_PATH, secure=self.secure, httponly=True, samesite="strict"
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
