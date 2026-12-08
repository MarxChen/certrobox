"""Per-request context: shared app resources plus the resolved client IP and trace id."""

from dataclasses import dataclass, field
from typing import TYPE_CHECKING

from fastapi import Request
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from app.auth.client_ip import IPAddress
from app.auth.cookies import CookiePolicy
from app.connectors.devices import DeviceRegistry, default_devices
from app.core.config import Settings
from app.vault import Vault

if TYPE_CHECKING:
    from app.certs.isolation import CertParser
    from app.egress.client import EgressClient


@dataclass(frozen=True)
class AppResources:
    """Stored on ``app.state.resources`` by ``create_app``."""

    settings: Settings
    sessionmaker: async_sessionmaker[AsyncSession]
    cookies: CookiePolicy
    vault: Vault | None
    # Outbound requests through the worker's login queue (app.egress).
    egress: "EgressClient"
    # Certificate parsing in resource-limited child processes (M2 WP-3).
    cert_parser: "CertParser"
    # Registered kinds of device (M4 W2-a); the API accepts targets of these kinds only.
    devices: DeviceRegistry = field(default_factory=default_devices)


@dataclass(frozen=True)
class RequestContext:
    settings: Settings
    sessionmaker: async_sessionmaker[AsyncSession]
    cookies: CookiePolicy
    vault: Vault | None
    egress: "EgressClient"
    client_ip: IPAddress | None
    trace_id: str
    user_agent: str | None


def get_request_context(request: Request) -> RequestContext:
    res: AppResources = request.app.state.resources
    ua = request.headers.get("user-agent")
    return RequestContext(
        settings=res.settings,
        sessionmaker=res.sessionmaker,
        cookies=res.cookies,
        vault=res.vault,
        egress=res.egress,
        client_ip=request.state.client_ip,
        trace_id=request.state.trace_id,
        user_agent=ua[:500] if ua else None,
    )
