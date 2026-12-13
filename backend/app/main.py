"""FastAPI application entry point."""

import logging
import os
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

from app import __version__
from app.api.cert_schemas import IMPORT_BODY_MAX
from app.api.errors import validation_error_handler
from app.api.routes import (
    audit,
    auth,
    cert_issue,
    certificates,
    identity_providers,
    inspections,
    me,
    notifications,
    password_policies,
    push,
    replacement_policies,
    search,
    settings,
    sso,
    targets,
    tenants,
    topology,
    trust_stores,
    users,
)
from app.auth.client_ip import resolve_client_ip
from app.auth.cookies import CookiePolicy
from app.certs.isolation import CertParser
from app.core.config import Settings, get_settings
from app.core.context import AppResources
from app.egress.client import ArqEgressClient, EgressClient
from app.vault import Vault

TRACE_HEADER = "X-Trace-Id"
# Replaced by the system setting session_idle_minutes and per-tenant overrides (2026-12-10).
RETIRED_ENV = ("CRX_SESSION_IDLE_MINUTES",)

logger = logging.getLogger(__name__)
# Paths taking certificate uploads (imports, M2 WP-3; file inspections, M3 WP-4b).
UPLOAD_PATHS = ("/api/certificates", "/api/inspections")


def _too_large_import(request: Request) -> bool:
    """A certificate upload larger than any allowed import, refused before the body is read.

    Uploads are JSON (no multipart spooling to disk); nginx caps the same paths (M2-Q13).
    Requests without a length (chunked) are read and limited by the schema instead.
    """
    if request.method != "POST" or not request.url.path.startswith(UPLOAD_PATHS):
        return False
    length = request.headers.get("content-length")
    return length is not None and (not length.isdigit() or int(length) > IMPORT_BODY_MAX)


class HealthResponse(BaseModel):
    status: str
    version: str


def create_app(
    app_settings: Settings | None = None,
    vault: Vault | None = None,
    egress: EgressClient | None = None,
) -> FastAPI:
    """Build the app. The engine and the queue connect lazily, so creating the app never
    touches the DB or Valkey."""
    cfg = app_settings or get_settings()
    for name in RETIRED_ENV:
        if name in os.environ:
            logger.warning("%s is no longer used; set it in the system settings instead", name)
    if vault is None and cfg.master_key_file is not None:
        # Fail fast at startup when a configured master key cannot be loaded.
        vault = Vault.from_file(cfg.master_key_file)
    engine = create_async_engine(cfg.database_url, pool_pre_ping=True)
    egress_client: EgressClient = egress or ArqEgressClient(cfg)
    resources = AppResources(
        settings=cfg,
        sessionmaker=async_sessionmaker(engine, expire_on_commit=False),
        cookies=CookiePolicy.from_settings(cfg),
        vault=vault,
        egress=egress_client,
        cert_parser=CertParser.from_settings(cfg),
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        yield
        await egress_client.close()
        await engine.dispose()

    app = FastAPI(
        title="CertRoboX API",
        version=__version__,
        docs_url="/api/docs",
        redoc_url=None,
        openapi_url="/api/openapi.json",
        lifespan=lifespan,
    )
    app.state.resources = resources
    app.state.engine = engine

    @app.middleware("http")
    async def request_context(
        request: Request, call_next: Callable[[Request], Awaitable[Response]]
    ) -> Response:
        trace_id = uuid.uuid4().hex
        request.state.trace_id = trace_id
        peer = request.client.host if request.client else None
        request.state.client_ip = resolve_client_ip(peer, request.headers, cfg.trusted_proxies)
        response: Response
        if _too_large_import(request):
            response = JSONResponse({"detail": "request_too_large"}, status_code=413)
            response.headers[TRACE_HEADER] = trace_id
            return response
        response = await call_next(request)
        response.headers[TRACE_HEADER] = trace_id
        if request.url.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(IntegrityError)
    async def integrity_error(_: Request, __: IntegrityError) -> JSONResponse:
        # A concurrent duplicate slipped past the explicit checks. Never echo the DB message.
        return JSONResponse({"detail": "conflict"}, status_code=409)

    # 422 without the submitted values (the default would echo passwords and secrets back).
    app.exception_handler(RequestValidationError)(validation_error_handler)

    @app.get("/health", response_model=HealthResponse, tags=["system"])
    async def health() -> HealthResponse:
        """Liveness probe. Does not touch the database or the queue."""
        return HealthResponse(status="ok", version=__version__)

    for module in (
        auth,
        sso,
        me,
        tenants,
        users,
        password_policies,
        identity_providers,
        audit,
        settings,
        certificates,
        cert_issue,
        trust_stores,
        inspections,
        replacement_policies,
        targets,
        push,
        topology,
        search,
        notifications,
    ):
        app.include_router(module.router)

    return app


app = create_app()
