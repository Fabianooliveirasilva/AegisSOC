"""Application factory. Routers are wired here by their tasks (health: S1-T05)."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from pydantic import ValidationError
from starlette.types import ASGIApp

from aegissoc import __version__
from aegissoc.core.body_limit import BodySizeLimitMiddleware
from aegissoc.core.config import Settings
from aegissoc.core.error_guard import UnhandledErrorGuard
from aegissoc.core.errors import install_error_handlers
from aegissoc.core.logging import configure_logging, get_logger
from aegissoc.core.request_id import RequestIdMiddleware
from aegissoc.core.security_headers import SecurityHeadersMiddleware
from aegissoc.core.trusted_proxy import TrustedProxyMiddleware
from aegissoc.observability.health import HealthChecks, ReadinessResources, build_health_router


class AegisApp(FastAPI):
    """FastAPI app with the outermost security layers wrapped around Starlette's stack.

    Order, outer to inner: SecurityHeadersMiddleware, UnhandledErrorGuard, Starlette's
    ServerErrorMiddleware (+ telemetry), RequestIdMiddleware, TrustedProxyMiddleware,
    BodySizeLimitMiddleware, ExceptionMiddleware, routes (S1-T09, SR-20, SR-22, SR-41).
    """

    def build_middleware_stack(self) -> ASGIApp:
        return SecurityHeadersMiddleware(UnhandledErrorGuard(super().build_middleware_stack()))


def create_app(
    settings: Settings | None = None, health_checks: HealthChecks | None = None
) -> FastAPI:
    """Build the FastAPI application.

    OpenAPI/Swagger UIs are disabled: the contract is exported with
    `make openapi` (S1-T10) and not served by the application.

    ``health_checks`` lets tests inject probes. Otherwise the probes are built from
    ``settings`` (default: ``Settings()`` from the environment). The clients they own are
    created at startup (a bad configuration stops the process), open no connection until
    probed, and are closed at shutdown.

    Proxy trust (SR-41) comes only from an explicitly passed ``settings``. Serve
    ``create_served_app`` (uvicorn --factory); ``create_app()`` without settings trusts no
    proxy and reads no configuration until startup.
    """
    resources: ReadinessResources | None = None
    if health_checks is None:
        resources = ReadinessResources(settings)
        health_checks = resources.checks()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        if resources is not None:
            resources.start()
        try:
            yield
        finally:
            if resources is not None:
                await resources.aclose()

    app = AegisApp(
        title="AegisSOC",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    # User middleware order (last added = outermost): RequestIdMiddleware, then
    # TrustedProxyMiddleware, then BodySizeLimitMiddleware. Starlette's ServerErrorMiddleware
    # sits outside RequestIdMiddleware, so `_handle_unhandled` reads `request.state` and the
    # generic 500 still carries the id; `AegisApp.build_middleware_stack` adds the guard and
    # the security headers outside it. The body limit's 413 needs the request id, so it must
    # stay inside RequestIdMiddleware.
    trusted = settings.trusted_proxy_networks if settings is not None else ()
    install_error_handlers(app)
    app.include_router(build_health_router(health_checks))
    app.add_middleware(BodySizeLimitMiddleware)
    app.add_middleware(TrustedProxyMiddleware, trusted=trusted)
    app.add_middleware(RequestIdMiddleware)
    return app


def create_served_app() -> FastAPI:
    """uvicorn ``--factory`` target: logging is configured before anything can log."""
    configure_logging()
    try:
        settings = Settings()
    except ValidationError as exc:
        # uvicorn's factory loader only catches TypeError, so an escaping ValidationError would
        # reach sys.excepthook as a plain-text traceback. Log the type and locations only
        # (never msg or input, SR-18) and exit non-zero.
        get_logger(__name__).error(
            "settings_invalid",
            error_type=type(exc).__name__,
            errors=[
                {"loc": e["loc"], "type": e["type"]}
                for e in exc.errors(include_input=False, include_url=False)
            ],
        )
        raise SystemExit(3) from None
    return create_app(settings=settings)
