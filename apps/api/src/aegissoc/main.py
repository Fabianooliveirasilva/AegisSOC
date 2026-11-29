"""Application factory. Routers are wired here by their tasks (health: S1-T05)."""

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from pydantic import ValidationError
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from aegissoc import __version__
from aegissoc.core.body_limit import BodySizeLimitMiddleware
from aegissoc.core.config import Settings
from aegissoc.core.error_guard import UnhandledErrorGuard
from aegissoc.core.errors import install_error_handlers
from aegissoc.core.logging import (
    configure_logging,
    get_logger,
    handle_asyncio_exception,
    render_exception,
)
from aegissoc.core.request_id import RequestIdMiddleware
from aegissoc.core.security_headers import SecurityHeadersMiddleware
from aegissoc.core.trusted_proxy import TrustedProxyMiddleware
from aegissoc.observability.health import HealthChecks, ReadinessResources, build_health_router

_log = get_logger("aegissoc.lifespan")
_LIFESPAN_FAILURES = {"lifespan.startup.failed": "startup", "lifespan.shutdown.failed": "shutdown"}


def _is_control_flow(exc: BaseException) -> bool:
    """Cancellation and interpreter exit, alone or as a group holding nothing else."""
    if isinstance(exc, BaseExceptionGroup):
        return all(_is_control_flow(inner) for inner in exc.exceptions)
    return isinstance(exc, asyncio.CancelledError | KeyboardInterrupt | SystemExit)


class AegisApp(FastAPI):
    """FastAPI app with the outermost security layers wrapped around Starlette's stack.

    Order, outer to inner: SecurityHeadersMiddleware, UnhandledErrorGuard, Starlette's
    ServerErrorMiddleware (+ telemetry), RequestIdMiddleware, TrustedProxyMiddleware,
    BodySizeLimitMiddleware, ExceptionMiddleware, routes (S1-T09, SR-20, SR-22, SR-41).

    Lifespan failures are type-only (SR-18): Starlette puts the formatted traceback, messages
    and chain included, in ``lifespan.*.failed``, and the ASGI server logs that text. It is
    replaced by a fixed one here, the type is logged, and the exception is re-raised so the
    server still stops with an error.
    """

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "lifespan":
            await super().__call__(scope, receive, send)
            return

        phase = "startup"

        async def type_only_send(message: Message) -> None:
            nonlocal phase
            if message["type"] == "lifespan.startup.complete":
                phase = "shutdown"
            elif failed := _LIFESPAN_FAILURES.get(message["type"]):
                phase = failed
                message = {**message, "message": f"lifespan {failed} failed"}
            await send(message)

        try:
            await super().__call__(scope, receive, type_only_send)
        except BaseException as exc:
            if not _is_control_flow(exc):
                # Rendered here, never passed as exc_info: without configure_logging()
                # structlog's default renderer would print the exception message (SR-18).
                rendered = render_exception(None, "error", {"exc_info": exc})
                _log.error(
                    "lifespan_failed",
                    phase=phase,
                    error_type=type(exc).__name__,
                    exception=rendered["exception"],
                )
            raise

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
        # Type only: asyncio would otherwise log reprs that carry exception messages (SR-18).
        asyncio.get_running_loop().set_exception_handler(handle_asyncio_exception)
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
