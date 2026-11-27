"""Application factory. Routers are wired here by their tasks (health: S1-T05)."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from aegissoc import __version__
from aegissoc.core.config import Settings
from aegissoc.core.errors import install_error_handlers
from aegissoc.core.request_id import RequestIdMiddleware
from aegissoc.observability.health import HealthChecks, ReadinessResources, build_health_router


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

    app = FastAPI(
        title="AegisSOC",
        version=__version__,
        docs_url=None,
        redoc_url=None,
        openapi_url=None,
        lifespan=lifespan,
    )
    # Middleware order: Starlette's ServerErrorMiddleware is always the outermost layer and
    # RequestIdMiddleware is the outermost *user* middleware, i.e. just inside it. The generic
    # 500 is built by ServerErrorMiddleware outside the request-id layer, which is why
    # `_handle_unhandled` reads `request.state` and the response still carries the id. S1-T09
    # middleware (body limit, headers) must be added BEFORE `add_middleware(RequestIdMiddleware)`
    # below so that it sits inside the request-id layer and its errors carry the id too.
    install_error_handlers(app)
    app.include_router(build_health_router(health_checks))
    app.add_middleware(RequestIdMiddleware)
    return app
