"""uvicorn ``--factory`` target for the over-the-wire tests (S1-T09, TC-SEC-20..22).

Serves the production app (``create_served_app``) plus test-only routes. Synthetic markers only.
"""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request

from aegissoc.core.logging import get_logger
from aegissoc.main import create_served_app

# Redaction is by key (documented limit of core/logging.py): the secret goes in a key of the
# structlog event, never in the message.
_log = get_logger("served_app_factory")


def build() -> FastAPI:
    app = create_served_app()

    @app.get("/__test/client")
    async def client(request: Request) -> dict[str, str | None]:
        return {
            "host": request.client.host if request.client else None,
            "scheme": request.url.scheme,
        }

    @app.get("/__test/boom")
    async def boom() -> None:
        raise RuntimeError("SYNTHMARK-boom")

    @app.get("/__test/log")
    async def log() -> dict[str, bool]:
        _log.warning("synthetic login attempt", password="SYNTHMARK-pw")  # noqa: S106
        return {"logged": True}

    @app.post("/__test/echo")
    async def echo(request: Request) -> dict[str, int]:
        return {"length": len(await request.body())}

    return app


def _fail_startup() -> None:
    # Built at run time: a logged frame prints source lines, never these values.
    marker = "".join(["SYNTH", "MARK-"])
    raise RuntimeError(marker + "life") from KeyError(marker + "chain")


def build_failing_startup() -> FastAPI:
    """The served app with a lifespan that fails at startup (S1-T09-SEC-02)."""
    app = build()

    @asynccontextmanager
    async def failing(_app: FastAPI) -> AsyncIterator[None]:
        _fail_startup()
        yield

    app.router.lifespan_context = failing
    return app
