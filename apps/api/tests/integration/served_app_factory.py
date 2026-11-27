"""uvicorn ``--factory`` target for the over-the-wire tests (S1-T09, TC-SEC-20..22).

Serves the production app (``create_served_app``) plus test-only routes. Synthetic markers only.
"""

import logging

from fastapi import FastAPI, Request

from aegissoc.main import create_served_app

_log = logging.getLogger("served_app_factory")
# Redaction is by key (documented limit of core/logging.py): the secret goes in a key,
# never in the message.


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
        _log.warning("synthetic login attempt", extra={"password": "SYNTHMARK-pw"})
        return {"logged": True}

    @app.post("/__test/echo")
    async def echo(request: Request) -> dict[str, int]:
        return {"length": len(await request.body())}

    return app
