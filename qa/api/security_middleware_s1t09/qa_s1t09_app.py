"""uvicorn --factory target for the S1-T09 QA tests: the production served app plus test routes."""

import asyncio
import logging
import traceback

from aegissoc.core.config import Settings
from aegissoc.core.db import build_engine
from aegissoc.core.logging import get_logger
from aegissoc.main import create_served_app
from fastapi import FastAPI, Request
from pydantic import BaseModel
from sqlalchemy import text
from starlette.responses import StreamingResponse

_log = get_logger("qa_s1t09")
_std = logging.getLogger("qa_s1t09.std")


# Messages are built at run time: a traceback frame prints source lines, so a literal in the
# source would show up in a log that is otherwise free of the exception text.
_M = "".join(["SYNTH", "MARK"])  # noqa: FLY002


class Item(BaseModel):
    name: str


def build() -> FastAPI:
    app = create_served_app()

    @app.get("/__qa/client")
    async def client(request: Request) -> dict[str, object]:
        return {
            "host": request.client.host if request.client else None,
            "scheme": request.url.scheme,
            "xff": request.headers.get("x-forwarded-for"),
            "xrealip": request.headers.get("x-real-ip"),
            "fwd": request.headers.get("forwarded"),
        }

    @app.get("/__qa/boom/{x}")
    async def boom(x: str) -> None:
        raise RuntimeError("SYNTHMARK-boom " + x)

    @app.get("/__qa/chained")
    async def chained() -> None:
        try:
            raise ValueError(f"{_M}-DETAIL: Key (email)=(a@b.example) already exists")
        except ValueError as inner:
            raise RuntimeError(f"{_M}-outer") from inner

    @app.get("/__qa/stdlog-chained")
    async def stdlog_chained() -> dict[str, bool]:
        try:
            try:
                raise ValueError(f"{_M}-DETAIL: Key (email)=(a@b.example)")
            except ValueError as inner:
                raise RuntimeError(f"{_M}-outer") from inner
        except RuntimeError:
            _std.exception("db failure")
        return {"ok": True}

    @app.get("/__qa/db/{kind}/{mode}")
    async def db(kind: str, mode: str) -> dict[str, object]:
        """Violate a real ``users`` constraint with marker data (S1-T04-SEC-12)."""
        engine = build_engine(Settings())  # type: ignore[call-arg]
        insert = text(
            "INSERT INTO users (id, username, display_name, email, password_hash, role,"
            " password_changed_at) VALUES (gen_random_uuid(), :u, 'qa', :e, :h, :r, now())"
        )
        row = {
            "u": f"qa-{mode}-{kind}",
            "e": f"{_M}-{mode}-{kind}@qa.example",
            "h": f"{_M}-password-hash",
            "r": "viewer",
        }
        try:
            async with engine.begin() as conn:
                if kind == "check":
                    await conn.execute(insert, {**row, "r": "superuser"})
                else:
                    await conn.execute(insert, row)
                    await conn.execute(insert, {**row, "u": row["u"] + "-2"})
        except Exception as exc:
            # Control: an unprotected traceback.format_exception would carry the marker.
            leaks = _M in "".join(traceback.format_exception(exc))
            _log.warning("db_control", unprotected_traceback_has_marker=leaks)
            if mode == "stdlib":
                _std.exception("db failed")
            elif mode == "structlog":
                _log.exception("db failed (structlog)")
            else:
                raise
        finally:
            await engine.dispose()
        return {"handled": True}

    @app.get("/__qa/midstream")
    async def midstream() -> StreamingResponse:
        async def gen():  # type: ignore[no-untyped-def]
            yield b"part1"
            await asyncio.sleep(0.05)
            raise RuntimeError(f"{_M}-midstream")

        return StreamingResponse(gen(), media_type="text/plain")

    @app.post("/__qa/echo")
    async def echo(request: Request) -> dict[str, int]:
        return {"length": len(await request.body())}

    @app.post("/__qa/item")
    async def item(body: Item) -> dict[str, str]:
        return {"name": body.name}

    @app.get("/__qa/log")
    async def log() -> dict[str, bool]:
        _log.warning(
            "qa event", password="SYNTHMARK-pw", authorization="SYNTHMARK-auth"
        )
        return {"ok": True}

    @app.get("/__qa/sethdr")
    async def sethdr() -> StreamingResponse:
        r = StreamingResponse(
            iter([b"x"]), headers={"Cache-Control": "public, max-age=99"}
        )
        r.headers.append("X-Content-Type-Options", "sniff")
        return r

    return app
