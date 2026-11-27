"""core.error_guard: no exception escapes the stack, so the server never logs a traceback."""

import asyncio
import json
from collections.abc import AsyncIterator
from typing import Any

import pytest
from fastapi import FastAPI
from fastapi.responses import StreamingResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send
from structlog.testing import capture_logs

from aegissoc.core.error_guard import UnhandledErrorGuard
from aegissoc.core.errors import install_error_handlers
from aegissoc.core.request_id import RequestIdMiddleware

MARKER = "SYNTHMARK-secret"


def _app() -> FastAPI:
    app = FastAPI()
    install_error_handlers(app)
    app.add_middleware(RequestIdMiddleware)

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError(MARKER)

    @app.get("/cancel")
    async def cancel() -> None:
        raise asyncio.CancelledError

    @app.get("/stream")
    async def stream() -> StreamingResponse:
        async def gen() -> AsyncIterator[bytes]:
            yield b"first"
            raise RuntimeError(MARKER)

        return StreamingResponse(gen())

    return app


def _scope(path: str, scope_type: str = "http") -> Scope:
    return {
        "type": scope_type,
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [],
        "client": ("127.0.0.1", 1234),
        "server": ("test", 80),
    }


async def _drive(app: ASGIApp, scope: Scope) -> list[Message]:
    sent: list[Message] = []

    delivered = False

    async def receive() -> Message:
        # One empty body, then block like a live connection (a busy-looping receive would
        # starve StreamingResponse's disconnect listener).
        nonlocal delivered
        if not delivered:
            delivered = True
            return {"type": "http.request", "body": b"", "more_body": False}
        await asyncio.Event().wait()
        raise AssertionError("unreachable")

    async def send(message: Message) -> None:
        sent.append(message)

    await app(scope, receive, send)
    return sent


def _starts(sent: list[Message]) -> list[Message]:
    return [m for m in sent if m["type"] == "http.response.start"]


def _assert_500_problem(sent: list[Message]) -> dict[str, Any]:
    starts = _starts(sent)
    assert len(starts) == 1
    assert starts[0]["status"] == 500
    headers = {k.lower(): v for k, v in starts[0]["headers"]}
    assert b"x-request-id" in headers
    assert headers[b"content-type"].startswith(b"application/problem+json")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    problem: dict[str, Any] = json.loads(body)
    assert problem["request_id"] == headers[b"x-request-id"].decode()
    assert MARKER not in body.decode()
    return problem


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-20")
@pytest.mark.req("AC-PLAT-10")
async def test_exception_reraised_by_starlette_does_not_escape() -> None:
    guarded = UnhandledErrorGuard(_app())
    with capture_logs() as logs:
        sent = await _drive(guarded, _scope("/boom"))
    _assert_500_problem(sent)
    escaped = [e for e in logs if e["event"] == "unhandled_exception_escaped"]
    assert len(escaped) == 1
    assert escaped[0]["error_type"] == "RuntimeError"
    assert escaped[0]["response_started"] is True
    assert escaped[0]["log_level"] == "error"
    assert escaped[0]["path"] == "/boom"
    assert escaped[0]["request_id"]
    assert "exc_info" not in escaped[0]
    assert "SYNTHMARK" not in json.dumps(logs, default=str)


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-20")
async def test_exception_after_response_start_is_swallowed() -> None:
    guarded = UnhandledErrorGuard(_app())
    with capture_logs() as logs:
        sent = await _drive(guarded, _scope("/stream"))
    assert len(_starts(sent)) == 1
    assert _starts(sent)[0]["status"] == 200
    escaped = [e for e in logs if e["event"] == "unhandled_exception_escaped"]
    assert len(escaped) == 1
    assert escaped[0]["response_started"] is True
    assert "SYNTHMARK" not in json.dumps(logs, default=str)


@pytest.mark.req("SR-18")
async def test_cancelled_error_propagates() -> None:
    guarded = UnhandledErrorGuard(_app())
    with pytest.raises(asyncio.CancelledError):
        await _drive(guarded, _scope("/cancel"))


@pytest.mark.req("SR-18")
@pytest.mark.req("AC-PLAT-10")
async def test_guard_sends_500_if_nothing_was_sent() -> None:
    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        raise RuntimeError(MARKER)

    with capture_logs() as logs:
        sent = await _drive(UnhandledErrorGuard(inner), _scope("/x"))
    problem = _assert_500_problem(sent)
    assert problem["status"] == 500
    escaped = [e for e in logs if e["event"] == "unhandled_exception_escaped"]
    assert escaped[0]["response_started"] is False
    assert escaped[0]["request_id"] is None


@pytest.mark.req("SR-18")
async def test_lifespan_scope_passes_through() -> None:
    seen: list[str] = []

    async def inner(scope: Scope, receive: Receive, send: Send) -> None:
        seen.append(scope["type"])

    await _drive(UnhandledErrorGuard(inner), _scope("", "lifespan"))
    assert seen == ["lifespan"]
