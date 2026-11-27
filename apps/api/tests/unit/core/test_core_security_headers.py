"""core.security_headers: no-store and nosniff on every response (SR-20, AC-PLAT-11)."""

from collections.abc import AsyncIterator
from typing import Any

import httpx
import pytest
from fastapi import FastAPI, Response
from fastapi.responses import JSONResponse

from aegissoc.core.errors import install_error_handlers
from aegissoc.core.security_headers import API_SECURITY_HEADERS, SecurityHeadersMiddleware


def _app() -> FastAPI:
    app = FastAPI()
    install_error_handlers(app)

    @app.get("/ok")
    async def ok() -> dict[str, str]:
        return {"marker": "SYNTHMARK-SECHDR"}

    @app.get("/empty", status_code=204)
    async def empty() -> Response:
        return Response(status_code=204)

    @app.get("/own")
    async def own() -> JSONResponse:
        return JSONResponse(
            {"a": 1},
            headers={
                "Cache-Control": "public, max-age=600",
                "X-Content-Type-Options": "other",
                "X-Custom": "keep-me",
            },
        )

    return app


async def _client(app: Any) -> AsyncIterator[httpx.AsyncClient]:
    async with httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app), base_url="http://test"
    ) as client:
        yield client


def _wrapped() -> SecurityHeadersMiddleware:
    return SecurityHeadersMiddleware(_app())


def _assert_ours(response: httpx.Response) -> None:
    assert response.headers.get_list("cache-control") == ["no-store"]
    assert response.headers.get_list("x-content-type-options") == ["nosniff"]


@pytest.mark.req("SR-20")
@pytest.mark.req("AC-PLAT-11")
async def test_headers_added_to_success_error_and_bodyless_responses() -> None:
    async for client in _client(_wrapped()):
        for path, status in (("/ok", 200), ("/missing", 404), ("/empty", 204)):
            response = await client.get(path)
            assert response.status_code == status
            _assert_ours(response)


@pytest.mark.req("SR-20")
@pytest.mark.req("AC-PLAT-11")
async def test_handler_values_are_replaced_not_duplicated() -> None:
    async for client in _client(_wrapped()):
        response = await client.get("/own")
        _assert_ours(response)


@pytest.mark.req("SR-20")
@pytest.mark.req("AC-PLAT-11")
async def test_other_headers_and_body_untouched() -> None:
    async for client in _client(_wrapped()):
        response = await client.get("/own")
        assert response.headers["x-custom"] == "keep-me"
        assert response.json() == {"a": 1}
        ok = await client.get("/ok")
        assert ok.json() == {"marker": "SYNTHMARK-SECHDR"}
        assert ok.headers["content-type"] == "application/json"


@pytest.mark.req("SR-20")
async def test_constant_values() -> None:
    assert API_SECURITY_HEADERS == (
        (b"cache-control", b"no-store"),
        (b"x-content-type-options", b"nosniff"),
    )


@pytest.mark.req("SR-20")
async def test_non_http_scopes_pass_through() -> None:
    seen: list[Any] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "lifespan.startup.complete"})

    async def send(message: Any) -> None:
        seen.append(message)

    async def receive() -> Any:
        return {"type": "lifespan.startup"}

    await SecurityHeadersMiddleware(inner)({"type": "lifespan"}, receive, send)
    assert seen == [{"type": "lifespan.startup.complete"}]
