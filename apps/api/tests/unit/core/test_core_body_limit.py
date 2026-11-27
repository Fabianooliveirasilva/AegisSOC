"""core.body_limit: request body size limit, 1 MiB default (SR-22, TC-SEC-22, AC-PLAT-10)."""

from collections.abc import AsyncIterator

import httpx
import pytest
from fastapi import FastAPI, Request
from pydantic import BaseModel

from aegissoc.core.body_limit import DEFAULT_MAX_BODY_BYTES, BodySizeLimitMiddleware
from aegissoc.core.errors import install_error_handlers
from aegissoc.core.request_id import RequestIdMiddleware

LIMIT = 1_048_576
CHUNK = 64 * 1024
DETAIL = f"The request body exceeds the limit of {LIMIT} bytes."


class Payload(BaseModel):
    blob: str


def _build(max_body_bytes: int = DEFAULT_MAX_BODY_BYTES) -> tuple[FastAPI, list[str]]:
    calls: list[str] = []
    app = FastAPI()
    install_error_handlers(app)

    @app.post("/echo")
    async def echo(request: Request) -> dict[str, int]:
        calls.append("echo")
        return {"length": len(await request.body())}

    @app.post("/ignore")
    async def ignore() -> dict[str, str]:
        calls.append("ignore")
        return {"ok": "yes"}

    @app.post("/model")
    async def model(payload: Payload) -> dict[str, int]:
        calls.append("model")
        return {"length": len(payload.blob)}

    app.add_middleware(BodySizeLimitMiddleware, max_body_bytes=max_body_bytes)
    app.add_middleware(RequestIdMiddleware)
    return app, calls


def _client(app: FastAPI) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        transport=httpx.ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://test",
    )


def _assert_413(response: httpx.Response) -> None:
    assert response.status_code == 413
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["type"].endswith("/payload-too-large")
    assert body["detail"] == DETAIL
    assert body["request_id"] == response.headers["x-request-id"]


@pytest.mark.req("SR-22")
@pytest.mark.req("TC-SEC-22")
@pytest.mark.req("AC-PLAT-10")
async def test_body_at_the_limit_is_accepted() -> None:
    app, _ = _build()
    async with _client(app) as client:
        response = await client.post("/echo", content=b"a" * LIMIT)
    assert response.status_code == 200
    assert response.json() == {"length": LIMIT}


@pytest.mark.req("SR-22")
@pytest.mark.req("TC-SEC-22")
@pytest.mark.req("AC-PLAT-10")
async def test_content_length_over_the_limit_is_refused_before_the_app_runs() -> None:
    app, calls = _build()
    async with _client(app) as client:
        response = await client.post("/echo", content=b"a" * (LIMIT + 1))
    _assert_413(response)
    assert calls == []


@pytest.mark.req("SR-22")
@pytest.mark.req("TC-SEC-22")
@pytest.mark.req("AC-PLAT-10")
async def test_chunked_body_over_the_limit_is_refused() -> None:
    app, _ = _build()
    yielded = 0

    async def body() -> AsyncIterator[bytes]:
        nonlocal yielded
        remaining = LIMIT + 1
        while remaining > 0:
            size = min(CHUNK, remaining)
            remaining -= size
            yielded += 1
            yield b"a" * size

    async with _client(app) as client:
        response = await client.post("/echo", content=body())
    _assert_413(response)
    # LIMIT + 1 bytes need 17 chunks; the limit is crossed on the last one, so none are left over.
    assert yielded <= LIMIT // CHUNK + 1


@pytest.mark.req("SR-22")
@pytest.mark.req("TC-SEC-22")
async def test_chunked_stream_stops_being_consumed_shortly_after_the_limit() -> None:
    app, _ = _build()
    yielded = 0

    async def body() -> AsyncIterator[bytes]:
        nonlocal yielded
        for _ in range(64):  # 4 MiB on offer
            yielded += 1
            yield b"a" * CHUNK

    async with _client(app) as client:
        response = await client.post("/echo", content=body())
    _assert_413(response)
    assert yielded <= LIMIT // CHUNK + 2


@pytest.mark.req("SR-22")
@pytest.mark.req("TC-SEC-22")
async def test_handler_that_never_reads_the_body_is_not_refused_on_chunked() -> None:
    app, _ = _build()

    async def body() -> AsyncIterator[bytes]:
        for _ in range(32):  # 2 MiB
            yield b"a" * CHUNK

    async with _client(app) as client:
        response = await client.post("/ignore", content=body())
    assert response.status_code == 200


@pytest.mark.req("SR-22")
@pytest.mark.req("TC-SEC-22")
@pytest.mark.req("AC-PLAT-10")
async def test_body_limit_is_not_turned_into_400_by_fastapi() -> None:
    app, calls = _build()
    payload = b'{"blob": "' + b"a" * (2 * 1024 * 1024) + b'"}'

    async def body() -> AsyncIterator[bytes]:
        for i in range(0, len(payload), CHUNK):
            yield payload[i : i + CHUNK]

    async with _client(app) as client:
        response = await client.post(
            "/model", content=body(), headers={"content-type": "application/json"}
        )
    _assert_413(response)
    assert calls == []


@pytest.mark.req("SR-22")
@pytest.mark.req("TC-SEC-22")
async def test_custom_limit_and_invalid_limits() -> None:
    app, _ = _build(max_body_bytes=10)
    async with _client(app) as client:
        ok = await client.post("/echo", content=b"a" * 10)
        refused = await client.post("/echo", content=b"a" * 11)
    assert ok.status_code == 200
    assert refused.status_code == 413
    assert refused.json()["detail"] == "The request body exceeds the limit of 10 bytes."

    async def noop(scope: object, receive: object, send: object) -> None:
        return None

    with pytest.raises(ValueError, match="max_body_bytes"):
        BodySizeLimitMiddleware(noop, max_body_bytes=-1)
    with pytest.raises(ValueError, match="max_body_bytes"):
        BodySizeLimitMiddleware(noop, max_body_bytes=True)


@pytest.mark.req("SR-22")
@pytest.mark.req("TC-SEC-22")
async def test_unusable_content_length_falls_back_to_counting_and_other_scopes_pass() -> None:
    seen: list[str] = []

    async def inner(scope: dict[str, object], receive: object, send: object) -> None:
        seen.append(str(scope["type"]))

    mw = BodySizeLimitMiddleware(inner, max_body_bytes=10)  # type: ignore[arg-type]
    await mw({"type": "websocket", "headers": []}, None, None)  # type: ignore[arg-type]
    await mw({"type": "lifespan"}, None, None)  # type: ignore[arg-type]
    assert seen == ["websocket", "lifespan"]

    app, _ = _build(max_body_bytes=10)
    async with _client(app) as client:
        for bad in ("abc", "-5"):

            async def body() -> AsyncIterator[bytes]:
                yield b"a" * 11

            response = await client.post("/echo", content=body(), headers={"content-length": bad})
            assert response.status_code == 413
