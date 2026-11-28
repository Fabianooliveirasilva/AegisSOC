"""Security headers, unhandled-error guard and wiring through create_app (AC-PLAT-10/11, SR-18/20)."""

import asyncio
import io
import json
from typing import Any

import pytest
from aegissoc.core.error_guard import UnhandledErrorGuard
from aegissoc.core.logging import configure_logging
from aegissoc.core.security_headers import SecurityHeadersMiddleware
from aegissoc.main import create_app
from aegissoc.observability.health import HealthChecks
from conftest import call, settings_with
from fastapi import FastAPI, Request
from pydantic import BaseModel
from starlette.responses import PlainTextResponse, RedirectResponse, StreamingResponse

SEC = {"cache-control": ["no-store"], "x-content-type-options": ["nosniff"]}


async def _ok() -> None:
    return None


class Body(BaseModel):
    n: int


def build(cidrs: str = "10.20.0.0/24") -> FastAPI:
    app = create_app(
        settings=settings_with(cidrs),
        health_checks=HealthChecks({"postgres": _ok, "redis": _ok}),
    )

    async def boom() -> None:
        raise RuntimeError("SYNTHMARK-wire-boom")

    async def redirect() -> RedirectResponse:
        return RedirectResponse("/elsewhere")

    async def custom() -> PlainTextResponse:
        r = PlainTextResponse("x")
        r.raw_headers.append((b"cache-control", b"public"))
        r.raw_headers.append((b"Cache-Control", b"max-age=1"))
        r.raw_headers.append((b"X-Content-Type-Options", b"sniff"))
        r.raw_headers.append((b"set-cookie", b"a=1"))
        r.raw_headers.append((b"set-cookie", b"b=2"))
        return r

    async def stream() -> StreamingResponse:
        async def gen():  # type: ignore[no-untyped-def]
            yield b"a"
            raise RuntimeError("SYNTHMARK-mid")

        return StreamingResponse(gen())

    async def who(request: Request) -> dict[str, Any]:
        return {
            "host": request.client.host if request.client else None,
            "scheme": request.url.scheme,
        }

    async def post(b: Body) -> dict[str, int]:
        return {"n": b.n}

    async def raise_exit() -> None:
        raise SystemExit(7)

    async def raise_cancel() -> None:
        raise asyncio.CancelledError

    for path, fn, methods in (
        ("/__qa/boom", boom, ["GET"]),
        ("/__qa/redirect", redirect, ["GET"]),
        ("/__qa/custom", custom, ["GET"]),
        ("/__qa/stream", stream, ["GET"]),
        ("/__qa/who", who, ["GET"]),
        ("/__qa/post", post, ["POST"]),
        ("/__qa/exit", raise_exit, ["GET"]),
        ("/__qa/cancel", raise_cancel, ["GET"]),
    ):
        app.add_api_route(path, fn, methods=methods)
    return app


def assert_sec(headers: dict[str, list[str]]) -> None:
    for k, v in SEC.items():
        assert headers.get(k) == v, (k, headers.get(k))


def hmap(res: Any) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for k, v in res.headers:
        out.setdefault(k.decode().lower(), []).append(v.decode())
    return out


@pytest.mark.req("AC-PLAT-11")
@pytest.mark.req("SR-20")
@pytest.mark.parametrize(
    ("method", "path", "status", "extra"),
    [
        ("GET", "/api/v1/health/live", 200, {}),
        ("GET", "/api/v1/health/ready", 200, {}),
        ("GET", "/nope", 404, {}),
        ("POST", "/api/v1/health/live", 405, {}),
        ("HEAD", "/api/v1/health/live", 405, {}),
        ("OPTIONS", "/api/v1/health/live", 405, {}),
        ("GET", "/__qa/boom", 500, {}),
        ("GET", "/__qa/redirect", 307, {}),
        (
            "POST",
            "/__qa/post",
            422,
            {
                "headers": [(b"content-type", b"application/json")],
                "chunks": [b'{"n":"x"}'],
            },
        ),
        ("POST", "/__qa/post", 413, {"headers": [(b"content-length", b"2000000")]}),
        (
            "POST",
            "/__qa/post",
            400,
            {"headers": [(b"content-type", b"application/json")], "chunks": [b"{"]},
        ),
    ],
)
async def test_security_headers_on_every_response_class(
    method: str, path: str, status: int, extra: dict[str, Any]
) -> None:
    res = await call(build(), method=method, path=path, **extra)
    assert res.status == status, (res.status, res.body[:200])
    assert_sec(hmap(res))


@pytest.mark.req("SR-20")
async def test_handler_values_are_replaced_not_duplicated_and_other_headers_kept() -> (
    None
):
    res = await call(build(), path="/__qa/custom")
    h = hmap(res)
    assert_sec(h)
    assert h["set-cookie"] == ["a=1", "b=2"]
    assert h["content-type"][0].startswith("text/plain")
    assert [
        k
        for k, _ in res.headers
        if k.lower() in (b"cache-control", b"x-content-type-options")
    ] == [
        b"cache-control",
        b"x-content-type-options",
    ]


@pytest.mark.req("SR-20")
async def test_unit_middleware_handles_missing_headers_key_and_non_http() -> None:
    sent: list[Any] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body", "body": b""})

    async def send(m: Any) -> None:
        sent.append(m)

    await SecurityHeadersMiddleware(inner)({"type": "http"}, None, send)  # type: ignore[arg-type]
    assert dict(sent[0]["headers"])[b"cache-control"] == b"no-store"
    seen: list[str] = []

    async def inner2(scope: Any, receive: Any, send: Any) -> None:
        seen.append(scope["type"])

    await SecurityHeadersMiddleware(inner2)({"type": "websocket"}, None, None)  # type: ignore[arg-type]
    assert seen == ["websocket"]


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.req("SR-18")
async def test_500_is_the_generic_problem_with_request_id_and_headers() -> None:
    res = await call(
        build(), path="/__qa/boom", headers=[(b"x-request-id", b"qa-500-id")]
    )
    assert res.status == 500
    h = hmap(res)
    assert h["content-type"] == ["application/problem+json"]
    assert h["x-request-id"] == ["qa-500-id"]
    assert_sec(h)
    body = res.json()
    assert body["request_id"] == "qa-500-id" and body["status"] == 500
    blob = res.body.decode() + str(res.headers)
    for needle in ("SYNTHMARK", "RuntimeError", "Traceback", "wire-boom"):
        assert needle not in blob
    # exactly one response was sent
    assert len([m for m in res.messages if m["type"] == "http.response.start"]) == 1


@pytest.mark.req("SR-18")
async def test_unhandled_exception_never_escapes_the_app_and_logs_type_only() -> None:
    buf = io.StringIO()
    configure_logging("DEBUG", stream=buf)
    res = await call(build(), path="/__qa/boom")
    assert res.raised is None, (
        "S1-T03-SEC-01: the exception must not reach the ASGI server"
    )
    out = buf.getvalue()
    assert "SYNTHMARK" not in out and "Traceback" not in out
    events = [json.loads(ln) for ln in out.splitlines()]
    assert any(e.get("error_type") == "RuntimeError" for e in events)


@pytest.mark.req("SR-18")
async def test_midstream_failure_sends_no_second_response_and_does_not_leak() -> None:
    buf = io.StringIO()
    configure_logging("DEBUG", stream=buf)
    res = await call(build(), path="/__qa/stream")
    assert res.raised is None
    assert res.status == 200
    assert len([m for m in res.messages if m["type"] == "http.response.start"]) == 1
    assert "SYNTHMARK" not in buf.getvalue()
    guard = [json.loads(ln) for ln in buf.getvalue().splitlines()]
    assert any(e.get("response_started") is True for e in guard)


@pytest.mark.req("SR-18")
@pytest.mark.parametrize("path", ["/__qa/exit", "/__qa/cancel"])
async def test_base_exceptions_are_not_swallowed(path: str) -> None:
    res = await call(build(), path=path)
    assert isinstance(res.raised, SystemExit | asyncio.CancelledError), res.raised


@pytest.mark.req("SR-18")
async def test_guard_message_with_hostile_exception_str_is_never_evaluated() -> None:
    class Evil(Exception):
        def __str__(self) -> str:
            raise AssertionError("__str__ must not be called")

        __repr__ = __str__

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        raise Evil

    buf = io.StringIO()
    configure_logging("DEBUG", stream=buf)
    res = await call(UnhandledErrorGuard(inner), path='/x\n{"forged":1}')
    assert res.status == 500
    lines = buf.getvalue().splitlines()
    assert len(lines) == 1, "log forging through the path"
    event = json.loads(lines[0])
    assert event["error_type"] == "Evil" and "forged" not in event
    assert event["path"] == '/x\n{"forged":1}'  # carried as data inside one JSON string


@pytest.mark.req("SR-41")
async def test_create_app_without_settings_trusts_no_proxy_even_if_env_says_so(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AEGIS_ENV", "ci")
    monkeypatch.setenv("AEGIS_TRUSTED_PROXY_CIDRS", "10.20.0.0/24")
    app = create_app(health_checks=HealthChecks({"postgres": _ok, "redis": _ok}))

    async def who(request: Request) -> dict[str, Any]:
        return {"host": request.client.host if request.client else None}

    app.add_api_route("/__qa/who", who, methods=["GET"])
    res = await call(
        app,
        path="/__qa/who",
        headers=[(b"x-forwarded-for", b"198.51.100.7")],
        client=("10.20.0.2", 1),
    )
    assert res.json()["host"] == "10.20.0.2"


@pytest.mark.req("SR-41")
async def test_wired_app_resolves_client_for_trusted_peer_only() -> None:
    hdr = [(b"x-forwarded-for", b"198.51.100.7"), (b"x-forwarded-proto", b"https")]
    trusted = await call(
        build(), path="/__qa/who", headers=hdr, client=("10.20.0.2", 1)
    )
    assert trusted.json() == {"host": "198.51.100.7", "scheme": "https"}
    other = await call(
        build(), path="/__qa/who", headers=hdr, client=("203.0.113.9", 1)
    )
    assert other.json() == {"host": "203.0.113.9", "scheme": "http"}


@pytest.mark.req("TC-SEC-22")
@pytest.mark.req("AC-PLAT-10")
async def test_wired_body_limit_on_a_json_route_chunked_is_413_not_422() -> None:
    big = b'{"n":1,"pad":"' + b"a" * 1_048_600 + b'"}'
    res = await call(
        build(),
        method="POST",
        path="/__qa/post",
        headers=[(b"content-type", b"application/json")],
        chunks=[big[i : i + 65536] for i in range(0, len(big), 65536)],
    )
    assert res.status == 413, (res.status, res.body[:200])
    assert res.json()["request_id"] == hmap(res)["x-request-id"][0]
    assert_sec(hmap(res))


@pytest.mark.req("TC-SEC-22")
async def test_wired_413_does_not_depend_on_route_existing() -> None:
    res = await call(
        build(),
        method="POST",
        path="/no/such/route",
        headers=[(b"content-length", b"1048577")],
    )
    assert res.status == 413


@pytest.mark.req("AC-PLAT-10")
async def test_error_models_on_every_4xx_class_have_request_id_and_problem_type() -> (
    None
):
    cases = [
        ("GET", "/nope", {}, 404),
        ("DELETE", "/api/v1/health/live", {}, 405),
        ("POST", "/__qa/post", {"chunks": [b"x"]}, 422),
        ("POST", "/__qa/post", {"headers": [(b"content-length", b"9999999")]}, 413),
    ]
    for method, path, extra, status in cases:
        res = await call(build(), method=method, path=path, **extra)
        assert res.status == status
        assert res.header_values("content-type") == ["application/problem+json"]
        assert res.json()["request_id"] == res.header_values("x-request-id")[0]


@pytest.mark.req("SR-20")
async def test_middleware_order_outermost_first() -> None:
    from aegissoc.core.body_limit import BodySizeLimitMiddleware
    from aegissoc.core.request_id import RequestIdMiddleware
    from aegissoc.core.trusted_proxy import TrustedProxyMiddleware

    app = build()
    layer: Any = app.build_middleware_stack()
    chain = []
    while layer is not None:
        chain.append(type(layer).__name__)
        layer = getattr(layer, "app", None)
    want = [
        SecurityHeadersMiddleware,
        UnhandledErrorGuard,
        "ServerErrorMiddleware",
        RequestIdMiddleware,
        TrustedProxyMiddleware,
        BodySizeLimitMiddleware,
        "ExceptionMiddleware",
    ]
    idx = [chain.index(w if isinstance(w, str) else w.__name__) for w in want]
    assert idx == sorted(idx), chain
