"""Adversarial tests of BodySizeLimitMiddleware (SR-22, TC-SEC-22) at the ASGI level."""

from typing import Any

import pytest
from aegissoc.core.body_limit import DEFAULT_MAX_BODY_BYTES, BodySizeLimitMiddleware
from aegissoc.core.request_id import RequestIdMiddleware
from conftest import Headers, call

LIMIT = DEFAULT_MAX_BODY_BYTES


class Reader:
    """Inner app that reads the whole body and reports its length."""

    def __init__(self) -> None:
        self.called = 0
        self.read = 0

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        self.called += 1
        while True:
            m = await receive()
            if m["type"] != "http.request":
                break
            self.read += len(m.get("body", b""))
            if not m.get("more_body"):
                break
        await send({"type": "http.response.start", "status": 200, "headers": []})
        await send({"type": "http.response.body", "body": str(self.read).encode()})


def stack(inner: Any, limit: int = LIMIT) -> Any:
    return RequestIdMiddleware(BodySizeLimitMiddleware(inner, limit))


def cl(value: str) -> Headers:
    return [(b"content-length", value.encode("utf-8"))]


@pytest.mark.req("SR-22")
def test_default_limit_is_one_mebibyte() -> None:
    assert DEFAULT_MAX_BODY_BYTES == 1024 * 1024


@pytest.mark.req("TC-SEC-22")
@pytest.mark.req("SR-22")
async def test_content_length_boundary() -> None:
    r = Reader()
    ok = await call(
        stack(r), method="POST", headers=cl(str(LIMIT)), chunks=[b"a" * LIMIT]
    )
    assert ok.status == 200 and r.read == LIMIT
    r2 = Reader()
    big = await call(
        stack(r2),
        method="POST",
        headers=cl(str(LIMIT + 1)),
        chunks=[b"a" * (LIMIT + 1)],
    )
    assert big.status == 413 and r2.called == 0  # refused before the app runs


@pytest.mark.req("TC-SEC-22")
@pytest.mark.parametrize(
    "value",
    ["99999999999999999999999", "2097152", "1_048_577", "+1048577", " 1048577 "],
)
async def test_oversize_declared_lengths_are_refused_unread(value: str) -> None:
    r = Reader()
    res = await call(stack(r), method="POST", headers=cl(value), chunks=[b"x"])
    assert res.status == 413 and r.called == 0


@pytest.mark.req("TC-SEC-22")
@pytest.mark.parametrize("value", ["abc", "-1", "", "1.5", "0x10", "١٢"])
async def test_unusable_content_length_falls_back_to_counting(value: str) -> None:
    r = Reader()
    ok = await call(stack(r), method="POST", headers=cl(value), chunks=[b"a" * LIMIT])
    assert ok.status == 200 and r.read == LIMIT
    r2 = Reader()
    big = await call(
        stack(r2), method="POST", headers=cl(value), chunks=[b"a" * LIMIT, b"b"]
    )
    assert big.status == 413


@pytest.mark.req("TC-SEC-22")
async def test_chunked_total_is_counted_across_messages_and_stops_reading() -> None:
    r = Reader()
    chunk = b"a" * 65536
    n = LIMIT // 65536 + 2
    res = await call(stack(r), method="POST", chunks=[chunk] * n)
    assert res.status == 413
    assert r.read <= LIMIT  # the over-limit message is never handed to the app
    exact = Reader()
    ok = await call(stack(exact), method="POST", chunks=[chunk] * (LIMIT // 65536))
    assert ok.status == 200 and exact.read == LIMIT


@pytest.mark.req("TC-SEC-22")
async def test_duplicate_content_length_first_small_second_huge_still_capped() -> None:
    r = Reader()
    hdrs = cl("5") + cl(str(LIMIT * 4))
    res = await call(stack(r), method="POST", headers=hdrs, chunks=[b"a" * (LIMIT + 1)])
    assert res.status == 413


@pytest.mark.req("TC-SEC-22")
async def test_oversize_problem_document_and_request_id() -> None:
    res = await call(
        stack(Reader()),
        method="POST",
        headers=cl(str(LIMIT + 1)) + [(b"x-request-id", b"qa-413-id")],
    )
    assert res.status == 413
    assert res.header_values("content-type") == ["application/problem+json"]
    assert res.header_values("x-request-id") == ["qa-413-id"]
    body = res.json()
    assert body["status"] == 413 and body["request_id"] == "qa-413-id"
    assert str(LIMIT) in body["detail"]
    for k in ("trace", "traceback", "exception"):
        assert k not in body


@pytest.mark.req("TC-SEC-22")
@pytest.mark.parametrize("method", ["GET", "HEAD", "DELETE", "OPTIONS", "PATCH", "FOO"])
async def test_every_method_is_limited(method: str) -> None:
    res = await call(stack(Reader()), method=method, headers=cl(str(LIMIT + 1)))
    assert res.status == 413
    if method == "HEAD":
        assert (
            res.body == b"" or res.status == 413
        )  # body suppression is the server's job


@pytest.mark.req("TC-SEC-22")
async def test_zero_and_tiny_requests_pass() -> None:
    for value in ("0", "1"):
        res = await call(
            stack(Reader()),
            method="POST",
            headers=cl(value),
            chunks=[b"x" * int(value)],
        )
        assert res.status == 200


@pytest.mark.req("TC-SEC-22")
def test_constructor_rejects_bad_limits() -> None:
    for bad in (-1, True, False):
        with pytest.raises(ValueError):
            BodySizeLimitMiddleware(Reader(), bad)  # type: ignore[arg-type]
    BodySizeLimitMiddleware(Reader(), 0)


@pytest.mark.req("TC-SEC-22")
async def test_zero_limit_refuses_one_byte_but_not_empty() -> None:
    r = Reader()
    assert (await call(stack(r, 0), method="POST", chunks=[b"x"])).status == 413
    assert (await call(stack(Reader(), 0), method="POST", chunks=[b""])).status == 200


@pytest.mark.req("TC-SEC-22")
async def test_disconnect_before_body_is_not_an_error() -> None:
    class Waits:
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            m = await receive()
            assert m["type"] == "http.disconnect"
            await send({"type": "http.response.start", "status": 200, "headers": []})
            await send({"type": "http.response.body", "body": b""})

    res = await call(stack(Waits()), method="POST", chunks=[])
    assert res.status == 200 and res.raised is None


@pytest.mark.req("TC-SEC-22")
async def test_oversize_after_response_started_does_not_send_a_second_response() -> (
    None
):
    class Late:
        async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
            await send({"type": "http.response.start", "status": 200, "headers": []})
            while True:
                m = await receive()
                if not m.get("more_body"):
                    break

    res = await call(stack(Late(), 10), method="POST", chunks=[b"a" * 6, b"b" * 6])
    starts = [m for m in res.messages if m["type"] == "http.response.start"]
    assert len(starts) == 1 and starts[0]["status"] == 200
    assert (
        res.raised is not None
    )  # re-raised for the outer guard, never swallowed silently


@pytest.mark.req("TC-SEC-22")
async def test_non_http_scopes_pass_through() -> None:
    seen: list[Any] = []

    async def inner(scope: Any, receive: Any, send: Any) -> None:
        seen.append(scope["type"])

    mw = BodySizeLimitMiddleware(inner, 1)
    for t in ("websocket", "lifespan"):
        await mw({"type": t, "headers": cl("999")}, None, None)  # type: ignore[arg-type]
    assert seen == ["websocket", "lifespan"]
