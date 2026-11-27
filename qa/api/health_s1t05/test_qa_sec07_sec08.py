"""Re-validation 2: S1-T05-SEC-07 (hard wall-clock bound on a round) and S1-T05-SEC-08
(bodyless branch header filter, whitespace names, status below 200).

Offline: fake probes that ignore cancellation, raw ASGI calls. Written independently of the
implementer's unit tests; each test would fail on the pre-fix code (asyncio.timeout awaiting the
cancelled probe, unfiltered bodyless headers, 1xx passed through).
"""

import asyncio
import gc
import time
from typing import Any

import pytest
from aegissoc.core.errors import problem_response
from aegissoc.main import create_app
from aegissoc.observability.health import CHECK_TIMEOUT_SECONDS, HealthChecks
from conftest import READY, client_for, ok
from fastapi import HTTPException

# --------------------------------------------------------------------------------------------
# SEC-07
# --------------------------------------------------------------------------------------------

STUCK_CLEANUP = 4.0  # the probe's own unwind takes this long after cancellation


async def stuck_cleanup() -> None:
    """Hangs, and when cancelled keeps running for STUCK_CLEANUP s (a driver close on a frozen
    peer). Pre-fix, asyncio.timeout awaited this unwind, so the round took 1 + 4 s."""
    try:
        await asyncio.sleep(60)
    except asyncio.CancelledError:
        await asyncio.shield(asyncio.sleep(STUCK_CLEANUP))
        raise


@pytest.mark.req("SR-35")
@pytest.mark.req("AC-PLAT-09")
async def test_round_returns_at_timeout_even_if_the_probe_cleanup_blocks() -> None:
    hc = HealthChecks({"postgres": stuck_cleanup, "redis": ok})
    t0 = time.monotonic()
    result = await hc.run()
    elapsed = time.monotonic() - t0
    assert result == {"postgres": "fail", "redis": "ok"}
    assert CHECK_TIMEOUT_SECONDS <= elapsed < CHECK_TIMEOUT_SECONDS + 0.3, elapsed
    assert hc.abandoned_count == 1
    await hc.aclose(0.2)


@pytest.mark.req("SR-35")
@pytest.mark.req("AC-PLAT-09")
async def test_ready_is_503_within_the_two_second_budget_with_a_blocking_cleanup() -> (
    None
):
    hc = HealthChecks({"postgres": stuck_cleanup, "redis": stuck_cleanup})
    app = create_app(health_checks=hc)
    async with client_for(app) as c:
        t0 = time.monotonic()
        r = await c.get(READY)
        elapsed = time.monotonic() - t0
    assert r.status_code == 503
    assert r.json()["checks"] == {"postgres": "fail", "redis": "fail"}
    assert r.headers["content-type"] == "application/problem+json"
    assert elapsed < 2.0, elapsed
    await hc.aclose(0.2)


@pytest.mark.req("SR-35")
async def test_next_round_with_a_stuck_probe_fails_at_once_and_starts_no_new_probe() -> (
    None
):
    calls = {"pg": 0}

    async def pg() -> None:
        calls["pg"] += 1
        await stuck_cleanup()

    hc = HealthChecks({"postgres": pg, "redis": ok}, cache_seconds=0.0)
    await hc.run()
    assert calls["pg"] == 1
    for _ in range(5):
        t0 = time.monotonic()
        result = await hc.run()
        assert time.monotonic() - t0 < 0.1  # no waiting on the frozen peer
        assert result["postgres"] == "fail" and result["redis"] == "ok"
    assert calls["pg"] == 1  # still one probe; nothing accumulates
    assert hc.abandoned_count == 1
    await hc.aclose(0.2)


@pytest.mark.req("SR-35")
async def test_a_burst_against_a_frozen_probe_is_bounded_in_time_and_in_probes() -> (
    None
):
    calls = {"pg": 0}

    async def pg() -> None:
        calls["pg"] += 1
        await stuck_cleanup()

    hc = HealthChecks({"postgres": pg, "redis": ok})
    t0 = time.monotonic()
    results = await asyncio.gather(*(hc.run() for _ in range(300)))
    assert time.monotonic() - t0 < 1.0 + 0.5
    assert calls["pg"] == 1
    assert all(r == {"postgres": "fail", "redis": "ok"} for r in results)
    await hc.aclose(0.2)


@pytest.mark.req("AC-PLAT-09")
async def test_recovery_after_the_stuck_probe_finally_unwinds() -> None:
    """Once the abandoned task ends it is reaped and the next round probes again (200 again)."""
    state = {"healthy": False, "calls": 0}

    async def pg() -> None:
        state["calls"] += 1
        if state["healthy"]:
            return
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            await asyncio.shield(asyncio.sleep(0.6))
            raise

    hc = HealthChecks({"postgres": pg, "redis": ok}, cache_seconds=0.0)
    assert (await hc.run())["postgres"] == "fail"
    state["healthy"] = True
    assert (await hc.run())[
        "postgres"
    ] == "fail"  # old probe still unwinding: fails at once
    deadline = time.monotonic() + 2.0
    result: dict[str, Any] = {}
    while time.monotonic() < deadline:
        result = await hc.run()
        if result["postgres"] == "ok":
            break
        await asyncio.sleep(0.05)
    assert result["postgres"] == "ok"
    assert hc.abandoned_count == 0
    assert state["calls"] == 2


@pytest.mark.req("SR-35")
async def test_aclose_returns_within_grace_for_a_probe_that_swallows_cancellation() -> (
    None
):
    stop = asyncio.Event()

    async def stubborn() -> None:
        while not stop.is_set():
            try:
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                await asyncio.sleep(0.05)  # swallow and carry on

    hc = HealthChecks({"postgres": stubborn, "redis": ok})
    await hc.run()
    await asyncio.sleep(
        0.3
    )  # the abandon-time cancel was swallowed; the probe sleeps again
    assert hc.abandoned_count == 1
    t0 = time.monotonic()
    try:
        await asyncio.wait_for(
            hc.aclose(0.3), 3.0
        )  # an unbounded aclose would hit this guard
        elapsed = time.monotonic() - t0
    except TimeoutError:
        elapsed = float("inf")
    finally:
        # let the stubborn task end so the loop closes cleanly, whatever happened above
        stop.set()
        for t in list(hc._abandoned.values()):
            t.cancel()
        await asyncio.sleep(0.2)
    assert elapsed < 0.3 + 0.3, elapsed


@pytest.mark.req("SR-35")
async def test_resources_aclose_is_bounded_when_the_redis_close_hangs(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Graceful shutdown must not wait on a frozen Redis peer (SEC-07 consequence: shutdown)."""
    from aegissoc.core.config import Settings
    from aegissoc.observability.health import CLOSE_GRACE_SECONDS, ReadinessResources
    from redis.asyncio import Redis

    release = asyncio.Event()

    async def hanging_aclose(self: Any, *a: Any, **k: Any) -> None:
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            await release.wait()  # even the unwind of the close is stuck
            raise

    monkeypatch.setattr(Redis, "aclose", hanging_aclose)
    res = ReadinessResources(
        Settings(
            env="ci",
            database_url="postgresql+asyncpg://aegis_app@127.0.0.1:1/x",
            redis_url="redis://127.0.0.1:1/0",
        )
    )
    res.start()
    t0 = time.monotonic()
    try:
        await asyncio.wait_for(res.aclose(), 5.0)
        elapsed = time.monotonic() - t0
    except TimeoutError:
        elapsed = float("inf")
    finally:
        release.set()
        await asyncio.sleep(0.1)
    assert elapsed < 2 * CLOSE_GRACE_SECONDS + 0.5, elapsed


@pytest.mark.req("SR-35")
async def test_cancelling_the_shared_round_abandons_and_cancels_the_running_probes() -> (
    None
):
    """If the round task itself is cancelled (shutdown), the probe it was waiting on is not left
    running and unreferenced: it is cancelled and tracked until it unwinds."""
    seen = {"cancelled": False}

    async def pg() -> None:
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            seen["cancelled"] = True
            await asyncio.shield(asyncio.sleep(0.3))
            raise

    hc = HealthChecks({"postgres": pg, "redis": ok})
    waiter = asyncio.ensure_future(hc.run())
    await asyncio.sleep(0.2)
    inflight = hc._inflight
    assert inflight is not None
    inflight.cancel()
    await asyncio.sleep(0.05)
    assert seen["cancelled"], "the probe was left running after its round was cancelled"
    assert hc.abandoned_count == 1  # tracked (strong reference) while it unwinds
    await asyncio.sleep(0.5)
    assert hc.abandoned_count == 0
    waiter.cancel()
    await asyncio.gather(waiter, return_exceptions=True)


@pytest.mark.req("SR-35")
async def test_a_caller_that_is_cancelled_mid_round_does_not_hurt_the_next_caller() -> (
    None
):
    hc = HealthChecks({"postgres": stuck_cleanup, "redis": ok}, cache_seconds=0.0)
    first = asyncio.ensure_future(hc.run())
    await asyncio.sleep(0.2)
    first.cancel()
    with pytest.raises(asyncio.CancelledError):
        await first
    t0 = time.monotonic()
    result = (
        await hc.run()
    )  # joins the in-flight round (shielded), bounded by its deadline
    assert result["postgres"] == "fail"
    assert time.monotonic() - t0 < CHECK_TIMEOUT_SECONDS + 0.3
    await hc.aclose(0.2)


@pytest.mark.req("SR-18")
async def test_exceptions_of_abandoned_probes_are_consumed_and_never_logged_raw() -> (
    None
):
    """A probe that raises while unwinding after abandonment must not produce asyncio's
    'Task exception was never retrieved' (which would print the message, possibly a DSN)."""
    loop = asyncio.get_running_loop()
    seen: list[dict[str, Any]] = []
    loop.set_exception_handler(lambda _l, ctx: seen.append(ctx))

    async def raises_late() -> None:
        try:
            await asyncio.sleep(60)
        except asyncio.CancelledError:
            await asyncio.shield(asyncio.sleep(0.2))
            raise ConnectionError(
                "postgresql://aegis_app:hunter2@10.9.8.7/db"
            ) from None

    hc = HealthChecks({"postgres": raises_late, "redis": ok})
    await hc.run()
    await asyncio.sleep(0.6)
    gc.collect()
    await asyncio.sleep(0)
    loop.set_exception_handler(None)
    assert not seen, seen
    assert hc.abandoned_count == 0


# --------------------------------------------------------------------------------------------
# SEC-08
# --------------------------------------------------------------------------------------------


def _app() -> Any:
    app = create_app(health_checks=HealthChecks({"postgres": ok, "redis": ok}))

    def route(path: str, status: int, headers: dict[str, str]) -> None:
        @app.get(path)
        async def _r() -> None:
            raise HTTPException(status_code=status, detail="x", headers=headers)

    hostile = {
        "Content-Type": "text/html",
        "content-length": "999",
        "X-Request-ID": "evil-1",
        "CONTENT-TYPE": "text/html",
        "Content-Length ": "5",  # trailing space
        " X-Request-ID": "evil-2",  # leading space
        "\tContent-Type": "text/html",  # leading tab
        "X-Qa-Keep": "kept",
    }
    for status in (204, 205, 304):
        route(f"/qa/bodyless/{status}", status, hostile)
    for status in (100, 101, 102, 199):
        route(f"/qa/interim/{status}", status, {"X-Qa-Keep": "kept"})
    route("/qa/problem403", 403, hostile)
    return app


async def _raw(app: Any, path: str) -> tuple[int, list[tuple[bytes, bytes]], bytes]:
    msgs: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(m: dict[str, Any]) -> None:
        msgs.append(m)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(b"host", b"qa"), (b"x-request-id", b"qa-sec08-req")],
        "client": ("127.0.0.1", 1),
        "server": ("qa", 80),
    }
    await app(scope, receive, send)
    start = next(m for m in msgs if m["type"] == "http.response.start")
    body = b"".join(
        m.get("body", b"") for m in msgs if m["type"] == "http.response.body"
    )
    return start["status"], list(start["headers"]), body


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("status", [204, 205, 304])
async def test_bodyless_branch_emits_no_caller_framing_headers(status: int) -> None:
    code, headers, body = await _raw(_app(), f"/qa/bodyless/{status}")
    assert code == status and body == b""
    names = [k.decode("latin-1") for k, _ in headers]
    lowered = [n.strip().lower() for n in names]
    assert "content-type" not in lowered, headers
    # Starlette itself writes "content-length: 0" for 205 (RFC 9110 allows it); a caller value
    # (999, 5) must never appear.
    assert [v for k, v in headers if k.lower() == b"content-length"] in ([], [b"0"]), (
        headers
    )
    assert lowered.count("x-request-id") == 1
    ids = [v for k, v in headers if k.lower() == b"x-request-id"]
    assert ids == [b"qa-sec08-req"]
    # a header name must be a token: no surrounding whitespace anywhere
    assert all(n == n.strip() and n for n in names), names
    assert (b"x-qa-keep", b"kept") in headers
    assert b"evil" not in b"".join(v for _, v in headers)


@pytest.mark.req("AC-PLAT-10")
async def test_problem_branch_drops_whitespace_padded_owned_names_too() -> None:
    code, headers, body = await _raw(_app(), "/qa/problem403")
    assert code == 403
    names = [k.decode("latin-1") for k, _ in headers]
    assert all(n == n.strip() for n in names), names
    assert [v for k, v in headers if k.lower() == b"content-type"] == [
        b"application/problem+json"
    ]
    cl = [v for k, v in headers if k.lower() == b"content-length"]
    assert cl == [str(len(body)).encode()]
    assert [v for k, v in headers if k.lower() == b"x-request-id"] == [b"qa-sec08-req"]
    assert b"evil" not in b"".join(v for _, v in headers) + body


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("status", [100, 101, 102, 199])
async def test_http_exception_below_200_is_a_500_problem_never_an_interim_status(
    status: int,
) -> None:
    code, headers, body = await _raw(_app(), f"/qa/interim/{status}")
    assert code == 500
    assert [v for k, v in headers if k.lower() == b"content-type"] == [
        b"application/problem+json"
    ]
    assert b'"status":500' in body.replace(b" ", b"")
    assert b"x" != body  # real document, not the HTTPException detail
    assert (
        b"x-qa-keep",
        b"kept",
    ) not in headers  # the caller's headers are not applied
    assert [v for k, v in headers if k.lower() == b"x-request-id"] == [b"qa-sec08-req"]
    assert b"Continue" not in body and b"Switching" not in body


@pytest.mark.req("AC-PLAT-10")
async def test_1xx_over_the_httpx_path_is_also_a_clean_500() -> None:
    async with client_for(_app()) as c:
        r = await c.get("/qa/interim/100", headers={"X-Request-ID": "qa-sec08-b"})
    assert r.status_code == 500
    assert r.json()["request_id"] == "qa-sec08-b"
    assert "100" not in r.json()["detail"]


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("status", [0, 99, 100, 101, 199, 200, 204, 299, 399, 600])
async def test_problem_response_still_refuses_everything_outside_400_599(
    status: int,
) -> None:
    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": [],
        "query_string": b"",
        "state": {"request_id": "qa-x-123456"},
    }
    with pytest.raises(ValueError):
        problem_response(Request(scope), status=status)


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("status", [204, 304, 403])
async def test_padded_names_of_not_owned_headers_are_dropped_too(status: int) -> None:
    """A header name must be a token; a padded name would make the server abort the connection."""
    app = create_app(health_checks=HealthChecks({"postgres": ok, "redis": ok}))

    @app.get("/qa/padded")
    async def _r() -> None:
        raise HTTPException(
            status_code=status,
            detail="x",
            headers={
                "X-Padded ": "a",
                " X-Padded2": "b",
                "X-Padded3\t": "c",
                "X-Fine": "kept",
            },
        )

    code, headers, _ = await _raw(app, "/qa/padded")
    assert code == status
    names = [k.decode("latin-1") for k, _ in headers]
    assert all(n == n.strip() for n in names), names
    assert not any(n.strip().lower().startswith("x-padded") for n in names), names
    assert (b"x-fine", b"kept") in headers


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize(
    "name", [" Content-Type", "Content-Length ", "\tX-Request-ID", "x-request-id\n"]
)
async def test_problem_response_refuses_padded_owned_names(name: str) -> None:
    from starlette.requests import Request

    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "headers": [],
        "query_string": b"",
    }
    with pytest.raises(ValueError):
        problem_response(Request(scope), status=400, headers={name: "x"})
