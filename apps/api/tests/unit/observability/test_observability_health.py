"""Health endpoints and readiness probes (S1-T05, AC-PLAT-09, TC-PLAT-07 unit part)."""

import asyncio
import time

import httpx
import pytest

from aegissoc.core.config import Settings
from aegissoc.main import create_app
from aegissoc.observability.health import (
    CHECK_TIMEOUT_SECONDS,
    RESULT_CACHE_SECONDS,
    CheckFn,
    HealthChecks,
    ReadinessResources,
)

LEAKY = "connection to db.internal.example:5432 failed (PostgreSQL 17.2, user aegis_app)"


async def _ok() -> None:
    return None


async def _boom() -> None:
    raise ConnectionError(LEAKY)


async def _hang() -> None:
    await asyncio.sleep(30)


def _assert_unavailable_problem(response: httpx.Response, checks: dict[str, str]) -> None:
    assert response.status_code == 503
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["type"] == "https://aegissoc.local/problems/unavailable"
    assert body["status"] == 503
    assert body["instance"] == "/api/v1/health/ready"
    assert body["checks"] == checks
    assert body["request_id"] == response.headers["x-request-id"]
    assert set(body) == {"type", "title", "status", "detail", "instance", "request_id", "checks"}


def _client(checks: HealthChecks) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=create_app(health_checks=checks))
    return httpx.AsyncClient(transport=transport, base_url="http://test")


@pytest.mark.req("AC-PLAT-09")
def test_probe_timeout_is_one_second() -> None:
    assert CHECK_TIMEOUT_SECONDS == 1.0


@pytest.mark.req("AC-PLAT-09")
async def test_live_is_200_and_touches_no_dependency() -> None:
    async with _client(HealthChecks({"postgres": _boom, "redis": _hang})) as client:
        response = await client.get("/api/v1/health/live")
    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.req("AC-PLAT-09")
async def test_ready_is_200_with_exact_body_when_all_checks_pass() -> None:
    async with _client(HealthChecks({"postgres": _ok, "redis": _ok})) as client:
        response = await client.get("/api/v1/health/ready")
    assert response.status_code == 200
    assert response.json() == {"status": "ok", "checks": {"postgres": "ok", "redis": "ok"}}
    assert response.headers["cache-control"] == "no-store"


@pytest.mark.req("AC-PLAT-09")
@pytest.mark.parametrize(
    ("postgres", "redis", "expected"),
    [
        (_boom, _ok, {"postgres": "fail", "redis": "ok"}),
        (_ok, _boom, {"postgres": "ok", "redis": "fail"}),
    ],
)
async def test_ready_is_503_when_one_check_raises(
    postgres: object, redis: object, expected: dict[str, str]
) -> None:
    checks = HealthChecks({"postgres": postgres, "redis": redis})  # type: ignore[dict-item]
    async with _client(checks) as client:
        response = await client.get("/api/v1/health/ready")
    _assert_unavailable_problem(response, expected)


@pytest.mark.req("AC-PLAT-09")
async def test_ready_is_503_when_both_fail() -> None:
    async with _client(HealthChecks({"postgres": _boom, "redis": _boom})) as client:
        response = await client.get("/api/v1/health/ready")
    _assert_unavailable_problem(response, {"postgres": "fail", "redis": "fail"})


@pytest.mark.req("AC-PLAT-09")
async def test_a_hanging_check_fails_at_the_timeout_and_does_not_block_the_other() -> None:
    checks = HealthChecks({"postgres": _hang, "redis": _ok}, timeout=0.1)
    started = time.monotonic()
    results = await checks.run()
    elapsed = time.monotonic() - started
    assert results == {"postgres": "fail", "redis": "ok"}
    assert 0.09 <= elapsed < 1.0


@pytest.mark.req("AC-PLAT-09")
async def test_checks_run_concurrently() -> None:
    async def slow() -> None:
        await asyncio.sleep(0.3)

    started = time.monotonic()
    results = await HealthChecks({"postgres": slow, "redis": slow}).run()
    assert results == {"postgres": "ok", "redis": "ok"}
    assert time.monotonic() - started < 0.55


@pytest.mark.req("AC-PLAT-09")
async def test_ready_body_and_headers_leak_nothing(capfd: pytest.CaptureFixture[str]) -> None:
    async with _client(HealthChecks({"postgres": _boom, "redis": _boom})) as client:
        response = await client.get("/api/v1/health/ready")
    wire = response.text + str(dict(response.headers))
    for needle in ("db.internal", "example", "5432", "PostgreSQL", "17.2", "aegis_app", "Error"):
        assert needle not in wire
    # The log records the check name and the exception class, never the message.
    logged = capfd.readouterr()
    for stream in (logged.out, logged.err):
        assert "db.internal" not in stream
        assert "5432" not in stream


@pytest.mark.req("AC-PLAT-09")
async def test_unexpected_methods_and_paths_are_not_served() -> None:
    async with _client(HealthChecks({"postgres": _ok, "redis": _ok})) as client:
        assert (await client.post("/api/v1/health/ready")).status_code == 405
        assert (await client.get("/health/ready")).status_code == 404


@pytest.mark.req("AC-PLAT-09")
async def test_default_app_wires_probes_from_settings_and_reports_503_when_unreachable() -> None:
    settings = Settings(
        env="ci",
        database_url="postgresql+asyncpg://aegis_app@127.0.0.1:1/aegissoc",
        redis_url="redis://127.0.0.1:1/0",
    )
    app = create_app(settings)
    transport = httpx.ASGITransport(app=app)
    started = time.monotonic()
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=transport, base_url="http://test") as client,
    ):
        response = await client.get("/api/v1/health/ready")
    assert time.monotonic() - started < 2.0
    _assert_unavailable_problem(response, {"postgres": "fail", "redis": "fail"})
    assert "127.0.0.1" not in response.text


@pytest.mark.req("AC-PLAT-09")
async def test_resources_build_without_connecting_and_close_cleanly() -> None:
    resources = ReadinessResources(Settings(env="ci"))
    await resources.aclose()


@pytest.mark.req("AC-PLAT-09")
def test_create_app_without_settings_reads_no_configuration_until_started() -> None:
    # Must not raise even though no secret file is configured in this environment.
    assert create_app() is not None


@pytest.mark.req("AC-PLAT-09")
async def test_startup_fails_on_a_bad_configuration_and_probe_reports_fail(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AEGIS_ENV", raising=False)
    monkeypatch.delenv("AEGIS_DATABASE_PASSWORD_FILE", raising=False)
    app = create_app()
    with pytest.raises(ValueError, match="AEGIS_DATABASE_PASSWORD_FILE"):
        async with app.router.lifespan_context(app):
            pass
    # Without a lifespan the first probe reports "fail" instead of raising.
    results = await ReadinessResources().checks().run()
    assert results == {"postgres": "fail", "redis": "fail"}


@pytest.mark.req("AC-PLAT-10")
async def test_a_valid_client_request_id_is_echoed_in_the_503_problem() -> None:
    rid = "abcdef12-3456-7890"
    async with _client(HealthChecks({"postgres": _boom, "redis": _ok})) as client:
        response = await client.get("/api/v1/health/ready", headers={"X-Request-ID": rid})
    assert response.headers["x-request-id"] == rid
    assert response.json()["request_id"] == rid


@pytest.mark.req("AC-PLAT-10")
async def test_the_wired_app_returns_problem_json_for_404_405_and_a_200_keeps_the_header() -> None:
    async with _client(HealthChecks({"postgres": _ok, "redis": _ok})) as client:
        missing = await client.get("/nope")
        wrong = await client.post("/api/v1/health/ready")
        fine = await client.get("/api/v1/health/live")
    for response, status in ((missing, 404), (wrong, 405)):
        assert response.status_code == status
        assert response.headers["content-type"] == "application/problem+json"
        assert response.json()["request_id"] == response.headers["x-request-id"]
    assert fine.headers["x-request-id"]


# --- single-flight and result window (S1-T05-SEC-01, SR-35, T-14) -------------------------


class FakeClock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def _counting(
    calls: dict[str, int], name: str, *, fail: bool = False, delay: float = 0.0
) -> CheckFn:
    async def check() -> None:
        calls[name] = calls.get(name, 0) + 1
        if delay:
            await asyncio.sleep(delay)
        if fail:
            raise ConnectionError(LEAKY)

    return check


@pytest.mark.req("SR-35")
async def test_many_concurrent_runs_share_one_round_of_probes() -> None:
    calls: dict[str, int] = {}
    checks = HealthChecks(
        {"postgres": _counting(calls, "postgres", delay=0.05), "redis": _counting(calls, "redis")}
    )
    results = await asyncio.gather(*(checks.run() for _ in range(200)))
    assert calls == {"postgres": 1, "redis": 1}
    assert all(r == {"postgres": "ok", "redis": "ok"} for r in results)


@pytest.mark.req("SR-35")
async def test_a_result_is_reused_inside_the_window_and_refreshed_after_it() -> None:
    calls: dict[str, int] = {}
    clock = FakeClock()
    checks = HealthChecks({"postgres": _counting(calls, "p")}, cache_seconds=0.5, clock=clock)
    await checks.run()
    clock.now += 0.49
    await checks.run()
    assert calls == {"p": 1}
    clock.now += 0.02  # 0.51 s after the round finished
    await checks.run()
    assert calls == {"p": 2}


@pytest.mark.req("SR-35")
async def test_a_failure_is_cached_for_the_window_only() -> None:
    state = {"down": True}
    clock = FakeClock()

    async def flaky() -> None:
        if state["down"]:
            raise ConnectionError(LEAKY)

    checks = HealthChecks({"postgres": flaky}, cache_seconds=0.5, clock=clock)
    assert await checks.run() == {"postgres": "fail"}
    state["down"] = False
    clock.now += 0.4
    assert await checks.run() == {"postgres": "fail"}  # still inside the window
    clock.now += 0.2
    assert await checks.run() == {"postgres": "ok"}


@pytest.mark.req("SR-35")
async def test_a_cancelled_waiter_does_not_cancel_the_shared_round() -> None:
    calls: dict[str, int] = {}
    checks = HealthChecks({"postgres": _counting(calls, "p", delay=0.1)})
    first = asyncio.ensure_future(checks.run())
    second = asyncio.ensure_future(checks.run())
    await asyncio.sleep(0.02)
    first.cancel()
    assert await second == {"postgres": "ok"}
    assert calls == {"p": 1}


@pytest.mark.req("AC-PLAT-09")
async def test_worst_case_503_is_measured_inside_the_two_second_budget() -> None:
    """Real time, default window and timeout, dependency stuck in cleanup right after a cached ok.

    The window is waited out for real (0.5 s), then the round must fail at the 1.0 s limit
    although the probe ignores cancellation: measured from the outage to the "fail" answer.
    """
    release = asyncio.Event()
    state = {"stuck": False}

    async def dependency() -> None:
        if not state["stuck"]:
            return
        while not release.is_set():
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                await asyncio.sleep(0.01)  # cleanup that never lets go

    checks = HealthChecks({"postgres": dependency})
    try:
        assert await checks.run() == {"postgres": "ok"}
        state["stuck"] = True
        started = time.monotonic()
        while (await checks.run())["postgres"] == "ok":
            await asyncio.sleep(0.01)
        elapsed = time.monotonic() - started
        assert elapsed < 2.0
        assert elapsed <= RESULT_CACHE_SECONDS + CHECK_TIMEOUT_SECONDS + 0.3
    finally:
        release.set()
        await checks.aclose()


@pytest.mark.req("AC-PLAT-09")
async def test_outage_is_seen_within_window_plus_timeout_in_real_time() -> None:
    state = {"mode": "ok"}

    async def dependency() -> None:
        if state["mode"] == "hang":
            await asyncio.sleep(30)

    window, timeout = 0.2, 0.3
    checks = HealthChecks({"postgres": dependency}, timeout=timeout, cache_seconds=window)
    assert await checks.run() == {"postgres": "ok"}
    state["mode"] = "hang"  # outage right after a cached "ok"
    started = time.monotonic()
    while (await checks.run())["postgres"] == "ok":
        await asyncio.sleep(0.01)
    assert time.monotonic() - started <= window + timeout + 0.15


@pytest.mark.req("SR-35")
def test_redis_probe_pool_is_capped() -> None:
    from aegissoc.observability.health import REDIS_MAX_CONNECTIONS

    resources = ReadinessResources(Settings(env="ci"))
    pool = resources.start().redis.connection_pool
    assert REDIS_MAX_CONNECTIONS <= 2
    assert pool.max_connections == REDIS_MAX_CONNECTIONS


@pytest.mark.req("SR-35")
async def test_a_burst_of_ready_requests_runs_the_probes_once() -> None:
    calls: dict[str, int] = {}
    checks = HealthChecks(
        {"postgres": _counting(calls, "p", delay=0.05), "redis": _counting(calls, "r")}
    )
    async with _client(checks) as client:
        responses = await asyncio.gather(*(client.get("/api/v1/health/ready") for _ in range(100)))
    assert {r.status_code for r in responses} == {200}
    assert calls == {"p": 1, "r": 1}


# --- hard wall-clock bound (S1-T05-SEC-07) ------------------------------------------------


def _stubborn(release: asyncio.Event, calls: dict[str, int], name: str = "p") -> CheckFn:
    """A probe whose cleanup ignores cancellation until ``release`` is set."""

    async def check() -> None:
        calls[name] = calls.get(name, 0) + 1
        while not release.is_set():
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                await asyncio.sleep(0.01)

    return check


@pytest.mark.req("AC-PLAT-09")
async def test_a_probe_that_ignores_cancellation_fails_within_timeout_plus_epsilon() -> None:
    release = asyncio.Event()
    calls: dict[str, int] = {}
    checks = HealthChecks({"postgres": _stubborn(release, calls), "redis": _ok}, timeout=0.2)
    try:
        started = time.monotonic()
        results = await checks.run()
        elapsed = time.monotonic() - started
        assert results == {"postgres": "fail", "redis": "ok"}
        assert 0.19 <= elapsed < 0.2 + 0.15
        assert checks.abandoned_count == 1
    finally:
        release.set()
        await checks.aclose()


@pytest.mark.req("SR-35")
async def test_at_most_one_abandoned_probe_per_check_and_the_next_round_fails_at_once() -> None:
    release = asyncio.Event()
    calls: dict[str, int] = {}
    clock = FakeClock()
    checks = HealthChecks(
        {"postgres": _stubborn(release, calls), "redis": _counting(calls, "r")},
        timeout=0.1,
        cache_seconds=0.5,
        clock=clock,
    )
    try:
        assert await checks.run() == {"postgres": "fail", "redis": "ok"}
        for _ in range(3):
            clock.now += 1.0  # window over: a new round
            started = time.monotonic()
            assert await checks.run() == {"postgres": "fail", "redis": "ok"}
            assert time.monotonic() - started < 0.05  # immediate, no new wait
        assert calls["p"] == 1  # no second probe while the first is stuck
        assert calls["r"] == 4  # the healthy check keeps being probed
        assert checks.abandoned_count == 1
        # Once the stuck probe unwinds, the check is probed again.
        release.set()
        await asyncio.sleep(0.05)
        assert checks.abandoned_count == 0
        clock.now += 1.0
        assert await checks.run() == {"postgres": "ok", "redis": "ok"}
        assert calls["p"] == 2
    finally:
        release.set()
        await checks.aclose()


@pytest.mark.req("SR-35")
async def test_abandoned_probe_exceptions_are_consumed(
    recwarn: pytest.WarningsRecorder, capfd: pytest.CaptureFixture[str]
) -> None:
    import gc

    release = asyncio.Event()

    async def explodes_late() -> None:
        while not release.is_set():
            try:
                await asyncio.sleep(30)
            except asyncio.CancelledError:
                await asyncio.sleep(0.01)
        raise ConnectionError(LEAKY)

    loop = asyncio.get_running_loop()
    seen: list[dict[str, object]] = []
    loop.set_exception_handler(lambda _loop, context: seen.append(context))
    try:
        checks = HealthChecks({"postgres": explodes_late}, timeout=0.05)
        assert await checks.run() == {"postgres": "fail"}
        release.set()
        await asyncio.sleep(0.1)
        gc.collect()
        await asyncio.sleep(0)
        assert checks.abandoned_count == 0
        assert seen == []
        assert not [w for w in recwarn.list if "never retrieved" in str(w.message)]
    finally:
        loop.set_exception_handler(None)
    captured = capfd.readouterr()
    assert "db.internal" not in captured.out + captured.err


@pytest.mark.req("AC-PLAT-09")
async def test_aclose_is_bounded_with_a_stuck_probe() -> None:
    release = asyncio.Event()
    calls: dict[str, int] = {}
    checks = HealthChecks({"postgres": _stubborn(release, calls)}, timeout=0.05)
    try:
        assert await checks.run() == {"postgres": "fail"}
        started = time.monotonic()
        await checks.aclose(grace=0.2)
        assert time.monotonic() - started < 0.2 + 0.15
    finally:
        release.set()
        await asyncio.sleep(0.05)


@pytest.mark.req("AC-PLAT-09")
async def test_resources_aclose_is_bounded_with_a_stuck_probe() -> None:
    release = asyncio.Event()
    resources = ReadinessResources(Settings(env="ci"))
    checks = resources.checks()
    calls: dict[str, int] = {}
    # Swap in a stuck probe for postgres, keep the real resource lifecycle.
    checks._checks["postgres"] = _stubborn(release, calls)
    checks._timeout = 0.05
    try:
        results = await checks.run()
        assert results["postgres"] == "fail"
        started = time.monotonic()
        await resources.aclose()
        assert time.monotonic() - started < 1.5
    finally:
        release.set()
        await asyncio.sleep(0.05)


@pytest.mark.req("SR-35")
async def test_a_cancelled_round_does_not_leave_a_running_probe_unreferenced() -> None:
    release = asyncio.Event()
    calls: dict[str, int] = {}
    checks = HealthChecks({"postgres": _stubborn(release, calls)}, timeout=5)
    round_ = asyncio.ensure_future(checks._run_one("postgres", checks._checks["postgres"]))
    await asyncio.sleep(0.02)
    round_.cancel()
    with pytest.raises(asyncio.CancelledError):
        await round_
    assert checks.abandoned_count == 1
    release.set()
    await asyncio.sleep(0.05)
    assert checks.abandoned_count == 0
