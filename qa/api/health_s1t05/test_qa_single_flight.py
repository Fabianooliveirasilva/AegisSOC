"""S1-T05-SEC-01 fix: single-flight and the 0.5 s result window of HealthChecks (SR-35, AC-PLAT-09).

Offline: fake probes and a fake clock; no Docker. The reuse window must never push the AC-PLAT-09
budgets (503 within 2 s, 200 within 5 s) past their limits, so the tests also bound its size.
"""

import asyncio
import time

import pytest
from aegissoc.main import create_app
from aegissoc.observability.health import (
    CHECK_TIMEOUT_SECONDS,
    RESULT_CACHE_SECONDS,
    HealthChecks,
)
from conftest import READY, client_for


class Counter:
    def __init__(self, delay: float = 0.0, fail: bool = False) -> None:
        self.calls = 0
        self.running = 0
        self.max_running = 0
        self.delay = delay
        self.fail = fail

    async def __call__(self) -> None:
        self.calls += 1
        self.running += 1
        self.max_running = max(self.max_running, self.running)
        try:
            await asyncio.sleep(self.delay)
            if self.fail:
                raise ConnectionError("db.internal.example 10.9.8.7")
        finally:
            self.running -= 1


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


@pytest.mark.req("SR-35")
@pytest.mark.req("AC-PLAT-09")
def test_window_and_timeout_fit_inside_the_ac_budgets() -> None:
    # worst case 503: outage just after a cached ok -> window + timeout; worst case 200: same.
    assert RESULT_CACHE_SECONDS + CHECK_TIMEOUT_SECONDS < 2.0
    assert RESULT_CACHE_SECONDS > 0


@pytest.mark.req("SR-35")
async def test_concurrent_callers_share_one_probe_round() -> None:
    pg, rd = Counter(delay=0.2), Counter(delay=0.2)
    hc = HealthChecks({"postgres": pg, "redis": rd})
    results = await asyncio.gather(*(hc.run() for _ in range(500)))
    assert all(r == {"postgres": "ok", "redis": "ok"} for r in results)
    assert (pg.calls, rd.calls) == (1, 1)
    assert pg.max_running == 1


@pytest.mark.req("SR-35")
async def test_result_is_reused_inside_the_window_and_refreshed_after_it() -> None:
    clock, pg = Clock(), Counter()
    hc = HealthChecks({"postgres": pg}, clock=clock)
    await hc.run()
    clock.t += RESULT_CACHE_SECONDS - 0.01
    await hc.run()
    assert pg.calls == 1
    clock.t += 0.02  # now 0.01 past the window
    await hc.run()
    assert pg.calls == 2


@pytest.mark.req("SR-35")
@pytest.mark.req("AC-PLAT-09")
async def test_failure_is_cached_for_the_window_only() -> None:
    clock, pg = Clock(), Counter(fail=True)
    hc = HealthChecks({"postgres": pg}, clock=clock)
    assert await hc.run() == {"postgres": "fail"}
    clock.t += RESULT_CACHE_SECONDS - 0.01
    assert await hc.run() == {"postgres": "fail"}
    assert pg.calls == 1
    pg.fail = False
    clock.t += 0.02
    assert await hc.run() == {
        "postgres": "ok"
    }  # recovery visible right after the window
    assert pg.calls == 2


@pytest.mark.req("SR-35")
@pytest.mark.req("AC-PLAT-09")
async def test_success_cached_then_outage_is_seen_after_window_plus_timeout() -> None:
    clock, pg = Clock(), Counter()
    hc = HealthChecks({"postgres": pg}, clock=clock)
    assert await hc.run() == {"postgres": "ok"}
    pg.fail = True
    clock.t += RESULT_CACHE_SECONDS - 0.01
    assert await hc.run() == {
        "postgres": "ok"
    }  # still the reused result: bounded by the window
    clock.t += 0.02
    assert await hc.run() == {"postgres": "fail"}


@pytest.mark.req("SR-35")
async def test_window_is_measured_from_the_end_of_the_round_not_the_start() -> None:
    """A slow round must not leave an already-expired result behind for the next caller."""
    clock = Clock()

    async def slow() -> None:
        clock.t += 0.9  # simulates a 0.9 s probe on the fake clock
        await asyncio.sleep(0)

    hc = HealthChecks({"postgres": slow}, clock=clock)
    await hc.run()
    calls_before = clock.t
    await hc.run()
    assert clock.t == calls_before  # second call reused the result: no new probe ran


@pytest.mark.req("SR-35")
@pytest.mark.req("AC-PLAT-09")
async def test_hanging_probe_is_cut_at_the_timeout_and_callers_do_not_pile_up() -> None:
    async def hang() -> None:
        await asyncio.sleep(60)

    hc = HealthChecks({"postgres": hang}, timeout=0.2)
    started = time.monotonic()
    results = await asyncio.gather(*(hc.run() for _ in range(300)))
    assert time.monotonic() - started < 1.0
    assert all(r == {"postgres": "fail"} for r in results)


@pytest.mark.req("SR-35")
async def test_a_caller_that_gives_up_does_not_cancel_the_shared_round() -> None:
    pg = Counter(delay=0.3)
    hc = HealthChecks({"postgres": pg})
    first = asyncio.ensure_future(hc.run())
    second = asyncio.ensure_future(hc.run())
    await asyncio.sleep(0.05)
    first.cancel()
    assert await second == {"postgres": "ok"}
    assert pg.calls == 1


@pytest.mark.req("SR-35")
async def test_cancelling_every_caller_does_not_wedge_later_calls() -> None:
    pg = Counter(delay=0.2)
    hc = HealthChecks({"postgres": pg})
    t = asyncio.ensure_future(hc.run())
    await asyncio.sleep(0.05)
    t.cancel()
    await asyncio.sleep(0.3)  # the shielded round finishes on its own
    assert await asyncio.wait_for(hc.run(), 2.0) == {"postgres": "ok"}


@pytest.mark.req("SR-35")
async def test_results_returned_to_callers_are_copies() -> None:
    hc = HealthChecks({"postgres": Counter()})
    a = await hc.run()
    a["postgres"] = "fail"  # type: ignore[assignment]
    assert await hc.run() == {"postgres": "ok"}


@pytest.mark.req("SR-35")
async def test_a_failing_probe_under_a_burst_is_probed_once() -> None:
    pg = Counter(fail=True)
    hc = HealthChecks({"postgres": pg})
    rs = await asyncio.gather(*(hc.run() for _ in range(50)))
    assert all(r == {"postgres": "fail"} for r in rs)
    assert pg.calls == 1


@pytest.mark.req("SR-35")
@pytest.mark.req("AC-PLAT-09")
async def test_http_burst_through_the_app_runs_one_probe_per_dependency() -> None:
    pg, rd = Counter(delay=0.1), Counter(delay=0.1)
    app = create_app(health_checks=HealthChecks({"postgres": pg, "redis": rd}))
    async with client_for(app) as c:
        rs = await asyncio.gather(*(c.get(READY) for _ in range(300)))
    assert {r.status_code for r in rs} == {200}
    assert (pg.calls, rd.calls) == (1, 1)


@pytest.mark.req("SR-35")
async def test_mixed_state_one_dependency_failing_is_reported_per_name() -> None:
    hc = HealthChecks({"postgres": Counter(), "redis": Counter(fail=True)})
    assert await hc.run() == {"postgres": "ok", "redis": "fail"}


@pytest.mark.req("SR-35")
async def test_zero_window_means_no_reuse() -> None:
    pg = Counter()
    hc = HealthChecks({"postgres": pg}, cache_seconds=0.0)
    await hc.run()
    await hc.run()
    assert pg.calls == 2


@pytest.mark.req("SR-35")
async def test_results_served_from_the_reuse_window_are_copies_too() -> None:
    """Mutation S08 (re-validation 1): the cache-hit path must also return a copy."""
    hc = HealthChecks({"postgres": Counter()})
    await hc.run()
    hit = await hc.run()  # served from the window
    hit["postgres"] = "fail"  # type: ignore[assignment]
    assert await hc.run() == {"postgres": "ok"}
