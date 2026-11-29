"""AC-PLAT-09 / TC-PLAT-07 behaviour of the two routes with fake probes (no Docker)."""

import asyncio
import time

import httpx
import pytest
from aegissoc.main import create_app
from aegissoc.observability.health import HealthChecks
from conftest import (
    LEAK_NEEDLES,
    LEAKY,
    LIVE,
    READY,
    boom,
    checks,
    client_for,
    hang,
    log_lines,
    ok,
    scrub,
    wire_text,
)


@pytest.mark.req("AC-PLAT-09")
async def test_live_exact_body_type_and_no_store(client: httpx.AsyncClient) -> None:
    r = await client.get(LIVE)
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}
    assert r.headers["content-type"] == "application/json"
    assert r.headers["cache-control"] == "no-store"


@pytest.mark.req("AC-PLAT-09")
async def test_live_is_200_even_when_every_dependency_is_down() -> None:
    async with client_for(create_app(health_checks=checks(boom, hang))) as c:
        started = time.monotonic()
        r = await c.get(LIVE)
    assert r.status_code == 200
    assert time.monotonic() - started < 0.3


@pytest.mark.req("AC-PLAT-09")
async def test_ready_200_exact_body_and_request_id(client: httpx.AsyncClient) -> None:
    r = await client.get(READY)
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "checks": {"postgres": "ok", "redis": "ok"}}
    assert r.headers["content-type"] == "application/json"
    assert r.headers["cache-control"] == "no-store"
    assert "x-request-id" in r.headers


@pytest.mark.req("AC-PLAT-09")
@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize(
    ("pg", "rd", "expected"),
    [
        (boom, ok, {"postgres": "fail", "redis": "ok"}),
        (ok, boom, {"postgres": "ok", "redis": "fail"}),
        (boom, boom, {"postgres": "fail", "redis": "fail"}),
        (hang, ok, {"postgres": "fail", "redis": "ok"}),
        (ok, hang, {"postgres": "ok", "redis": "fail"}),
    ],
)
async def test_ready_503_problem_body(pg, rd, expected) -> None:  # type: ignore[no-untyped-def]
    async with client_for(create_app(health_checks=checks(pg, rd))) as c:
        r = await c.get(READY, headers={"X-Request-ID": "qa-request-0001"})
    assert r.status_code == 503
    assert r.headers["content-type"] == "application/problem+json"
    body = r.json()
    assert set(body) == {
        "type",
        "title",
        "status",
        "detail",
        "instance",
        "request_id",
        "checks",
    }
    assert body["checks"] == expected
    assert body["status"] == 503
    assert body["instance"] == READY
    assert body["request_id"] == r.headers["x-request-id"] == "qa-request-0001"
    assert r.headers["cache-control"] == "no-store"
    # Only fixed words in check values
    assert set(body["checks"].values()) <= {"ok", "fail"}


@pytest.mark.req("AC-PLAT-09")
async def test_ready_503_for_a_hanging_probe_within_about_one_second() -> None:
    async with client_for(create_app(health_checks=checks(hang, hang))) as c:
        started = time.monotonic()
        r = await c.get(READY)
        elapsed = time.monotonic() - started
    assert r.status_code == 503
    assert 0.9 <= elapsed < 1.6, elapsed  # 1 s timeout, probes concurrent (not 2 s)


@pytest.mark.req("AC-PLAT-09")
async def test_a_fast_failure_does_not_wait_for_the_timeout() -> None:
    async with client_for(create_app(health_checks=checks(boom, boom))) as c:
        started = time.monotonic()
        r = await c.get(READY)
    assert r.status_code == 503
    assert time.monotonic() - started < 0.3


@pytest.mark.req("AC-PLAT-09")
async def test_concurrent_ready_requests_do_not_serialise() -> None:
    async with client_for(create_app(health_checks=checks(hang, ok))) as c:
        started = time.monotonic()
        rs = await asyncio.gather(*[c.get(READY) for _ in range(40)])
        elapsed = time.monotonic() - started
    assert {r.status_code for r in rs} == {503}
    assert elapsed < 2.0, elapsed


@pytest.mark.req("AC-PLAT-09")
async def test_probe_recovers_without_restart() -> None:
    state = {"down": True}

    async def flaky() -> None:
        if state["down"]:
            raise ConnectionError(LEAKY)

    async with client_for(create_app(health_checks=checks(flaky, ok))) as c:
        assert (await c.get(READY)).status_code == 503
        state["down"] = False
        # Re-validation 1: a failure is reused for the result window (0.5 s), so poll for 200.
        # Same app, no rebuild; with a probe that answers at once recovery must show within 1 s.
        started = time.monotonic()
        while True:
            r = await c.get(READY)
            if r.status_code == 200:
                break
            assert time.monotonic() - started < 1.0, (
                "no recovery within 1 s of the probe healing"
            )
            await asyncio.sleep(0.05)
    assert r.status_code == 200


@pytest.mark.req("AC-PLAT-09")
@pytest.mark.parametrize("path", [READY, LIVE])
@pytest.mark.parametrize("pg", [boom, hang])
async def test_no_hostnames_versions_roles_or_exception_text_anywhere(
    path, pg, logbuf
) -> None:  # type: ignore[no-untyped-def]
    async with client_for(create_app(health_checks=checks(pg, boom))) as c:
        r = await c.get(path, headers={"X-Request-ID": "qa-leak-check-1"})
    blob = scrub(wire_text(r) + logbuf.getvalue())
    for needle in LEAK_NEEDLES:
        if needle in ("ConnectionError",):
            continue  # exception class name is allowed in the LOG only (checked below)
        assert needle not in blob, needle
    assert "ConnectionError" not in wire_text(r)


@pytest.mark.req("AC-PLAT-09")
async def test_log_records_check_name_and_class_but_never_the_message(logbuf) -> None:  # type: ignore[no-untyped-def]
    async with client_for(create_app(health_checks=checks(boom, ok))) as c:
        await c.get(READY, headers={"X-Request-ID": "qa-log-check-01"})
    lines = [x for x in log_lines(logbuf) if x.get("event") == "health.check.failed"]
    assert len(lines) == 1
    line = lines[0]
    assert line["check"] == "postgres"
    assert line["error_class"] == "ConnectionError"
    assert line.get("request_id") == "qa-log-check-01"
    for v in line.values():
        assert "db.internal" not in str(v)
        assert "hunter2" not in str(v)


@pytest.mark.req("AC-PLAT-09")
async def test_timeout_is_logged_as_class_only(logbuf) -> None:  # type: ignore[no-untyped-def]
    async with client_for(create_app(health_checks=checks(hang, ok))) as c:
        await c.get(READY)
    line = next(x for x in log_lines(logbuf) if x.get("event") == "health.check.failed")
    assert line["error_class"] == "TimeoutError"


@pytest.mark.req("AC-PLAT-09")
async def test_exception_with_secret_in_str_and_repr_is_not_logged(logbuf) -> None:  # type: ignore[no-untyped-def]
    class Evil(Exception):
        def __str__(self) -> str:
            return "password=hunter2 host=10.9.8.7"

        __repr__ = __str__

    async def evil() -> None:
        raise Evil()

    async with client_for(create_app(health_checks=checks(evil, ok))) as c:
        r = await c.get(READY)
    assert r.status_code == 503
    assert "hunter2" not in logbuf.getvalue()
    assert "10.9.8.7" not in logbuf.getvalue()


@pytest.mark.req("AC-PLAT-09")
async def test_base_exception_probe_is_not_swallowed_as_a_check_result() -> None:
    """EXPLORATORY: a probe raising a non-Exception BaseException is not converted to 'fail'.

    KeyboardInterrupt/SystemExit must propagate (correct); this records what the caller sees."""

    class Stop(BaseException):
        pass

    async def stop() -> None:
        raise Stop()

    hc = HealthChecks({"postgres": stop, "redis": ok})
    with pytest.raises(Stop):
        await hc.run()


@pytest.mark.req("AC-PLAT-09")
async def test_probe_raising_cancelled_error_internally_propagates() -> None:
    """EXPLORATORY: CancelledError from inside a probe (not from the timeout) is not a 'fail'."""

    async def cancelled() -> None:
        raise asyncio.CancelledError()

    hc = HealthChecks({"postgres": cancelled, "redis": ok})
    with pytest.raises(asyncio.CancelledError):
        await hc.run()


@pytest.mark.req("AC-PLAT-09")
async def test_check_result_order_and_names_are_fixed() -> None:
    hc = HealthChecks({"postgres": ok, "redis": ok})
    assert list(await hc.run()) == ["postgres", "redis"]


@pytest.mark.req("AC-PLAT-09")
@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
@pytest.mark.parametrize("path", [LIVE, READY])
async def test_other_methods_are_405_problem_with_allow(client, method, path) -> None:  # type: ignore[no-untyped-def]
    r = await client.request(method, path)
    assert r.status_code == 405
    assert r.headers["content-type"] == "application/problem+json"
    assert "GET" in r.headers["allow"]
    assert r.json()["request_id"] == r.headers["x-request-id"]


@pytest.mark.req("AC-PLAT-09")
async def test_health_routes_are_anonymous_and_ignore_credentials(client) -> None:  # type: ignore[no-untyped-def]
    r = await client.get(
        READY,
        headers={"Authorization": "Bearer junk", "Cookie": "__Host-aegis_session=zzz"},
    )
    assert r.status_code == 200
    assert "set-cookie" not in r.headers
    assert "zzz" not in wire_text(r)


@pytest.mark.req("AC-PLAT-09")
async def test_query_string_and_trailing_slash_are_inert(client) -> None:  # type: ignore[no-untyped-def]
    r = await client.get(READY + "?verbose=1&host=evil")
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "checks": {"postgres": "ok", "redis": "ok"}}
    r2 = await client.get(READY + "/", follow_redirects=False)
    assert r2.status_code in (307, 404)


@pytest.mark.req("AC-PLAT-09")
async def test_head_request_is_not_a_200_oracle(client) -> None:  # type: ignore[no-untyped-def]
    r = await client.head(READY)
    assert r.status_code == 405  # FastAPI does not add HEAD to GET routes
