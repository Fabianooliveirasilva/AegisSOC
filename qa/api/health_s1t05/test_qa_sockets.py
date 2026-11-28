"""Hanging, resetting and slow dependencies, simulated with local TCP listeners (no Docker).

The real clients (asyncpg via SQLAlchemy, redis-py) are used, so these cover the genuine
timeout behaviour of the probes against: a listener that accepts and never answers (what
`docker pause` looks like), one that resets at once, a refused port, a garbage speaker and a
trickle (one byte every 0.4 s, which defeats a per-recv timeout but not an overall one).
"""

import asyncio
import contextlib
import time
from collections.abc import AsyncIterator, Awaitable, Callable

import pytest
from aegissoc.core.config import Settings
from aegissoc.main import create_app
from conftest import READY, client_for, scrub, wire_text

Handler = Callable[[asyncio.StreamReader, asyncio.StreamWriter], Awaitable[None]]


async def _blackhole(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    await asyncio.sleep(60)


async def _reset(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    w.transport.abort()


async def _garbage(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    w.write(b"HTTP/1.1 400 Bad Request\r\n\r\nnot a database 10.9.8.7\r\n")
    await w.drain()
    await asyncio.sleep(60)


async def _trickle(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
    # The client hanging up is the expected end. Left unhandled, asyncio logs this fake server's
    # own traceback, which since S1-T09 reaches the captured log (stdlib records are routed).
    with contextlib.suppress(ConnectionError):
        for _ in range(100):
            w.write(b"-")
            await w.drain()
            await asyncio.sleep(0.4)


@contextlib.asynccontextmanager
async def listener(handler: Handler) -> AsyncIterator[int]:
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    try:
        yield port
    finally:
        server.close()
        with contextlib.suppress(Exception):
            await asyncio.wait_for(server.wait_closed(), 1)


def _settings(pg_port: int, redis_port: int) -> Settings:
    return Settings(
        env="ci",
        database_url=f"postgresql+asyncpg://aegis_app@127.0.0.1:{pg_port}/aegissoc",
        redis_url=f"redis://127.0.0.1:{redis_port}/0",
    )


async def _free_port() -> int:
    s = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
    p = s.sockets[0].getsockname()[1]
    s.close()
    await s.wait_closed()
    return p


@pytest.mark.req("AC-PLAT-09")
@pytest.mark.parametrize("behaviour", [_blackhole, _reset, _garbage, _trickle])
@pytest.mark.parametrize("target", ["postgres", "redis", "both"])
async def test_misbehaving_dependency_gives_503_within_budget_and_leaks_nothing(
    behaviour: Handler, target: str, logbuf
) -> None:  # type: ignore[no-untyped-def]
    dead = await _free_port()
    async with listener(behaviour) as bad:
        pg = bad if target in ("postgres", "both") else dead
        rd = bad if target in ("redis", "both") else dead
        async with client_for(create_app(_settings(pg, rd))) as c:
            started = time.monotonic()
            r = await c.get(READY, headers={"X-Request-ID": "qa-socket-0001"})
            elapsed = time.monotonic() - started
    assert r.status_code == 503
    assert elapsed < 2.0, f"{behaviour.__name__}/{target}: {elapsed:.2f}s"
    body = r.json()
    assert body["request_id"] == "qa-socket-0001"
    assert set(body["checks"].values()) == {"fail"}
    blob = scrub(wire_text(r) + logbuf.getvalue())
    for needle in (
        str(bad),
        str(dead),
        "127.0.0.1",
        "10.9.8.7",
        "aegis_app",
        "asyncpg",
        "Traceback",
        "not a database",
    ):
        assert needle not in blob, needle


@pytest.mark.req("AC-PLAT-09")
async def test_only_the_failing_dependency_is_marked_fail() -> None:
    async with (
        listener(_blackhole) as bad,
        listener(_blackhole) as other,
        client_for(create_app(_settings(bad, other))) as c,
    ):
        r = await c.get(READY)
    assert r.json()["checks"] == {"postgres": "fail", "redis": "fail"}


@pytest.mark.req("AC-PLAT-09")
async def test_repeated_hanging_probes_close_every_client_socket() -> None:
    opened = closed = 0

    async def silent(r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        nonlocal opened, closed
        opened += 1
        try:
            while await r.read(
                65536
            ):  # returns b"" at EOF, i.e. when the client closed
                pass
        finally:
            closed += 1

    async with listener(silent) as bad:
        app = create_app(_settings(bad, bad))
        async with app.router.lifespan_context(app), client_for(app) as c:
            for _ in range(6):
                assert (await c.get(READY)).status_code == 503
                # Re-validation 1: results are reused for 0.5 s, so wait past the window to force
                # a fresh round each time (otherwise most calls never open a connection).
                await asyncio.sleep(0.6)
            await asyncio.sleep(0.5)
            leaked = opened - closed
    assert opened >= 12  # one connection per round per dependency (NullPool, no reuse)
    assert leaked == 0, (opened, closed)


@pytest.mark.req("AC-PLAT-09")
async def test_hung_probe_cancellation_does_not_leave_the_request_hanging_under_load() -> (
    None
):
    async with listener(_blackhole) as bad:
        app = create_app(_settings(bad, bad))
        async with app.router.lifespan_context(app), client_for(app) as c:
            started = time.monotonic()
            rs = await asyncio.gather(*[c.get(READY) for _ in range(25)])
            elapsed = time.monotonic() - started
    assert {r.status_code for r in rs} == {503}
    assert elapsed < 2.5, elapsed
