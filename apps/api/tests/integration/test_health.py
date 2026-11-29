"""TC-PLAT-07 / AC-PLAT-09 against the disposable test stack (compose project aegissoc-test).

Redis is really stopped and restarted. Postgres is *paused* (``docker pause``, SIGSTOP) and
unpaused, not stopped: the test overlay keeps PGDATA on a tmpfs-driver volume, which is
unmounted (data lost) when the container stops, and other tests share this database. A paused
server accepts TCP connections but never answers, which is the hard case for a probe (a
refused connection fails fast anyway; that path is covered separately).

Containers are found by the compose project label (``AEGIS_TEST_PROJECT``, default
``aegissoc-test``) and must match the Postgres host the cycle exported; no other project is
ever addressed. Every outage is undone in a ``finally``/fixture teardown and the
container is waited on until healthy, so later tests see a working stack. Redis details are
derived from the container (the cycle exports only the Postgres variables); the password is
read from the sibling secret file of the Postgres app password and never printed.

Frozen-peer tests (S1-T05-SEC-07) put a small TCP proxy between the app and the disposable
Postgres. The proxy only ever connects to the Postgres container verified by ``Stack`` and
listens on 127.0.0.1. It forwards bytes until a chosen protocol moment and then goes silent
without closing, like a frozen server: after authentication, after the query was sent, or
after the answer was delivered. ``/ready`` must answer 503 within 2 s, never wait for the
peer, and leave no backend connection behind.
"""

import asyncio
import contextlib
import json
import os
import subprocess
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import httpx
import pytest
from pgtools import PgEnv

from aegissoc.core.config import Settings
from aegissoc.main import create_app

# Compose project of the stack under test. The cycle brings up `aegissoc-test`; another
# disposable stack can be named with AEGIS_TEST_PROJECT. Whatever the name, the Postgres
# container found must be the one at AEGIS_TEST_PG_HOST (checked in `Stack`), so a run can never
# pause or stop containers of a stack other than the one it was pointed at.
PROJECT = os.environ.get("AEGIS_TEST_PROJECT", "aegissoc-test")
DOWN_BUDGET_S = 2.0  # AC-PLAT-09: 503 within 2 s of the dependency becoming unavailable
UP_BUDGET_S = 5.0  # AC-PLAT-09: 200 within 5 s of recovery
HEALTHY_WAIT_S = 60.0


def _docker(*args: str) -> str:
    result = subprocess.run(  # noqa: S603  fixed argv, no shell
        ["docker", *args],  # noqa: S607
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if result.returncode != 0:
        pytest.fail(f"docker {args[0]} failed (exit {result.returncode})", pytrace=False)
    return result.stdout.strip()


def _container(service: str) -> str:
    ids = _docker(
        "ps",
        "-aq",
        "--filter",
        f"label=com.docker.compose.project={PROJECT}",
        "--filter",
        f"label=com.docker.compose.service={service}",
    ).split()
    if len(ids) != 1:
        pytest.fail(f"expected exactly one {service} container in {PROJECT}, got {len(ids)}")
    return ids[0]


def _inspect(container: str) -> dict[str, object]:
    data = json.loads(_docker("inspect", container))[0]
    assert isinstance(data, dict)
    return data


def _ip(container: str) -> str:
    networks = _inspect(container)["NetworkSettings"]["Networks"]  # type: ignore[index]
    return str(next(iter(networks.values()))["IPAddress"])


def _wait_healthy(container: str) -> None:
    deadline = time.monotonic() + HEALTHY_WAIT_S
    while time.monotonic() < deadline:
        state = _inspect(container)["State"]
        if state["Running"] and not state["Paused"] and state["Health"]["Status"] == "healthy":  # type: ignore[index]
            return
        time.sleep(0.5)
    pytest.fail(f"{container[:12]} did not become healthy within {HEALTHY_WAIT_S:.0f} s")


class Stack:
    def __init__(self, pg: PgEnv) -> None:
        self.pg = pg
        self.pg_container = _container("postgres")
        self.redis_container = _container("redis")
        if _ip(self.pg_container) != pg.host:
            pytest.fail(
                f"the {PROJECT} postgres container is not the stack at AEGIS_TEST_PG_HOST; "
                "refusing to pause or stop it (set AEGIS_TEST_PROJECT to the right project)",
                pytrace=False,
            )
        self.redis_password_file = Path(pg.app_password_file).with_name("redis_password")

    def settings(self) -> Settings:
        return Settings(
            env="ci",
            database_url=self.pg.database_url(),
            database_password_file=Path(self.pg.app_password_file),
            redis_url=f"redis://{_ip(self.redis_container)}:6379/0",
            redis_password_file=self.redis_password_file,
        )


@pytest.fixture
def stack(pg: PgEnv) -> Iterator[Stack]:
    s = Stack(pg)
    try:
        yield s
    finally:  # restore whatever a failing test left behind
        state = _inspect(s.pg_container)["State"]
        if state["Paused"]:  # type: ignore[index]
            _docker("unpause", s.pg_container)
        if not _inspect(s.redis_container)["State"]["Running"]:  # type: ignore[index]
            _docker("start", s.redis_container)
        _wait_healthy(s.pg_container)
        _wait_healthy(s.redis_container)


def _assert_problem(response: httpx.Response, checks: dict[str, str]) -> None:
    assert response.status_code == 503
    assert response.headers["content-type"] == "application/problem+json"
    body = response.json()
    assert body["checks"] == checks
    assert body["status"] == 503
    assert body["request_id"] == response.headers["x-request-id"]


async def _ready(client: httpx.AsyncClient) -> httpx.Response:
    return await client.get("/api/v1/health/ready")


async def _wait_for_status(client: httpx.AsyncClient, status: int, budget: float) -> float:
    """Poll /ready until ``status``; return seconds elapsed. Fails past ``budget``."""
    started = time.monotonic()
    while True:
        response = await _ready(client)
        elapsed = time.monotonic() - started
        if response.status_code == status:
            assert elapsed <= budget, f"/ready took {elapsed:.2f}s to return {status} (> {budget}s)"
            return elapsed
        assert elapsed <= budget, f"/ready still {response.status_code} after {elapsed:.2f}s"
        await asyncio.sleep(0.1)


@pytest.fixture
async def client(stack: Stack) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(stack.settings())
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c,
    ):
        yield c


@pytest.mark.req("TC-PLAT-07")
@pytest.mark.req("AC-PLAT-09")
async def test_ready_and_live_are_200_when_the_stack_is_up(client: httpx.AsyncClient) -> None:
    live = await client.get("/api/v1/health/live")
    ready = await _ready(client)
    assert live.status_code == 200
    assert ready.status_code == 200
    assert ready.json() == {"status": "ok", "checks": {"postgres": "ok", "redis": "ok"}}


@pytest.mark.req("TC-PLAT-07")
@pytest.mark.req("AC-PLAT-09")
async def test_postgres_unavailable_gives_503_within_2s_and_recovers_within_5s(
    stack: Stack, client: httpx.AsyncClient
) -> None:
    assert (await _ready(client)).status_code == 200
    _docker("pause", stack.pg_container)
    try:
        await _wait_for_status(client, 503, DOWN_BUDGET_S)
        down = await _ready(client)
        _assert_problem(down, {"postgres": "fail", "redis": "ok"})
        assert (await client.get("/api/v1/health/live")).status_code == 200
    finally:
        _docker("unpause", stack.pg_container)
    await _wait_for_status(client, 200, UP_BUDGET_S)


@pytest.mark.req("TC-PLAT-07")
@pytest.mark.req("AC-PLAT-09")
async def test_redis_stopped_gives_503_within_2s_and_restart_gives_200_within_5s(
    stack: Stack, client: httpx.AsyncClient
) -> None:
    assert (await _ready(client)).status_code == 200
    _docker("stop", "--time", "1", stack.redis_container)
    try:
        await _wait_for_status(client, 503, DOWN_BUDGET_S)
        down = await _ready(client)
        _assert_problem(down, {"postgres": "ok", "redis": "fail"})
        assert (await client.get("/api/v1/health/live")).status_code == 200
    finally:
        _docker("start", stack.redis_container)
    # The container may get a new address; the app is pointed at the current one, so rebuild
    # the probe target after the restart and measure recovery from `docker start` returning.
    started = time.monotonic()
    app = create_app(stack.settings())
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as fresh,
    ):
        await _wait_for_status(fresh, 200, UP_BUDGET_S - (time.monotonic() - started))


@pytest.mark.req("TC-PLAT-07")
@pytest.mark.req("AC-PLAT-09")
async def test_responses_during_an_outage_contain_no_hostnames_or_versions(
    stack: Stack, client: httpx.AsyncClient
) -> None:
    _docker("pause", stack.pg_container)
    try:
        await _wait_for_status(client, 503, DOWN_BUDGET_S)
        response = await _ready(client)
    finally:
        _docker("unpause", stack.pg_container)
    _assert_problem(response, {"postgres": "fail", "redis": "ok"})
    wire = response.text + str(dict(response.headers))
    for needle in (
        stack.pg.host,
        _ip(stack.redis_container),
        "postgres:",
        "redis:",
        "5432",
        "6379",
        "PostgreSQL",
        "asyncpg",
        "aegis_app",
        "Traceback",
    ):
        assert needle not in wire, needle
    await _wait_for_status(client, 200, UP_BUDGET_S)


@pytest.mark.req("AC-PLAT-09")
async def test_refused_connections_fail_fast(stack: Stack) -> None:
    settings = Settings(
        env="ci",
        database_url=stack.pg.database_url().replace(f":{stack.pg.port}/", ":1/"),
        database_password_file=Path(stack.pg.app_password_file),
        redis_url=f"redis://{_ip(stack.redis_container)}:1/0",
        redis_password_file=stack.redis_password_file,
    )
    app = create_app(settings)
    async with (
        app.router.lifespan_context(app),
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t") as c,
    ):
        started = time.monotonic()
        response = await _ready(c)
    _assert_problem(response, {"postgres": "fail", "redis": "fail"})
    assert time.monotonic() - started < DOWN_BUDGET_S


@pytest.mark.req("SR-35")
async def test_a_burst_of_ready_requests_keeps_backend_and_redis_connections_bounded(
    stack: Stack, client: httpx.AsyncClient
) -> None:
    from redis.asyncio import Redis

    sampler_db = await stack.pg.connect("aegis_app")
    sampler_redis = Redis.from_url(
        f"redis://{_ip(stack.redis_container)}:6379/0",
        password=stack.redis_password_file.read_text().strip(),
    )
    count_pg = "SELECT count(*) FROM pg_stat_activity WHERE usename = 'aegis_app'"
    try:
        await _ready(client)  # warm up, then let the connections settle
        await asyncio.sleep(1.0)
        base_pg = int(await sampler_db.fetchval(count_pg))
        base_redis = int((await sampler_redis.info("clients"))["connected_clients"])
        peak_pg, peak_redis, done = base_pg, base_redis, asyncio.Event()

        async def sample() -> None:
            nonlocal peak_pg, peak_redis
            while not done.is_set():
                peak_pg = max(peak_pg, int(await sampler_db.fetchval(count_pg)))
                info = await sampler_redis.info("clients")
                peak_redis = max(peak_redis, int(info["connected_clients"]))
                await asyncio.sleep(0.01)

        sampler = asyncio.create_task(sample())
        try:
            for _ in range(3):  # three bursts, spanning more than one result window
                responses = await asyncio.gather(*(_ready(client) for _ in range(200)))
                assert {r.status_code for r in responses} == {200}
                await asyncio.sleep(0.6)
        finally:
            done.set()
            await sampler
    finally:
        await sampler_db.close()
        await sampler_redis.aclose()
    assert peak_pg - base_pg <= 2, (base_pg, peak_pg)
    assert peak_redis - base_redis <= 2, (base_redis, peak_redis)


# --- frozen Postgres peer (S1-T05-SEC-07) -------------------------------------------------

_READY_FOR_QUERY = b"Z\x00\x00\x00\x05I"
# BindComplete followed by a DataRow: the result of asyncpg's extended-protocol ``SELECT 1``.
_RESULT_ROW = b"2\x00\x00\x00\x04D"


class FreezingProxy:
    """TCP proxy to the stack's Postgres that goes silent (without closing) at a given moment.

    modes: ``pass`` (forward everything), ``after_auth`` (freeze at the first ReadyForQuery,
    before any query), ``query_unanswered`` (the query reaches the server, its result is
    swallowed and the peer freezes), ``answered_then_frozen`` (result delivered, then silence).
    """

    def __init__(self, upstream_host: str, upstream_port: int) -> None:
        self.mode = "pass"
        self._upstream = (upstream_host, upstream_port)
        self._server: asyncio.Server | None = None
        self._tasks: set[asyncio.Task[None]] = set()
        self.port = 0
        self.connections = 0

    async def start(self) -> None:
        self._server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self._server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        assert self._server is not None
        self._server.close()
        for task in list(self._tasks):
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        task = asyncio.current_task()
        assert task is not None
        self._tasks.add(task)
        self.connections += 1
        mode = self.mode
        state = {"ready": False, "frozen": False}
        up_writer: asyncio.StreamWriter | None = None
        try:
            up_reader, up_writer = await asyncio.open_connection(*self._upstream)

            async def client_to_server() -> None:
                while data := await reader.read(65536):
                    if state["frozen"]:
                        continue
                    up_writer.write(data)
                    await up_writer.drain()

            async def server_to_client() -> None:
                while data := await up_reader.read(65536):
                    if state["frozen"]:
                        continue
                    if mode == "query_unanswered" and _RESULT_ROW in data:
                        state["frozen"] = True
                        continue
                    writer.write(data)
                    await writer.drain()
                    if _READY_FOR_QUERY in data:
                        state["ready"] = True
                        if mode == "after_auth":
                            state["frozen"] = True
                    if mode == "answered_then_frozen" and _RESULT_ROW in data:
                        state["frozen"] = True

            # Either side going away ends the session and closes both sockets (a real proxy
            # would), so a client that terminates leaves no backend behind.
            pumps = {
                asyncio.ensure_future(client_to_server()),
                asyncio.ensure_future(server_to_client()),
            }
            _, pending = await asyncio.wait(pumps, return_when=asyncio.FIRST_COMPLETED)
            for pump in pending:
                pump.cancel()
            await asyncio.gather(*pending, return_exceptions=True)
        except (OSError, asyncio.CancelledError):
            pass
        finally:
            for w in (writer, up_writer):
                if w is not None:
                    w.close()
            self._tasks.discard(task)


@pytest.fixture
async def freezing_proxy(stack: Stack) -> AsyncIterator[FreezingProxy]:
    proxy = FreezingProxy(stack.pg.host, stack.pg.port)
    await proxy.start()
    try:
        yield proxy
    finally:
        await proxy.stop()


async def _client_via(
    stack: Stack, proxy: FreezingProxy, stack_ctx: contextlib.AsyncExitStack
) -> httpx.AsyncClient:
    settings = Settings(
        env="ci",
        database_url=f"postgresql+asyncpg://aegis_app@127.0.0.1:{proxy.port}/{stack.pg.database}",
        database_password_file=Path(stack.pg.app_password_file),
        redis_url=f"redis://{_ip(stack.redis_container)}:6379/0",
        redis_password_file=stack.redis_password_file,
    )
    app = create_app(settings)
    await stack_ctx.enter_async_context(app.router.lifespan_context(app))
    return await stack_ctx.enter_async_context(
        httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://t")
    )


async def _aegis_app_sessions(stack: Stack) -> int:
    db = await stack.pg.connect("aegis_app")
    try:
        return int(
            await db.fetchval(
                "SELECT count(*) FROM pg_stat_activity WHERE usename = 'aegis_app'"
                " AND pid <> pg_backend_pid()"
            )
        )
    finally:
        await db.close()


@pytest.mark.req("TC-PLAT-07")
@pytest.mark.req("AC-PLAT-09")
@pytest.mark.req("SR-35")
@pytest.mark.parametrize("mode", ["after_auth", "query_unanswered"])
async def test_a_frozen_postgres_peer_gives_503_within_2s_and_recovers(
    stack: Stack, freezing_proxy: FreezingProxy, mode: str
) -> None:
    base_sessions = await _aegis_app_sessions(stack)
    async with contextlib.AsyncExitStack() as ctx:
        client = await _client_via(stack, freezing_proxy, ctx)
        assert (await _ready(client)).status_code == 200  # healthy through the proxy
        freezing_proxy.mode = mode
        # Wait out the 0.5 s result window, then the very next round meets the frozen peer.
        await asyncio.sleep(0.6)
        for _ in range(3):  # repeated rounds: each must answer 503 inside the budget
            started = time.monotonic()
            response = await _ready(client)
            elapsed = time.monotonic() - started
            _assert_problem(response, {"postgres": "fail", "redis": "ok"})
            assert elapsed < DOWN_BUDGET_S, f"{mode}: 503 after {elapsed:.2f}s"
            await asyncio.sleep(0.6)
        assert (await client.get("/api/v1/health/live")).status_code == 200
        freezing_proxy.mode = "pass"
        await _wait_for_status(client, 200, UP_BUDGET_S)
        closing = time.monotonic()
    # Shutdown (lifespan exit above) must not wait for a frozen probe either.
    assert time.monotonic() - closing < 2.0
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline and await _aegis_app_sessions(stack) > base_sessions:
        await asyncio.sleep(0.2)
    left = await _aegis_app_sessions(stack)
    if left > base_sessions:
        probe = await stack.pg.connect("aegis_app")
        print(
            await probe.fetchval(
                "SELECT string_agg(state || '/' || coalesce(wait_event,'-') || '/' || backend_type"
                " || '/' || age(now(), backend_start), ';') FROM pg_stat_activity"
                " WHERE usename = 'aegis_app' AND pid <> pg_backend_pid()"
            )
        )
        await probe.close()
    assert left <= base_sessions, (base_sessions, left)  # no backend left behind


@pytest.mark.req("AC-PLAT-09")
async def test_a_peer_that_freezes_after_answering_does_not_delay_ready(
    stack: Stack, freezing_proxy: FreezingProxy
) -> None:
    async with contextlib.AsyncExitStack() as ctx:
        client = await _client_via(stack, freezing_proxy, ctx)
        freezing_proxy.mode = "answered_then_frozen"
        started = time.monotonic()
        response = await _ready(client)
        elapsed = time.monotonic() - started
        assert response.status_code == 200
        assert elapsed < DOWN_BUDGET_S  # cleanup is terminate(): nothing waits for the peer
