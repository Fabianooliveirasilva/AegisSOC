"""AC-PLAT-09 / TC-PLAT-07 against a real Postgres and Redis (disposable stack only).

Needs AEGIS_TEST_PG_HOST + AEGIS_TEST_PG_APP_PASSWORD_FILE (from ``make test-db-env``) and
AEGIS_QA_PROJECT (compose project that owns the containers). Containers are addressed only
through the compose project label. Every test restores what it broke; the stack is
disposable. Timings are measured with ``time.monotonic`` from the moment the docker command
returned. ``AEGIS_QA_REAL_STOP=1`` enables the tests that really stop Postgres (they wipe a
tmpfs data volume; run them only on your own stack, never on the shared one).
"""

import asyncio
import json
import os
import subprocess
import time
from collections.abc import AsyncIterator, Iterator
from pathlib import Path

import asyncpg
import httpx
import pytest
from aegissoc.core.config import Settings
from aegissoc.main import create_app
from conftest import READY, client_for, env_or_skip, scrub, wire_text

DOWN = 2.0
UP = 5.0


def _docker(*args: str, check: bool = True) -> str:
    r = subprocess.run(
        ["docker", *args],
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
        stdin=subprocess.DEVNULL,
    )
    if check and r.returncode != 0:
        pytest.fail(f"docker {args[0]} exit {r.returncode}", pytrace=False)
    return r.stdout.strip()


class Stack:
    def __init__(self) -> None:
        e = env_or_skip(
            "AEGIS_TEST_PG_HOST", "AEGIS_TEST_PG_APP_PASSWORD_FILE", "AEGIS_QA_PROJECT"
        )
        self.project = e["AEGIS_QA_PROJECT"]
        assert self.project not in ("aegissoc",), "never the persistent project"
        self.pg_host = e["AEGIS_TEST_PG_HOST"]
        self.pg_port = int(os.environ.get("AEGIS_TEST_PG_PORT", "5432"))
        self.pw_file = Path(e["AEGIS_TEST_PG_APP_PASSWORD_FILE"])
        self.secrets = self.pw_file.parent
        self.pg = self.cid("postgres")
        self.redis = self.cid("redis")

    def cid(self, service: str) -> str:
        ids = _docker(
            "ps",
            "-aq",
            "--filter",
            f"label=com.docker.compose.project={self.project}",
            "--filter",
            f"label=com.docker.compose.service={service}",
        ).split()
        assert len(ids) == 1, ids
        return ids[0]

    def inspect(self, cid: str) -> dict:  # type: ignore[type-arg]
        return json.loads(_docker("inspect", cid))[0]  # type: ignore[no-any-return]

    def ip(self, cid: str) -> str:
        nets = self.inspect(cid)["NetworkSettings"]["Networks"]
        return str(next(iter(nets.values()))["IPAddress"])

    def settings(self, **kw) -> Settings:  # type: ignore[no-untyped-def]
        return Settings(
            env="ci",
            database_url=f"postgresql+asyncpg://aegis_app@{self.ip(self.pg)}:5432/aegissoc",
            database_password_file=self.pw_file,
            redis_url=f"redis://{self.ip(self.redis)}:6379/0",
            redis_password_file=self.secrets / "redis_password",
            **kw,
        )

    def wait_healthy(self, cid: str, budget: float = 90.0) -> None:
        end = time.monotonic() + budget
        while time.monotonic() < end:
            st = self.inspect(cid)["State"]
            if (
                st["Running"]
                and not st["Paused"]
                and st.get("Health", {}).get("Status") == "healthy"
            ):
                return
            time.sleep(0.5)
        pytest.fail("not healthy in time")

    def restore(self) -> None:
        for cid in (self.pg, self.redis):
            st = self.inspect(cid)["State"]
            if st["Paused"]:
                _docker("unpause", cid)
            elif not st["Running"]:
                _docker("start", cid)
            self.wait_healthy(cid)


@pytest.fixture
def stack() -> Iterator[Stack]:
    s = Stack()
    try:
        yield s
    finally:
        s.restore()


@pytest.fixture
async def client(stack: Stack) -> AsyncIterator[httpx.AsyncClient]:
    app = create_app(stack.settings())
    async with app.router.lifespan_context(app), client_for(app) as c:
        yield c


async def until(c: httpx.AsyncClient, status: int, budget: float) -> float:
    t0 = time.monotonic()
    while True:
        r = await c.get(READY)
        el = time.monotonic() - t0
        if r.status_code == status:
            assert el <= budget, f"{el:.2f}s > {budget}s"
            return el
        assert el <= budget, (
            f"still {r.status_code} after {el:.2f}s (want {status} within {budget}s)"
        )
        await asyncio.sleep(0.05)


@pytest.mark.req("TC-PLAT-07")
@pytest.mark.req("AC-PLAT-09")
async def test_real_ready_200_body(client: httpx.AsyncClient) -> None:
    r = await client.get(READY)
    assert r.status_code == 200
    assert r.json() == {"status": "ok", "checks": {"postgres": "ok", "redis": "ok"}}


@pytest.mark.req("TC-PLAT-07")
@pytest.mark.req("AC-PLAT-09")
@pytest.mark.parametrize("which", ["pg", "redis"])
async def test_pause_hang_503_within_2s_and_200_within_5s_same_app_three_cycles(
    stack: Stack, client: httpx.AsyncClient, which: str, logbuf
) -> None:  # type: ignore[no-untyped-def]
    cid = stack.pg if which == "pg" else stack.redis
    name = "postgres" if which == "pg" else "redis"
    other = "redis" if which == "pg" else "postgres"
    for _ in range(3):
        assert (await client.get(READY)).status_code == 200
        _docker("pause", cid)
        try:
            down_t = await until(client, 503, DOWN)
            r = await client.get(READY, headers={"X-Request-ID": "qa-real-hang-01"})
            assert r.json()["checks"] == {name: "fail", other: "ok"}
            assert (
                r.json()["request_id"] == r.headers["x-request-id"] == "qa-real-hang-01"
            )
            assert (await client.get("/api/v1/health/live")).status_code == 200
        finally:
            _docker("unpause", cid)
        up_t = await until(client, 200, UP)
        print(f"METRIC hang {which}: 503 after {down_t:.2f}s, 200 after {up_t:.2f}s")
    blob = scrub(wire_text(r) + logbuf.getvalue())
    for needle in (
        stack.ip(stack.pg),
        stack.ip(stack.redis),
        "5432",
        "6379",
        "aegis_app",
        "asyncpg",
        "PostgreSQL",
        "Traceback",
        stack.project,
    ):
        assert needle not in blob, needle


@pytest.mark.req("TC-PLAT-07")
@pytest.mark.req("AC-PLAT-09")
async def test_redis_real_stop_503_fast_and_restart_200_within_5s_same_app_and_pool(
    stack: Stack, client: httpx.AsyncClient
) -> None:
    ip_before = stack.ip(stack.redis)
    assert (
        await client.get(READY)
    ).status_code == 200  # pool now holds a live connection
    _docker("stop", "--time", "1", stack.redis)
    try:
        down_t = await until(client, 503, DOWN)
        r = await client.get(READY)
        assert r.json()["checks"] == {"postgres": "ok", "redis": "fail"}
    finally:
        t0 = time.monotonic()
        _docker("start", stack.redis)
    assert stack.ip(stack.redis) == ip_before, (
        "container address changed; the app target is stale"
    )
    up_t = await until(client, 200, UP - (time.monotonic() - t0))
    print(
        f"METRIC redis stop: 503 after {down_t:.2f}s, 200 after {up_t:.2f}s of polling, "
        f"{time.monotonic() - t0:.2f}s from docker start"
    )


@pytest.mark.req("AC-PLAT-09")
async def test_no_postgres_session_leak_after_many_hung_probes(
    stack: Stack, client: httpx.AsyncClient
) -> None:
    su_pw = (stack.secrets / "postgres_superuser_password").read_text().strip()

    async def sessions() -> int:
        c = await asyncpg.connect(
            host=stack.pg_host, user="postgres", password=su_pw, database="aegissoc"
        )
        try:
            return int(
                await c.fetchval(
                    "select count(*) from pg_stat_activity where usename='aegis_app'"
                )
            )
        finally:
            await c.close()

    base = await sessions()
    _docker("pause", stack.pg)
    try:
        for _ in range(8):
            assert (await client.get(READY)).status_code == 503
    finally:
        _docker("unpause", stack.pg)
    await until(client, 200, UP)
    await asyncio.sleep(1.0)
    after = await sessions()
    assert after <= base + 1, (
        base,
        after,
    )  # +1 tolerance for the probe's own just-closed session


@pytest.mark.req("AC-PLAT-09")
async def test_wrong_credentials_are_a_clean_fail_with_no_secret_or_role_in_wire_or_log(
    stack: Stack, tmp_path: Path, logbuf
) -> None:  # type: ignore[no-untyped-def]
    bad = tmp_path / "pw"
    fd = os.open(bad, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    os.write(fd, b"definitely-wrong-password-value")
    os.close(fd)
    s = Settings(
        env="ci",
        database_url=f"postgresql+asyncpg://aegis_app@{stack.ip(stack.pg)}:5432/aegissoc",
        database_password_file=bad,
        redis_url=f"redis://{stack.ip(stack.redis)}:6379/0",
        redis_password_file=bad,
    )
    app = create_app(s)
    async with app.router.lifespan_context(app), client_for(app) as c:
        t0 = time.monotonic()
        r = await c.get(READY)
        el = time.monotonic() - t0
    assert r.status_code == 503 and el < DOWN
    assert r.json()["checks"] == {"postgres": "fail", "redis": "fail"}
    blob = wire_text(r) + logbuf.getvalue()
    for needle in (
        "definitely-wrong",
        "aegis_app",
        stack.ip(stack.pg),
        stack.ip(stack.redis),
        "password authentication",
        "WRONGPASS",
    ):
        assert needle not in blob, needle


@pytest.mark.req("TC-PLAT-07")
@pytest.mark.req("AC-PLAT-09")
async def test_real_postgres_stop_and_start_characterisation(
    stack: Stack, client: httpx.AsyncClient
) -> None:
    """REAL `docker stop`/`start` of Postgres (the CI-style variant that D-12 defers to S1-T13).

    Only runs with AEGIS_QA_REAL_STOP=1 on one's own stack. Recovery is measured two ways:
    from `docker start` returning (strict reading) and from the moment Postgres first accepts
    an aegis_app connection (the dependency is back; the app's reaction time)."""
    if os.environ.get("AEGIS_QA_REAL_STOP") != "1":
        pytest.skip("set AEGIS_QA_REAL_STOP=1 on your own disposable stack to run")
    assert (await client.get(READY)).status_code == 200
    t_stop = time.monotonic()
    _docker("stop", "--time", "5", stack.pg)
    try:
        down_t = await until(client, 503, DOWN)
        r = await client.get(READY)
        assert r.json()["checks"] == {"postgres": "fail", "redis": "ok"}
        assert (await client.get("/api/v1/health/live")).status_code == 200
    finally:
        t_start = time.monotonic()
        _docker("start", stack.pg)
    ip_after = stack.ip(stack.pg)
    assert ip_after == stack.pg_host, (
        f"postgres address changed ({stack.pg_host} -> {ip_after}); stale target"
    )
    pw = stack.pw_file.read_text().strip()
    t_pg_up = None
    last_error = ""
    t_ready = None
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline and t_ready is None:
        if t_pg_up is None:
            try:
                conn = await asyncpg.connect(
                    host=stack.pg_host,
                    user="aegis_app",
                    password=pw,
                    database="aegissoc",
                    timeout=1,
                )
                await conn.close()
                t_pg_up = time.monotonic()
            except Exception as exc:  # noqa: BLE001
                last_error = type(exc).__name__  # class only, never the message
        r = await client.get(READY)
        if r.status_code == 200:
            t_ready = time.monotonic()
        await asyncio.sleep(0.05)
    assert t_ready is not None, "never recovered"
    from_start = t_ready - t_start
    lag = t_ready - (t_pg_up or t_ready)
    print(f"METRIC last pre-start connect error class: {last_error or 'none'}")
    print(
        f"METRIC pg real stop: 503 after {down_t:.2f}s; 200 {from_start:.2f}s after docker start; "
        f"{lag:.2f}s after Postgres accepted connections; stop-to-503 wall {t_start - t_stop:.2f}s"
    )
    assert lag <= UP, f"app lagged {lag:.2f}s behind the database"
