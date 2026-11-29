"""observability.health: liveness and readiness (S1-T05, AC-PLAT-09).

* ``GET /api/v1/health/live`` answers 200 while the process runs; it touches no dependency.
* ``GET /api/v1/health/ready`` runs ``SELECT 1`` on Postgres and ``PING`` on Redis, concurrently,
  each bounded by a 1 s hard wall-clock limit, so a dead or hanging dependency turns the answer
  into 503 in about one second (AC-PLAT-09: 503 within 2 s, 200 within 5 s of recovery).

Timing budget (S1-T05-SEC-07). The limit is enforced with ``asyncio.wait``, which returns when
the time is up WITHOUT waiting for the probe task: ``asyncio.timeout`` would wait for the
cancelled task to unwind, and a driver cleanup (rollback, close) on a frozen peer can block for
tens of seconds. A timed-out probe is cancelled and parked as "abandoned". At most one abandoned
probe exists per check: while it is still stuck, a new round reports that check as ``fail`` at
once and starts no new probe (so a frozen peer cannot accumulate connections, SR-35). Worst
case for a 503: cached "ok" for 0.5 s, then a round of at most 1.0 s = 1.5 s (budget 2 s). The
Postgres probe uses raw asyncpg and ``terminate()`` (never a graceful close), so cleanup is
synchronous and cannot hang either.

Information disclosure: the body carries ``ok`` or ``fail`` per fixed check name and nothing
else. Exception text, host names, ports, versions and driver names are never put in the
response; the log gets the check name and the exception class only (never the message, which
for a driver error can contain the host or a DSN fragment).

Both routes are anonymous by design (API_SPECIFICATION section 1, anonymous allowlist).
"""

import asyncio
import time
from collections.abc import Awaitable, Callable, Mapping
from typing import Final, Literal

import asyncpg  # type: ignore[import-untyped]
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict
from redis.asyncio import Redis
from sqlalchemy.engine import URL

from aegissoc.core.config import Settings
from aegissoc.core.db import build_app_url
from aegissoc.core.errors import PROBLEM_MEDIA_TYPE, ProblemDetail, problem_response
from aegissoc.core.logging import get_logger

CHECK_TIMEOUT_SECONDS: Final = 1.0
# Reuse window for a readiness result. Worst case for AC-PLAT-09: the dependency dies just after
# a probe cached "ok", so the next probe starts up to 0.5 s later and needs up to 1.0 s (hard
# wall-clock limit, not waiting for cancellation) to fail: 503 after at most 1.5 s (budget 2 s).
# Recovery: a cached "fail" lasts 0.5 s, then a
# probe needs at most 1.0 s: 200 after at most 1.5 s (budget 5 s).
RESULT_CACHE_SECONDS: Final = 0.5
POSTGRES_CHECK: Final = "postgres"
REDIS_CHECK: Final = "redis"
REDIS_MAX_CONNECTIONS: Final = 2
# Per-step driver timeout (connect, query), a little under the hard limit so the driver gives up
# and cleans up by itself before the wall-clock bound abandons the probe.
POSTGRES_STEP_TIMEOUT_SECONDS: Final = 0.8
# Shutdown: how long ``aclose`` waits for cancelled probes and for the Redis pool to unwind.
CLOSE_GRACE_SECONDS: Final = 0.5

CheckFn = Callable[[], Awaitable[None]]
CheckStatus = Literal["ok", "fail"]

_log = get_logger("aegissoc.health")


class LiveResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: Literal["ok"]


class ReadyResponse(BaseModel):
    model_config = ConfigDict(extra="forbid")

    status: CheckStatus
    checks: dict[str, CheckStatus]


class ReadyProblem(ProblemDetail):
    """503 body of ``/ready``: the standard problem members plus ``checks`` (RFC 9457 extension)."""

    checks: dict[str, CheckStatus]


class HealthChecks:
    """Named dependency probes. A probe passes when it returns, fails when it raises or hangs.

    ``run()`` is single-flight and briefly cached (SR-35, T-14): concurrent callers share one
    in-flight round of probes, and a finished round is reused for ``cache_seconds``. An anonymous
    flood of ``/ready`` therefore costs at most one probe per dependency per window, never one
    connection per request. Failures are cached for the same window and no longer.
    """

    def __init__(
        self,
        checks: Mapping[str, CheckFn],
        timeout: float = CHECK_TIMEOUT_SECONDS,
        cache_seconds: float = RESULT_CACHE_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._checks = dict(checks)
        self._timeout = timeout
        self._cache_seconds = cache_seconds
        self._clock = clock
        self._cached: tuple[float, dict[str, CheckStatus]] | None = None
        self._inflight: asyncio.Task[dict[str, CheckStatus]] | None = None
        # Timed-out probes that have not unwound yet, one per check at most. The strong
        # reference keeps the task alive until it finishes (no GC of a pending task).
        self._abandoned: dict[str, asyncio.Task[None]] = {}

    @property
    def abandoned_count(self) -> int:
        return len(self._abandoned)

    def _abandon(self, name: str, task: "asyncio.Task[None]") -> None:
        self._abandoned[name] = task

        def _reap(done: "asyncio.Task[None]") -> None:
            if not done.cancelled():
                done.exception()  # consume: no "exception was never retrieved" warning
            if self._abandoned.get(name) is done:
                del self._abandoned[name]

        task.add_done_callback(_reap)
        task.cancel()

    async def _run_one(self, name: str, check: CheckFn) -> CheckStatus:
        if name in self._abandoned:
            # The previous probe of this check is still stuck: fail at once, start nothing.
            _log.warning("health.check.failed", check=name, error_class="ProbeStuck")
            return "fail"
        task = asyncio.ensure_future(check())
        try:
            # asyncio.wait returns at the deadline without waiting for (or cancelling) the task.
            done, _ = await asyncio.wait({task}, timeout=self._timeout)
        except BaseException:
            self._abandon(name, task)
            raise
        if task not in done:
            self._abandon(name, task)
            _log.warning("health.check.failed", check=name, error_class="TimeoutError")
            return "fail"
        try:
            task.result()
        except Exception as exc:  # any failure means "fail"
            # Class only: the message of a driver error may contain host names or a DSN.
            _log.warning("health.check.failed", check=name, error_class=type(exc).__name__)
            return "fail"
        return "ok"

    async def aclose(self, grace: float = CLOSE_GRACE_SECONDS) -> None:
        """Cancel abandoned probes and wait at most ``grace`` s for them; never blocks longer."""
        pending: set[asyncio.Task[object]] = {
            *self._abandoned.values(),
        }
        if self._inflight is not None and not self._inflight.done():
            self._inflight.cancel()
            pending.add(self._inflight)
        for task in list(self._abandoned.values()):
            task.cancel()
        if pending:
            await asyncio.wait(pending, timeout=grace)

    async def _probe_all(self) -> dict[str, CheckStatus]:
        results = await asyncio.gather(*(self._run_one(n, c) for n, c in self._checks.items()))
        outcome = dict(zip(self._checks, results, strict=True))
        self._cached = (self._clock(), outcome)
        return outcome

    async def run(self) -> dict[str, CheckStatus]:
        """Statuses per check name; probes run concurrently, the slowest bounds the round."""
        if self._cached is not None:
            finished_at, outcome = self._cached
            if self._clock() - finished_at < self._cache_seconds:
                return dict(outcome)
        if self._inflight is None or self._inflight.done():
            self._inflight = asyncio.ensure_future(self._probe_all())
        # shield: a client that disconnects must not cancel the round other callers wait on.
        return dict(await asyncio.shield(self._inflight))


def build_health_router(checks: HealthChecks) -> APIRouter:
    router = APIRouter(prefix="/api/v1/health", tags=["health"])
    no_store = {"Cache-Control": "no-store"}

    @router.get("/live", response_model=LiveResponse)
    async def live() -> JSONResponse:
        return JSONResponse(LiveResponse(status="ok").model_dump(), headers=no_store)

    @router.get(
        "/ready",
        response_model=ReadyResponse,
        responses={
            503: {
                "model": ReadyProblem,
                "description": "A dependency check failed (problem+json with a `checks` member)",
                "content": {PROBLEM_MEDIA_TYPE: {}},
            }
        },
    )
    async def ready(request: Request) -> JSONResponse:
        results = await checks.run()
        if all(value == "ok" for value in results.values()):
            body = ReadyResponse(status="ok", checks=results)
            return JSONResponse(body.model_dump(), headers=no_store)
        return problem_response(
            request,
            status=503,
            detail="One or more dependencies are unavailable.",
            extensions={"checks": results},
            headers=no_store,
        )

    return router


class _Clients:
    def __init__(self, settings: Settings) -> None:
        # The URL object renders its password as *** in repr; it is never turned into a string.
        self.postgres_url: URL = build_app_url(settings)
        password = settings.redis_password
        self.redis: Redis = Redis.from_url(
            settings.redis_url,
            password=password.get_secret_value() if password is not None else None,
            socket_connect_timeout=CHECK_TIMEOUT_SECONDS,
            socket_timeout=CHECK_TIMEOUT_SECONDS,
            max_connections=REDIS_MAX_CONNECTIONS,
        )


async def _bounded(awaitable: Awaitable[object], grace: float) -> None:
    """Await ``awaitable`` at most ``grace`` s; on timeout cancel it and do not wait for it."""
    task = asyncio.ensure_future(awaitable)
    try:
        _, pending = await asyncio.wait({task}, timeout=grace)
    finally:
        if not task.done():
            task.cancel()
    if task.done() and not task.cancelled():
        task.exception()  # consume
    elif pending:
        task.add_done_callback(lambda t: t.cancelled() or t.exception())


class ReadinessResources:
    """Probes built from ``Settings`` plus the clients they own (closed with ``aclose``).

    Connection bounds (SR-35): ``HealthChecks`` is single-flight, so at most one Postgres probe
    connection exists at a time; the Redis pool is capped at ``REDIS_MAX_CONNECTIONS``.

    Postgres is probed with one raw asyncpg connection per probe, never pooled: a probe never
    competes with request traffic for the 10 pooled connections, and a connection that died
    with the server is never reused, so recovery is visible on the very next probe. Connect and
    query have their own timeouts, and the connection is ``terminate()``d (synchronous, no
    rollback or close handshake with a possibly frozen peer) on success, error and
    cancellation. It connects as the runtime role (``aegis_app``), the same identity the api
    uses. SQLAlchemy is not used here because its ``AsyncConnection`` close runs a shielded
    rollback and close that cannot be bounded (S1-T05-SEC-07).

    The clients are created by ``start()`` (called at application startup, so a bad
    configuration stops the process) or, when the lifespan did not run, on the first probe.
    Creating them opens no connection. ``settings=None`` means ``Settings()`` from the
    environment, read at that moment.
    """

    def __init__(self, settings: Settings | None = None) -> None:
        self._settings = settings
        self._clients: _Clients | None = None
        self._health: HealthChecks | None = None

    def start(self) -> _Clients:
        if self._clients is None:
            self._clients = _Clients(self._settings or Settings())
        return self._clients

    async def _postgres(self) -> None:
        url = self.start().postgres_url
        ssl = url.query.get("ssl")  # only require/verify-ca/verify-full pass Settings
        connection = await asyncpg.connect(
            host=url.host,
            port=url.port,
            user=url.username,
            password=url.password,
            database=url.database,
            ssl=ssl,
            timeout=POSTGRES_STEP_TIMEOUT_SECONDS,
        )
        try:
            await connection.fetchval("SELECT 1", timeout=POSTGRES_STEP_TIMEOUT_SECONDS)
        finally:
            connection.terminate()

    async def _redis_ping(self) -> None:
        await self.start().redis.ping()

    def checks(self) -> HealthChecks:
        self._health = HealthChecks({POSTGRES_CHECK: self._postgres, REDIS_CHECK: self._redis_ping})
        return self._health

    async def aclose(self) -> None:
        """Shut down within about ``2 * CLOSE_GRACE_SECONDS``, even with a stuck probe."""
        clients, self._clients = self._clients, None
        health, self._health = self._health, None
        if health is not None:
            await health.aclose(CLOSE_GRACE_SECONDS)
        if clients is not None:
            await _bounded(clients.redis.aclose(), CLOSE_GRACE_SECONDS)
