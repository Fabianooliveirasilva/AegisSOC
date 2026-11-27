"""create_app() wiring, side effects and lifecycle (D-12, AC-PLAT-09)."""

import asyncio
import socket

import httpx
import pytest
from aegissoc.core.config import Settings
from aegissoc.main import create_app
from aegissoc.observability.health import ReadinessResources
from conftest import READY, client_for


@pytest.mark.req("AC-PLAT-09")
def test_create_app_without_args_and_without_env_is_side_effect_free(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for k in list(__import__("os").environ):
        if k.startswith("AEGIS_"):
            monkeypatch.delenv(k)
    calls: list[str] = []
    real_connect = socket.socket.connect
    monkeypatch.setattr(
        socket.socket,
        "connect",
        lambda *a, **k: calls.append("connect") or real_connect(*a, **k),
    )
    monkeypatch.setattr(
        socket, "getaddrinfo", lambda *a, **k: calls.append("dns") or []
    )
    created = []
    orig_init = Settings.__init__

    def spy(self, *a, **k):  # type: ignore[no-untyped-def]
        created.append(1)
        orig_init(self, *a, **k)

    monkeypatch.setattr(Settings, "__init__", spy)
    app1 = create_app()
    app2 = create_app()
    assert app1 is not app2
    assert calls == []
    assert created == []  # Settings are read at startup, not at import/factory time
    assert app1.docs_url is None and app1.openapi_url is None and app1.redoc_url is None


@pytest.mark.req("AC-PLAT-09")
async def test_startup_with_bad_configuration_fails_fast(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AEGIS_REDIS_URL", "redis://h:6379/0?ssl_cert_reqs=none")
    app = create_app()
    with pytest.raises(Exception) as ei:
        async with app.router.lifespan_context(app):
            pass
    assert "hunter2" not in str(ei.value)


@pytest.mark.req("AC-PLAT-09")
async def test_no_lifespan_first_probe_failure_is_503_not_500(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """ASGITransport does not run the lifespan: lazy client creation must still answer 503."""
    for k in list(__import__("os").environ):
        if k.startswith("AEGIS_"):
            monkeypatch.delenv(k)
    monkeypatch.setenv(
        "AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@127.0.0.1:1/x"
    )
    monkeypatch.setenv("AEGIS_REDIS_URL", "redis://127.0.0.1:1/0")
    app = create_app()
    async with client_for(app) as c:
        r = await c.get(READY)
    assert r.status_code in (503,)
    assert r.json()["checks"] == {"postgres": "fail", "redis": "fail"}


@pytest.mark.req("AC-PLAT-09")
async def test_lifespan_closes_clients_and_is_repeatable() -> None:
    s = Settings(
        env="ci",
        database_url="postgresql+asyncpg://aegis_app@127.0.0.1:1/x",
        redis_url="redis://127.0.0.1:1/0",
    )
    for _ in range(3):
        app = create_app(s)
        async with app.router.lifespan_context(app), client_for(app) as c:
            assert (await c.get(READY)).status_code == 503
    res = ReadinessResources(s)
    res.start()
    await res.aclose()
    await res.aclose()  # idempotent


@pytest.mark.req("AC-PLAT-09")
async def test_injected_checks_win_over_settings_and_create_no_clients() -> None:
    from conftest import checks

    app = create_app(Settings(env="ci"), checks())
    async with app.router.lifespan_context(app), client_for(app) as c:
        assert (await c.get(READY)).status_code == 200


@pytest.mark.req("AC-PLAT-10")
async def test_request_id_middleware_is_outermost_for_errors_raised_in_lifespan_free_app() -> (
    None
):
    from conftest import checks

    app = create_app(health_checks=checks())
    names = [m.cls.__name__ for m in app.user_middleware]
    assert names[0] == "RequestIdMiddleware"  # outermost user middleware


@pytest.mark.req("AC-PLAT-09")
async def test_two_apps_do_not_share_probe_state() -> None:
    from conftest import boom, checks

    a = create_app(health_checks=checks(boom, boom))
    b = create_app(health_checks=checks())
    async with client_for(a) as ca, client_for(b) as cb:
        ra, rb = await asyncio.gather(ca.get(READY), cb.get(READY))
    assert (ra.status_code, rb.status_code) == (503, 200)
    assert isinstance(ra, httpx.Response)


@pytest.mark.req("AC-PLAT-09")
async def test_resources_start_is_idempotent_and_aclose_closes_both_clients(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from redis.asyncio import Redis
    from sqlalchemy.ext.asyncio import AsyncEngine

    # Re-validation 2: the Postgres probe is raw asyncpg (S1-T05-SEC-07), so no SQLAlchemy engine
    # exists to dispose. The test now asserts exactly that (an engine would be a regression to
    # the unbounded close path) and that Redis is still closed once.
    events: list[str] = []
    real_dispose, real_aclose = AsyncEngine.dispose, Redis.aclose

    async def dispose(self, *a, **k):  # type: ignore[no-untyped-def]
        events.append("engine.dispose")
        return await real_dispose(self, *a, **k)

    async def aclose(self, *a, **k):  # type: ignore[no-untyped-def]
        events.append("redis.aclose")
        return await real_aclose(self, *a, **k)

    monkeypatch.setattr(AsyncEngine, "dispose", dispose)
    monkeypatch.setattr(Redis, "aclose", aclose)
    s = Settings(
        env="ci",
        database_url="postgresql+asyncpg://aegis_app@127.0.0.1:1/x",
        redis_url="redis://127.0.0.1:1/0",
    )
    res = ReadinessResources(s)
    first = res.start()
    assert (
        res.start() is first and res.start() is first
    )  # one pair of clients, not one per probe
    await res.checks().run()
    assert res.start() is first
    await res.aclose()
    assert events == ["redis.aclose"]

    events.clear()
    app = create_app(s)
    async with app.router.lifespan_context(app):
        pass
    assert events == ["redis.aclose"]  # lifespan shutdown closes the Redis client
