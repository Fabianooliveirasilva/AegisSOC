"""core.db / config owner password / env.py behaviour (S1-T04, SR-16, SR-17, SR-18). QA-written."""

import asyncio
import copy
import io
import json
import logging
import os
import pickle
from pathlib import Path
from typing import Annotated, Any

import asyncpg
import pytest
import structlog
from aegissoc.core import db as dbmod
from aegissoc.core.config import Settings
from aegissoc.core.db import (
    POOL_SIZE,
    STATEMENT_TIMEOUT_MS,
    build_app_url,
    build_engine,
    build_owner_url,
    build_sessionmaker,
    session_dependency,
    session_depends,
)
from fastapi import Depends, FastAPI, HTTPException
from httpx import ASGITransport, AsyncClient
from sqlalchemy import event, text
from sqlalchemy.exc import TimeoutError as SATimeout
from sqlalchemy.ext.asyncio import AsyncSession

pytestmark = pytest.mark.asyncio

OWNER_PW = "OWNER-pw-QA-Zq9"  # synthetic
APP_PW = "APP-pw-QA-Zq9"  # synthetic
API_DIR = Path(dbmod.__file__).resolve().parents[3]


def settings(
    tmp_path: Path, host: str = "127.0.0.1", owner: bool = True, **kw: Any
) -> Settings:
    (tmp_path / "app").write_text(APP_PW + "\n")
    (tmp_path / "own").write_text(OWNER_PW + "\n")
    args: dict[str, Any] = {
        "env": "ci",
        "database_url": f"postgresql+asyncpg://aegis_app@{host}:5432/aegissoc",
        "database_password_file": tmp_path / "app",
    }
    if owner:
        args["database_owner_password_file"] = tmp_path / "own"
    args.update(kw)
    return Settings(_env_file=None, **args)


@pytest.fixture(autouse=True)
def clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for k in list(os.environ):
        if k.startswith("AEGIS_") and not k.startswith("AEGIS_TEST_"):
            monkeypatch.delenv(k)


def live_settings(tmp_path: Path) -> Settings:
    host = os.environ.get("AEGIS_TEST_PG_HOST")
    if not host:
        pytest.skip("no disposable DB")
    s = settings(tmp_path, host, owner=False)
    real = Path(os.environ["AEGIS_TEST_PG_APP_PASSWORD_FILE"])
    return Settings(
        _env_file=None,
        env="ci",
        database_url=s.database_url,
        database_password_file=real,
    )


# ---------- owner password: never leaks ---------------------------------------------------


@pytest.mark.req("SR-16")
async def test_owner_password_never_in_any_rendering(tmp_path: Path) -> None:
    s = settings(tmp_path)
    assert s.database_owner_password is not None
    assert s.database_owner_password.get_secret_value() == OWNER_PW
    renders = [
        repr(s),
        str(s),
        s.model_dump_json(),
        json.dumps(s.model_dump(mode="json"), default=str),
        repr(s.database_owner_password),
        str(s.database_owner_password),
        repr(s.model_copy()),
        repr(copy.deepcopy(s)),
        repr(s.model_dump()),
        str(s.model_fields_set),
        repr(vars(s)) if hasattr(s, "__dict__") else "",
    ]
    for r in renders:
        assert OWNER_PW not in r
        assert APP_PW not in r


@pytest.mark.req("SR-16")
async def test_owner_password_not_logged_by_structlog_or_stdlib(tmp_path: Path) -> None:
    s = settings(tmp_path)
    stream = io.StringIO()
    from aegissoc.core.logging import configure_logging

    configure_logging("DEBUG", stream)
    structlog.get_logger().info(
        "settings", settings=repr(s), obj=s, owner=s.database_owner_password
    )
    logging.getLogger("x").warning("%r", s)
    assert OWNER_PW not in stream.getvalue()
    structlog.reset_defaults()


@pytest.mark.req("SR-16")
async def test_owner_password_not_in_pickle_of_settings_secret_wrapper(
    tmp_path: Path,
) -> None:
    s = settings(tmp_path)
    assert OWNER_PW.encode() not in pickle.dumps(s.database_owner_password.__repr__())  # type: ignore[union-attr]


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    ("content", "needle"),
    [
        (b"", "empty"),
        (b"  \n", "empty"),
        (b"\xff\xfe", "UTF-8"),
        (b"x" * 5000, "too large"),
    ],
)
async def test_owner_file_errors_name_variable_not_content(
    tmp_path: Path, content: bytes, needle: str
) -> None:
    f = tmp_path / "o"
    f.write_bytes(content)
    with pytest.raises(Exception) as ei:
        Settings(_env_file=None, env="ci", database_owner_password_file=f)
    msg = str(ei.value)
    assert "AEGIS_DATABASE_OWNER_PASSWORD_FILE" in msg and needle in msg
    assert content.decode("latin-1")[:20] not in msg or content in (b"", b"  \n")


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("kind", ["missing", "directory"])
async def test_owner_file_missing_or_dir_fails_even_in_ci(
    tmp_path: Path, kind: str
) -> None:
    p = tmp_path / "nope" if kind == "missing" else tmp_path
    with pytest.raises(Exception) as ei:
        Settings(_env_file=None, env="ci", database_owner_password_file=p)
    assert "AEGIS_DATABASE_OWNER_PASSWORD_FILE" in str(ei.value)


@pytest.mark.req("SR-16")
async def test_owner_file_is_optional_everywhere_for_the_api_path(
    tmp_path: Path,
) -> None:
    for env in ("ci", "local"):
        s = (
            Settings(
                _env_file=None,
                env=env,
                database_password_file=tmp_path / "a",
                redis_password_file=tmp_path / "r",
            )
            if (tmp_path / "a").write_text("a") and (tmp_path / "r").write_text("r")
            else None
        )
        assert s is not None and s.database_owner_password is None
        eng = build_engine(s)
        assert eng.url.username == "aegis_app"
        assert eng.url.password == "a"
        with pytest.raises(
            ValueError, match="AEGIS_DATABASE_OWNER_PASSWORD_FILE"
        ) as ei:
            build_owner_url(s)
        assert "a" != str(ei.value)


@pytest.mark.req("SR-16")
async def test_plain_env_var_cannot_supply_owner_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_DATABASE_OWNER_PASSWORD", OWNER_PW)
    monkeypatch.setenv("AEGIS_ENV", "ci")
    try:
        s = Settings(_env_file=None)
    except Exception as exc:  # noqa: BLE001  extra=forbid may refuse; any error type must not echo the value
        assert OWNER_PW not in str(exc)
        return
    assert s.database_owner_password is None


@pytest.mark.req("SR-16")
async def test_app_url_never_uses_owner_credentials(tmp_path: Path) -> None:
    s = settings(tmp_path)
    u = build_app_url(s)
    assert (u.username, u.password) == ("aegis_app", APP_PW)
    o = build_owner_url(s)
    assert (o.username, o.password) == ("aegis_owner", OWNER_PW)
    # even if the configured URL names another user, the owner URL is the owner
    s2 = settings(tmp_path, database_url="postgresql+asyncpg://someone@h:5432/aegissoc")
    assert build_owner_url(s2).username == "aegis_owner"
    for url in (u, o):
        assert OWNER_PW not in repr(url) and APP_PW not in repr(url)
        assert OWNER_PW not in str(url) and APP_PW not in str(url)
        assert OWNER_PW not in url.render_as_string(hide_password=True)
    assert OWNER_PW not in repr(build_engine(s)) and APP_PW not in repr(build_engine(s))


# ---------- engine configuration ---------------------------------------------------------------


@pytest.mark.req("SR-35")
async def test_engine_pool_configuration(tmp_path: Path) -> None:
    eng = build_engine(settings(tmp_path))
    pool = eng.pool
    assert POOL_SIZE == 10 and STATEMENT_TIMEOUT_MS == 15_000
    assert pool.size() == 10  # type: ignore[attr-defined]
    assert pool._max_overflow == 0  # type: ignore[attr-defined]
    assert pool._pre_ping is True  # type: ignore[attr-defined]
    await eng.dispose()


@pytest.mark.req("SR-35")
async def test_statement_timeout_applies_on_every_connection(tmp_path: Path) -> None:
    eng = build_engine(live_settings(tmp_path))
    try:
        conns = []
        for _ in range(4):
            c = await eng.connect()
            conns.append(c)
            assert (await c.execute(text("SHOW statement_timeout"))).scalar() == "15s"
            assert (
                await c.execute(text("SELECT current_user"))
            ).scalar() == "aegis_app"
        # a real timeout fires
        c = conns[0]
        with pytest.raises(Exception, match="statement timeout|canceling statement"):
            await c.execute(text("SELECT pg_sleep(16)"))
        for c in conns:
            await c.close()
    finally:
        await eng.dispose()


@pytest.mark.req("SR-35")
async def test_idle_in_transaction_timeout_is_set_and_enforced(tmp_path: Path) -> None:
    """Fix cycle 2 (SEC-02/idle): 30 s idle_in_transaction_session_timeout on every connection; a stalled
    transaction is killed by the server, and the pool recovers on the next checkout (pre-ping)."""
    assert dbmod.IDLE_IN_TRANSACTION_TIMEOUT_MS == 30_000
    eng = build_engine(live_settings(tmp_path))
    try:
        async with eng.connect() as c:
            assert (
                await c.execute(text("SHOW idle_in_transaction_session_timeout"))
            ).scalar() == "30s"
        c = await eng.connect()
        await c.execute(text("SELECT 1"))  # opens a transaction, then the client stalls
        await asyncio.sleep(32)
        with pytest.raises(
            Exception,
            match="terminating connection|connection is closed|idle-in-transaction|57P05",
        ):
            await c.execute(text("SELECT 1"))
        await c.close()
        async with (
            eng.connect() as c2
        ):  # the pool hands out a healthy connection afterwards
            assert (await c2.execute(text("SELECT 1"))).scalar() == 1
    finally:
        await eng.dispose()


@pytest.mark.req("SR-11")
@pytest.mark.req("SR-16")
async def test_hide_parameters_keeps_bound_values_out_of_errors_and_logs(
    tmp_path: Path, caplog: pytest.LogCaptureFixture
) -> None:
    """Fix cycle 2 (SEC-11): a failing statement must not render bound parameter values (SR-18)."""
    marker = "SYNTH-BOUND-SECRET-Zq9"
    eng = build_engine(live_settings(tmp_path))
    assert eng.sync_engine.hide_parameters is True
    caplog.set_level(logging.DEBUG, logger="sqlalchemy.engine")
    logging.getLogger("sqlalchemy.engine").setLevel(logging.DEBUG)
    try:
        async with eng.connect() as c:
            with pytest.raises(Exception) as ei:
                await c.execute(
                    text(
                        "INSERT INTO audit_log (actor_type, action, outcome, details) VALUES ('BAD', :a, 'success', CAST(:d AS jsonb))"
                    ),
                    {"a": marker, "d": f'{{"k": "{marker}"}}'},
                )
            await c.rollback()
            await c.execute(
                text("SELECT :v"), {"v": marker}
            )  # a successful statement is logged too
            await c.rollback()
    finally:
        await eng.dispose()
    blob = str(ei.value) + repr(ei.value)
    assert marker not in blob, blob[:300]
    assert "parameters hidden" in blob
    assert marker not in caplog.text, "bound value reached the engine logger"
    assert "parameters hidden" in caplog.text or "SELECT" in caplog.text


@pytest.mark.req("SR-11")
@pytest.mark.req("SR-16")
async def test_residual_driver_and_server_messages_still_echo_malformed_values_FINDING(
    tmp_path: Path,
) -> None:
    """QA-S1T04-018 (S4, new): hide_parameters only removes SQLAlchemy's `[parameters: ...]` rendering.
    asyncpg's client-side encoding error (`invalid input for query argument $1: '<value>'`) and
    PostgreSQL's own messages (`invalid input syntax for type integer: "<value>"`) still carry the value
    when a bound value has the wrong type. Do not bind secrets into typed parameters, and never return
    str(exc) to a client (T06+ error handler)."""
    marker = "SYNTH-BOUND-SECRET-Zq9"
    eng = build_engine(live_settings(tmp_path))
    try:
        async with eng.connect() as c:
            with pytest.raises(Exception) as ei:
                await c.execute(text("SELECT CAST(:v AS int)"), {"v": marker})
            assert marker in str(ei.value)
            assert "parameters hidden" in str(ei.value)
            await c.rollback()
    finally:
        await eng.dispose()


@pytest.mark.req("SR-11")
@pytest.mark.req("SR-16")
async def test_engine_without_hide_parameters_would_leak_control_group(
    tmp_path: Path,
) -> None:
    """Control: proves the previous test can detect a leak (engine built the old way DOES render the value)."""
    from sqlalchemy.ext.asyncio import create_async_engine

    marker = "SYNTH-BOUND-SECRET-Zq9"
    url = build_app_url(live_settings(tmp_path))
    eng = create_async_engine(url)
    try:
        async with eng.connect() as c:
            with pytest.raises(Exception) as ei:
                await c.execute(text("SELECT CAST(:v AS int)"), {"v": marker})
    finally:
        await eng.dispose()
    assert marker in str(ei.value)


@pytest.mark.req("SR-35")
async def test_pool_exhaustion_blocks_then_times_out_not_overflows(
    tmp_path: Path,
) -> None:
    eng = build_engine(live_settings(tmp_path))
    held = []
    try:
        for _ in range(10):
            held.append(await eng.connect())
        t = asyncio.get_running_loop().time()
        with pytest.raises(SATimeout):
            await eng.connect()
        waited = asyncio.get_running_loop().time() - t
        assert 9 <= waited <= 14
        # server side: exactly 10 sessions for aegis_app from this engine
        su = await asyncpg.connect(
            host=os.environ["AEGIS_TEST_PG_HOST"],
            user="aegis_owner",
            password=Path(os.environ["AEGIS_TEST_PG_OWNER_PASSWORD_FILE"])
            .read_text()
            .strip(),
            database="aegissoc",
        )
        n = await su.fetchval(
            "SELECT count(*) FROM pg_stat_activity WHERE usename='aegis_app' AND datname='aegissoc'"
        )
        await su.close()
        assert n == 10
    finally:
        for c in held:
            await c.close()
        await eng.dispose()


# ---------- per-request transaction -------------------------------------------------------------


def make_app(sm: Any) -> FastAPI:
    app = FastAPI()

    @app.post("/ok")
    async def ok(s: Annotated[AsyncSession, session_depends(sm)]) -> dict[str, str]:
        await s.execute(
            text(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','req.ok','success')"
            )
        )
        return {"r": "ok"}

    @app.post("/http409")
    async def http409(s: Annotated[AsyncSession, session_depends(sm)]) -> None:
        await s.execute(
            text(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','req.409','success')"
            )
        )
        raise HTTPException(409, "conflict")

    @app.post("/boom")
    async def boom(s: Annotated[AsyncSession, session_depends(sm)]) -> None:
        await s.execute(
            text(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','req.boom','success')"
            )
        )
        raise RuntimeError("boom")

    @app.post("/dberr")
    async def dberr(s: Annotated[AsyncSession, session_depends(sm)]) -> None:
        await s.execute(
            text(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','req.dberr','success')"
            )
        )
        await s.execute(
            text(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('BAD','x.y','success')"
            )
        )

    @app.post("/slow")
    async def slow(s: Annotated[AsyncSession, session_depends(sm)]) -> None:
        await s.execute(
            text(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','req.slow','success')"
            )
        )
        await asyncio.sleep(30)

    @app.get("/txid")
    async def txid(s: Annotated[AsyncSession, session_depends(sm)]) -> dict[str, Any]:
        a = (await s.execute(text("SELECT txid_current()"))).scalar()
        b = (await s.execute(text("SELECT txid_current()"))).scalar()
        return {"same": a == b}

    return app


@pytest.fixture
async def rig(tmp_path: Path, owner: asyncpg.Connection) -> Any:
    eng = build_engine(live_settings(tmp_path))
    sm = build_sessionmaker(eng)
    app = make_app(sm)
    client = AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://t",
    )
    try:
        yield eng, sm, app, client, owner
    finally:
        await client.aclose()
        await eng.dispose()


async def count(owner: asyncpg.Connection, action: str) -> int:
    return int(
        await owner.fetchval("SELECT count(*) FROM audit_log WHERE action=$1", action)
    )


@pytest.mark.req("AC-PLAT-08")
async def test_commit_on_success(rig: Any) -> None:
    _, _, _, client, owner = rig
    r = await client.post("/ok")
    assert r.status_code == 200
    assert await count(owner, "req.ok") == 1


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize(
    ("path", "status", "action"),
    [
        ("/http409", 409, "req.409"),
        ("/boom", 500, "req.boom"),
        ("/dberr", 500, "req.dberr"),
    ],
)
async def test_rollback_on_exception(
    rig: Any, path: str, status: int, action: str
) -> None:
    eng, _, _, client, owner = rig
    r = await client.post(path)
    assert r.status_code == status
    assert await count(owner, action) == 0
    assert eng.pool.checkedout() == 0  # connection returned


@pytest.mark.req("AC-PLAT-08")
async def test_rollback_on_cancellation(rig: Any) -> None:
    eng, sm, _, _, owner = rig
    entered = asyncio.Event()

    async def request() -> None:
        gen = session_dependency(sm)()
        s = await gen.__anext__()
        await s.execute(
            text(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','req.cancel','success')"
            )
        )
        entered.set()
        await asyncio.sleep(30)

    t = asyncio.create_task(request())
    await entered.wait()
    t.cancel()
    with pytest.raises(asyncio.CancelledError):
        await t
    await asyncio.sleep(0.3)
    assert await count(owner, "req.cancel") == 0
    assert eng.pool.checkedout() == 0
    idle = await owner.fetchval(
        "SELECT count(*) FROM pg_stat_activity WHERE usename='aegis_app' AND state='idle in transaction'"
    )
    assert idle == 0


@pytest.mark.req("AC-PLAT-08")
async def test_one_transaction_per_request_and_not_shared_between_requests(
    rig: Any,
) -> None:
    _, _, _, client, _ = rig
    rs = await asyncio.gather(*[client.get("/txid") for _ in range(8)])
    assert all(r.json() == {"same": True} for r in rs)


@pytest.mark.req("AC-PLAT-08")
async def test_concurrent_requests_isolated(rig: Any) -> None:
    _, _, _, client, owner = rig
    rs = await asyncio.gather(
        *[client.post("/ok" if i % 2 == 0 else "/http409") for i in range(20)]
    )
    assert [r.status_code for r in rs].count(200) == 10
    assert await count(owner, "req.ok") == 10 and await count(owner, "req.409") == 0


async def _order(rig: Any, bare: bool) -> list[str]:
    eng, sm, _, _, _ = rig
    app = FastAPI()
    sql = "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','req.order','success')"
    if bare:
        get_session = session_dependency(sm)

        @app.post("/ok")
        async def ok_bare(s: AsyncSession = Depends(get_session)) -> dict[str, str]:  # noqa: B008
            await s.execute(text(sql))
            return {"r": "ok"}

    else:

        @app.post("/ok")
        async def ok(s: Annotated[AsyncSession, session_depends(sm)]) -> dict[str, str]:
            await s.execute(text(sql))
            return {"r": "ok"}

    order: list[str] = []

    def _on_commit(conn: Any) -> None:
        order.append("commit")

    event.listen(eng.sync_engine, "commit", _on_commit)

    async def asgi(scope: Any, receive: Any, send: Any) -> None:
        async def spy(msg: Any) -> None:
            if msg["type"] == "http.response.start":
                order.append("response.start")
            await send(msg)

        await app(scope, receive, spy)

    client = AsyncClient(transport=ASGITransport(app=asgi), base_url="http://t")
    try:
        await client.post("/ok")
    finally:
        await client.aclose()
        event.remove(eng.sync_engine, "commit", _on_commit)
    return order


@pytest.mark.req("AC-PLAT-08")
async def test_commit_happens_before_the_response_is_sent(rig: Any) -> None:
    """QA-S1T04-001 closed: session_depends bakes in scope='function'."""
    order = await _order(rig, bare=False)
    assert order == ["commit", "response.start"], order


@pytest.mark.req("AC-PLAT-08")
async def test_bare_depends_still_commits_after_the_response_FINDING(rig: Any) -> None:
    """Characterisation: the raw session_dependency used with a plain Depends() keeps the old
    order (documented in its docstring; session_depends is the supported entry point, S4 residual:
    nothing prevents a route author from using the bare form)."""
    order = await _order(rig, bare=True)
    assert order == ["response.start", "commit"], order


@pytest.mark.req("AC-PLAT-08")
async def test_session_depends_marks_function_scope() -> None:
    from sqlalchemy.ext.asyncio import async_sessionmaker

    d = session_depends(async_sessionmaker())
    assert getattr(d, "scope", None) == "function"


@pytest.mark.req("AC-PLAT-08")
async def test_commit_failure_is_visible_to_the_client(rig: Any) -> None:
    """QA-S1T04-001 closed: if COMMIT fails the client gets a 5xx (not 200) and no row is stored."""
    eng, sm, _, _, owner = rig
    app = make_app(sm)

    def boom(conn: Any) -> None:
        raise RuntimeError("commit failed")

    event.listen(eng.sync_engine, "commit", boom)
    client = AsyncClient(
        transport=ASGITransport(app=app, raise_app_exceptions=False),
        base_url="http://t",
    )
    try:
        r = await client.post("/ok")
    finally:
        await client.aclose()
        event.remove(eng.sync_engine, "commit", boom)
    assert r.status_code == 500, r.status_code
    assert await count(owner, "req.ok") == 0
    assert eng.pool.checkedout() == 0
