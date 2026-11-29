"""Alembic env.py behaviour and the section-6 migration cycle, independently asserted. QA-written."""

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import asyncpg
import pytest
from aegissoc.core import db as dbmod
from conftest import connect

pytestmark = pytest.mark.asyncio

API_DIR = Path(dbmod.__file__).resolve().parents[3]
WRONG = "WRONG-pw-QA-Zq9"  # synthetic


def pg_env(owner_file: Path | None) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
    env["AEGIS_ENV"] = "ci"
    env["AEGIS_DATABASE_URL"] = (
        f"postgresql+asyncpg://aegis_app@{os.environ.get('AEGIS_TEST_PG_HOST', '127.0.0.1')}:5432/aegissoc"
    )
    if owner_file is not None:
        env["AEGIS_DATABASE_OWNER_PASSWORD_FILE"] = str(owner_file)
    return env


def alembic(
    *args: str, owner_file: Path | None, extra: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    env = pg_env(owner_file) | (extra or {})
    return subprocess.run(
        [sys.executable, "-m", "alembic", *args],
        cwd=API_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


def real_owner_file() -> Path:
    if not os.environ.get("AEGIS_TEST_PG_OWNER_PASSWORD_FILE"):
        pytest.skip("no disposable DB")
    return Path(os.environ["AEGIS_TEST_PG_OWNER_PASSWORD_FILE"])


@pytest.mark.req("AC-PLAT-08")
async def test_offline_mode_is_refused_and_no_sql_is_emitted() -> None:
    r = alembic("upgrade", "head", "--sql", owner_file=None)
    assert r.returncode != 0
    assert "offline migrations are not supported" in r.stderr
    assert (
        "CREATE TABLE" not in r.stdout
        and "CREATE" not in r.stderr.split("RuntimeError")[0][-0:]
    )
    r2 = alembic("upgrade", "head", "--sql", owner_file=real_owner_file())
    assert r2.returncode != 0 and "CREATE TABLE" not in r2.stdout


@pytest.mark.req("SR-16")
async def test_fails_fast_without_owner_file_before_any_connection() -> None:
    r = alembic("upgrade", "head", owner_file=None)
    assert r.returncode != 0
    assert "AEGIS_DATABASE_OWNER_PASSWORD_FILE" in r.stderr
    # unreachable host: the error must be the config one, i.e. no connection attempt happened
    r = alembic(
        "upgrade",
        "head",
        owner_file=None,
        extra={
            "AEGIS_DATABASE_URL": "postgresql+asyncpg://aegis_app@203.0.113.1:5432/aegissoc"
        },
    )
    assert "AEGIS_DATABASE_OWNER_PASSWORD_FILE" in r.stderr
    assert "203.0.113.1" not in r.stderr or "OWNER_PASSWORD_FILE" in r.stderr


@pytest.mark.req("SR-16")
async def test_wrong_password_error_does_not_leak_it(tmp_path: Path) -> None:
    real_owner_file()
    f = tmp_path / "wrong"
    f.write_text(WRONG)
    r = alembic("upgrade", "head", owner_file=f)
    assert r.returncode != 0
    blob = r.stdout + r.stderr
    assert WRONG not in blob
    real = real_owner_file().read_text().strip()
    assert real not in blob
    assert "password authentication failed" in blob


@pytest.mark.req("SR-16")
async def test_real_password_never_in_output_or_process_state(tmp_path: Path) -> None:
    real = real_owner_file()
    secret = real.read_text().strip()
    # in-process run so sys.argv / os.environ of the migrating process can be inspected afterwards
    code = (
        "import json,os,sys;from alembic.config import main;"
        "main(argv=['upgrade','head']);"
        "print('STATE'+json.dumps({'argv':sys.argv,'env':dict(os.environ)}))"
    )
    r = subprocess.run(  # noqa: ASYNC221  deliberate: single blocking child, nothing else runs on the loop
        [sys.executable, "-c", code],
        cwd=API_DIR,
        env=pg_env(real),
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    assert secret not in r.stdout.replace("STATE", "") and secret not in r.stderr
    state = r.stdout[r.stdout.index("STATE") + 5 :]
    assert secret not in state
    assert json.loads(state)["env"]["AEGIS_DATABASE_OWNER_PASSWORD_FILE"] == str(real)
    # verbose engine logging must not print it either
    r2 = alembic(
        "upgrade",
        "head",
        "-x",
        "dummy=1",
        owner_file=real,
        extra={"SQLALCHEMY_WARN_20": "1"},
    )
    assert secret not in r2.stdout + r2.stderr


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_migration_guard_refuses_other_roles() -> None:
    spec = importlib.util.spec_from_file_location(
        "m0001", API_DIR / "src/aegissoc/migrations/versions/0001_platform.py"
    )
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    for role in ("aegis_app", "postgres"):
        c = await connect(role)
        try:
            with pytest.raises(asyncpg.PostgresError, match="must run as aegis_owner"):
                await c.execute(mod._GUARD)
        finally:
            await c.close()
    c = await connect("aegis_owner")
    try:
        await c.execute(mod._GUARD)
    finally:
        await c.close()


async def snapshot(c: asyncpg.Connection) -> dict[str, Any]:
    q = {
        "rel": "SELECT relname, relkind::text, relacl::text, pg_get_userbyid(relowner) FROM pg_class WHERE relnamespace='public'::regnamespace ORDER BY 1",
        "proc": "SELECT p.proname, p.proacl::text, p.prosecdef FROM pg_proc p WHERE p.pronamespace='public'::regnamespace AND NOT EXISTS (SELECT 1 FROM pg_depend d WHERE d.objid=p.oid AND d.deptype='e') ORDER BY 1",
        "trg": "SELECT tgname, tgenabled::text FROM pg_trigger WHERE NOT tgisinternal ORDER BY 1",
        "type": "SELECT typname FROM pg_type WHERE typnamespace='public'::regnamespace AND typname NOT LIKE '\\_%' AND typtype <> 'b' ORDER BY 1",
        "ext": "SELECT extname FROM pg_extension ORDER BY 1",
        "con": "SELECT conname FROM pg_constraint WHERE connamespace='public'::regnamespace ORDER BY 1",
        "nsp": "SELECT nspname, nspacl::text FROM pg_namespace WHERE nspname='public'",
        "db": "SELECT datacl::text FROM pg_database WHERE datname='aegissoc'",
        "dacl": "SELECT count(*) FROM pg_default_acl",
        "rules": "SELECT count(*) FROM pg_rewrite r JOIN pg_class c ON c.oid=r.ev_class WHERE c.relnamespace='public'::regnamespace",
    }
    return {k: [tuple(r.values()) for r in await c.fetch(v)] for k, v in q.items()}


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_zz_downgrade_refusal_covers_each_table_separately() -> None:
    """The refusal must trigger on rows in users alone and on rows in audit_log alone, and an
    empty database downgrades without any opt-in (then is restored to head)."""
    f = real_owner_file()
    c = await connect("aegis_owner")
    try:
        assert alembic("upgrade", "head", owner_file=f).returncode == 0
        await c.execute("TRUNCATE public.audit_log, public.users")
        await c.execute(
            "INSERT INTO users (id, username, display_name, password_hash, role, password_changed_at)"
            " VALUES (gen_random_uuid(), 'only.user', 'd', 'h', 'viewer', now())"
        )
        r = alembic("downgrade", "base", owner_file=f)
        assert r.returncode != 0 and "refused" in r.stderr, r.stderr
        assert await c.fetchval("SELECT count(*) FROM users") == 1
        assert (
            "only.user" not in r.stderr and "only.user" not in r.stdout
        )  # no row data in the message
        await c.execute("TRUNCATE public.users")
        await c.execute(
            "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','only.audit','success')"
        )
        r = alembic("downgrade", "base", owner_file=f)
        assert r.returncode != 0 and "refused" in r.stderr, r.stderr
        assert "only.audit" not in r.stderr and "only.audit" not in r.stdout
        assert await c.fetchval("SELECT count(*) FROM audit_log") == 1
        await c.execute("TRUNCATE public.audit_log")
        assert (
            alembic("downgrade", "base", owner_file=f).returncode == 0
        )  # empty: no opt-in needed
        assert alembic("upgrade", "head", owner_file=f).returncode == 0
    finally:
        await c.close()


async def _race_downgrade(
    table_sql: str, expect_refused: bool, hold: float = 3.0
) -> None:
    """QA-S1T04-016b: a writer holds an UNCOMMITTED row while `alembic downgrade base` starts. The new
    ACCESS EXCLUSIVE lock must make the downgrade WAIT, and after the writer commits its emptiness
    check must see the row and refuse (before the fix: check saw an empty table, DROP then waited and
    silently destroyed the committed row)."""
    import asyncio
    import time

    f = real_owner_file()
    c = await connect("aegis_owner")
    try:
        assert alembic("upgrade", "head", owner_file=f).returncode == 0
        await c.execute("TRUNCATE public.audit_log, public.users")
        tx = c.transaction()
        await tx.start()
        await c.execute(table_sql)  # uncommitted
        proc = subprocess.Popen(  # noqa: ASYNC220  deliberate: child is polled while the loop holds a tx open
            [sys.executable, "-m", "alembic", "downgrade", "base"],
            cwd=API_DIR,
            env=pg_env(f),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            t0 = time.monotonic()
            while time.monotonic() - t0 < hold:
                assert proc.poll() is None, (
                    "downgrade finished while a writer held an uncommitted row"
                )
                await asyncio.sleep(0.2)
            await tx.commit()
            _out, err = await asyncio.get_running_loop().run_in_executor(
                None, proc.communicate
            )
        finally:
            if proc.poll() is None:
                proc.kill()
        if expect_refused:
            assert proc.returncode != 0 and "refused" in err, err
        n = await c.fetchval(
            "SELECT (SELECT count(*) FROM public.users) + (SELECT count(*) FROM public.audit_log)"
        )
        assert n == 1, "committed row was destroyed"
    finally:
        await c.execute("TRUNCATE public.audit_log, public.users") if await c.fetchval(
            "SELECT to_regclass('public.users') IS NOT NULL"
        ) else None
        await c.close()
        assert alembic("upgrade", "head", owner_file=f).returncode == 0


@pytest.mark.req("AC-PLAT-08")
async def test_zz_downgrade_waits_for_inflight_writer_users() -> None:
    await _race_downgrade(
        "INSERT INTO users (id, username, display_name, password_hash, role, password_changed_at)"
        " VALUES (gen_random_uuid(), 'race.user', 'd', 'h', 'viewer', now())",
        True,
    )


@pytest.mark.req("AC-PLAT-08")
async def test_zz_downgrade_waits_for_inflight_writer_audit() -> None:
    await _race_downgrade(
        "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','race.audit','success')",
        True,
    )


@pytest.mark.req("AC-PLAT-08")
async def test_zz_downgrade_lock_is_released_after_refusal() -> None:
    """A refused downgrade must not leave a lock behind: the app can insert right after."""
    f = real_owner_file()
    c = await connect("aegis_owner")
    try:
        assert alembic("upgrade", "head", owner_file=f).returncode == 0
        await c.execute(
            "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','lock.rel','success')"
        )
        r = alembic("downgrade", "base", owner_file=f)
        assert r.returncode != 0
        a = await connect("aegis_app")
        try:
            import asyncio

            await asyncio.wait_for(
                a.execute(
                    "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','lock.after','success')"
                ),
                5,
            )
        finally:
            await a.close()
        assert (
            await c.fetchval(
                "SELECT count(*) FROM pg_locks WHERE mode='AccessExclusiveLock' AND relation IN ('public.users'::regclass,'public.audit_log'::regclass)"
            )
            == 0
        )
    finally:
        await c.execute("TRUNCATE public.audit_log, public.users")
        await c.close()


@pytest.mark.req("AC-PLAT-08")
async def test_zz_downgrade_restores_temp_privilege_and_temp_works_for_app() -> None:
    f = real_owner_file()
    c = await connect("aegis_owner")
    try:
        assert alembic("upgrade", "head", owner_file=f).returncode == 0
        await c.execute("TRUNCATE public.audit_log, public.users")
        assert alembic("downgrade", "base", owner_file=f).returncode == 0
        assert (
            await c.fetchval(
                "SELECT has_database_privilege('aegis_app', 'aegissoc', 'TEMPORARY')"
            )
            is True
        )
        a = await connect("aegis_app")
        try:
            await a.execute("CREATE TEMP TABLE qa_tmp (i int)")  # allowed again at base
        finally:
            await a.close()
        assert alembic("upgrade", "head", owner_file=f).returncode == 0
        a = await connect("aegis_app")
        try:
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await a.execute(
                    "CREATE TEMP TABLE qa_tmp2 (i int)"
                )  # revoked again at head
        finally:
            await a.close()
    finally:
        await c.close()


@pytest.mark.req("AC-PLAT-08")
async def test_zz_full_cycle_with_independent_inventory(tmp_path: Path) -> None:
    f = real_owner_file()
    c = await connect("aegis_owner")
    try:
        assert alembic("upgrade", "head", owner_file=f).returncode == 0
        assert alembic("upgrade", "head", owner_file=f).returncode == 0  # idempotent
        head1 = await snapshot(c)
        # populated downgrade (owner path): drops the audit data too (documented residual)
        await c.execute(
            "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','x.y','success')"
        )
        assert alembic("check", owner_file=f).returncode == 0
        # populated downgrade is REFUSED without the exact opt-in, and changes nothing
        r = alembic("downgrade", "base", owner_file=f)
        assert r.returncode != 0 and "refused" in r.stderr, r.stderr
        assert await snapshot(c) == head1
        assert await c.fetchval("SELECT count(*) FROM audit_log") == 1
        # opt-in values that are not exactly "1" do not count
        for bad in ("", "0", "true", "yes", "1 ", " 1", "01", "11", "TRUE", "on"):
            r = alembic(
                "downgrade",
                "base",
                owner_file=f,
                extra={"AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE": bad},
            )
            assert r.returncode != 0 and "refused" in r.stderr, repr(bad)
            assert await c.fetchval("SELECT count(*) FROM audit_log") == 1, repr(bad)
        # unrelated variables do not count
        for name in (
            "ALLOW_DESTRUCTIVE_DOWNGRADE",
            "AEGIS_ALLOW_DESTRUCTIVE",
            "AEGIS_FORCE",
            "AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE_",
        ):
            r = alembic("downgrade", "base", owner_file=f, extra={name: "1"})
            assert r.returncode != 0, name
        assert await snapshot(c) == head1
        r = alembic(
            "downgrade",
            "base",
            owner_file=f,
            extra={"AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE": "1"},
        )
        assert r.returncode == 0, r.stderr
        base1 = await snapshot(c)
        assert base1["rel"] == [
            ("alembic_version", "r", None, "aegis_owner"),
            ("alembic_version_pkc", "i", None, "aegis_owner"),
        ]
        assert (
            base1["proc"] == []
            and base1["trg"] == []
            and base1["type"] == [("alembic_version",)]
            and base1["con"] == [("alembic_version_pkc",)]
        )
        assert base1["ext"] == [("plpgsql",)] and base1["rules"] == [(0,)]
        assert base1["nsp"] == head1["nsp"] and base1["dacl"] == [(0,)]

        # re-validation 2 (QA-S1T04-016a closed): downgrade restores TEMPORARY to PUBLIC, so the database ACL
        # at base equals the pre-upgrade one. Pre-upgrade value derived independently from
        # infrastructure/compose/postgres/init/01-roles.sh (CREATE DATABASE OWNER aegis_owner; REVOKE CONNECT
        # FROM PUBLIC leaves PUBLIC=T; GRANT CONNECT to both roles); compared as a set (entry order differs).
        def acl(snap: dict[str, Any]) -> set[str]:
            return set(snap["db"][0][0].strip("{}").split(","))

        assert acl(base1) == {
            "=T/aegis_owner",
            "aegis_owner=CTc/aegis_owner",
            "aegis_app=c/aegis_owner",
        }
        assert acl(head1) == {
            "aegis_owner=CTc/aegis_owner",
            "aegis_app=c/aegis_owner",
        }  # PUBLIC has no TEMP at head
        # second downgrade at base is a no-op
        assert alembic("downgrade", "base", owner_file=f).returncode == 0
        assert alembic("upgrade", "head", owner_file=f).returncode == 0
        head2 = await snapshot(c)
        assert head2 == head1
        assert alembic("downgrade", "base", owner_file=f).returncode == 0
        assert await snapshot(c) == base1
        assert alembic("upgrade", "head", owner_file=f).returncode == 0
        assert await snapshot(c) == head1
        assert alembic("check", owner_file=f).returncode == 0
        # the app role works again after re-upgrade
        a = await connect("aegis_app")
        try:
            await a.execute(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','after.cycle','success')"
            )
            with pytest.raises(asyncpg.InsufficientPrivilegeError):
                await a.execute("DELETE FROM audit_log")
        finally:
            await a.close()
    finally:
        await c.close()
