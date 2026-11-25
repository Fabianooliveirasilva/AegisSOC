"""Migration validation cycle (protocol section 6) for 0001_platform: S1-T04, AC-PLAT-08.

``make test-db-migrate-cycle`` runs test-db-up, then this package, then test-db-down. The
sequence here: upgrade head, assert, downgrade base, assert gone, upgrade head, assert again.
Always ends at head so the other integration tests are unaffected.
"""

import asyncio
import subprocess
import time

import pytest
from pgtools import (
    API_DIR,
    INSUFFICIENT_PRIVILEGE,
    Db,
    PgEnv,
    assert_platform_absent,
    assert_platform_schema,
    raises_pg,
)


@pytest.mark.req("AC-PLAT-08")
async def test_upgrade_assert_downgrade_assert_upgrade_assert(migrated: PgEnv) -> None:
    owner = await migrated.connect("aegis_owner")
    try:
        # step 2/3: upgrade head already applied by the `migrated` fixture
        await assert_platform_schema(owner)

        # step 4: downgrade base, objects gone. Other tests leave rows behind: the guard must
        # refuse until the tables are empty, no opt-in needed once they are (empty path).
        await owner.execute("TRUNCATE public.audit_log, public.users")
        result = migrated.alembic("downgrade", "base")
        assert result.returncode == 0, result.stderr
        await assert_platform_absent(owner)

        # step 5: upgrade again, assert again, including the immutability behaviour
        result = migrated.alembic("upgrade", "head")
        assert result.returncode == 0, result.stderr
        await assert_platform_schema(owner)
    finally:
        await owner.close()

    app: Db = await migrated.connect("aegis_app")
    try:
        await app.execute(
            "INSERT INTO public.audit_log (actor_type, action, outcome) "
            "VALUES ('system', 'cycle.check', 'success')"
        )
        with raises_pg(INSUFFICIENT_PRIVILEGE):
            await app.execute("DELETE FROM public.audit_log")
    finally:
        await app.close()


@pytest.mark.req("AC-PLAT-08")
async def test_models_match_the_migrated_schema(migrated: PgEnv) -> None:
    """`alembic check` compares Base.metadata (the ORM models) with the live schema."""
    result = migrated.alembic("check")
    assert result.returncode == 0, result.stdout + result.stderr


@pytest.mark.req("SR-16")
async def test_migration_refuses_to_run_without_the_owner_password(migrated: PgEnv) -> None:
    result = migrated.alembic("upgrade", "head", with_owner_password=False)
    assert result.returncode != 0
    assert "AEGIS_DATABASE_OWNER_PASSWORD_FILE" in result.stderr


async def _seed_one_row(owner: Db) -> None:
    await owner.execute(
        "INSERT INTO public.audit_log (actor_type, action, outcome) "
        "VALUES ('system', 'secret.marker', 'success')"
    )


@pytest.mark.req("AC-PLAT-08")
async def test_downgrade_refuses_when_tables_hold_rows_and_echoes_no_data(
    migrated: PgEnv,
) -> None:
    owner = await migrated.connect("aegis_owner")
    try:
        await owner.execute("TRUNCATE public.audit_log, public.users")
        await _seed_one_row(owner)
        result = migrated.alembic("downgrade", "base")
        assert result.returncode != 0
        assert "AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE" in result.stderr
        assert "secret.marker" not in result.stdout + result.stderr
        await assert_platform_schema(owner)  # nothing dropped
        assert await owner.fetchval("SELECT count(*) FROM public.audit_log") == 1
        # users alone is enough to refuse as well
        await owner.execute("TRUNCATE public.audit_log")
        await owner.execute(
            "INSERT INTO public.users (id, username, display_name, password_hash, role, "
            "password_changed_at) "
            "VALUES (gen_random_uuid(), 'only.user', 'X', 'h', 'viewer', now())"
        )
        assert migrated.alembic("downgrade", "base").returncode != 0
        await owner.execute("TRUNCATE public.users")
    finally:
        await owner.close()


@pytest.mark.req("AC-PLAT-08")
async def test_downgrade_proceeds_with_the_explicit_opt_in(migrated: PgEnv) -> None:
    owner = await migrated.connect("aegis_owner")
    try:
        await owner.execute("TRUNCATE public.audit_log, public.users")
        await _seed_one_row(owner)
        # unset, or any value other than the exact "1", is not an opt-in (QA-S1T04 D03)
        result = migrated.alembic("downgrade", "base")
        assert result.returncode != 0
        for value in ("", "0", "true", "yes", "1 ", " 1", "01", "11", "on"):
            result = migrated.alembic("downgrade", "base", opt_in_value=value)
            assert result.returncode != 0, f"{value!r} was taken as an opt-in"
            assert "AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE" in result.stderr
        await assert_platform_schema(owner)
        result = migrated.alembic("downgrade", "base", allow_destructive=True)
        assert result.returncode == 0, result.stderr
        await assert_platform_absent(owner)
        result = migrated.alembic("upgrade", "head")
        assert result.returncode == 0, result.stderr
        await assert_platform_schema(owner)
    finally:
        await owner.close()


_INFLIGHT_ROWS = {
    "users": (
        "INSERT INTO public.users (id, username, display_name, password_hash, role, "
        "password_changed_at) VALUES (gen_random_uuid(), 'race.user', 'X', 'h', 'viewer', now())"
    ),
    "audit_log": (
        "INSERT INTO public.audit_log (actor_type, action, outcome) "
        "VALUES ('system', 'race.audit', 'success')"
    ),
}


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("table", sorted(_INFLIGHT_ROWS))
async def test_downgrade_waits_for_an_inflight_writer_and_then_refuses(
    migrated: PgEnv, table: str
) -> None:
    """The downgrade takes ACCESS EXCLUSIVE before its emptiness check: it must wait for a
    writer holding an uncommitted row, then see the committed row and refuse. Without the lock
    (or with a lock that does not block writers) the check sees an empty table and the DROP
    later destroys the committed row (QA-S1T04-016b; QA-S1T04-021: A12, A13)."""
    owner = await migrated.connect("aegis_owner")
    writer = await migrated.connect("aegis_app")
    proc: subprocess.Popen[str] | None = None
    try:
        await owner.execute("TRUNCATE public.audit_log, public.users")
        await writer.execute("BEGIN")
        await writer.execute(_INFLIGHT_ROWS[table])  # uncommitted
        proc = subprocess.Popen(  # noqa: S603  fixed argv, no shell
            migrated.alembic_argv("downgrade", "base"),
            cwd=API_DIR,
            env=migrated.alembic_env(),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        deadline = time.monotonic() + 3.0
        while time.monotonic() < deadline:
            assert proc.poll() is None, "downgrade did not wait for the uncommitted writer"
            await asyncio.sleep(0.2)
        await writer.execute("COMMIT")
        _, err = await asyncio.get_running_loop().run_in_executor(None, proc.communicate, None, 60)
        assert proc.returncode != 0, "downgrade went ahead although a row was committed"
        assert "AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE" in err
        await assert_platform_schema(owner)
        assert await owner.fetchval(f"SELECT count(*) FROM public.{table}") == 1  # noqa: S608
    finally:
        if proc is not None and proc.poll() is None:
            proc.kill()
            proc.wait()
        await writer.close()
        if await owner.fetchval("SELECT to_regclass('public.users') IS NOT NULL"):
            await owner.execute("TRUNCATE public.audit_log, public.users")
        await owner.close()
        result = migrated.alembic("upgrade", "head")
        assert result.returncode == 0, result.stderr
