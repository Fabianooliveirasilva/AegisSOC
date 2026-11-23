"""Migration validation cycle (protocol section 6) for 0001_platform: S1-T04, AC-PLAT-08.

``make test-db-migrate-cycle`` runs test-db-up, then this package, then test-db-down. The
sequence here: upgrade head, assert, downgrade base, assert gone, upgrade head, assert again.
Always ends at head so the other integration tests are unaffected.
"""

import pytest
from pgtools import (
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
        # a value other than the exact "1" is not an opt-in
        result = migrated.alembic("downgrade", "base")
        assert result.returncode != 0
        result = migrated.alembic("downgrade", "base", allow_destructive=True)
        assert result.returncode == 0, result.stderr
        await assert_platform_absent(owner)
        result = migrated.alembic("upgrade", "head")
        assert result.returncode == 0, result.stderr
        await assert_platform_schema(owner)
    finally:
        await owner.close()
