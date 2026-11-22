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

        # step 4: downgrade base, objects gone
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
