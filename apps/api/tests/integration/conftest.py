"""Integration fixtures: the disposable test database only (protocol section 6).

Connection details come from ``make test-db-env`` (``AEGIS_TEST_PG_*``). Without them every
test in this package is skipped cleanly, unless ``AEGIS_REQUIRE_DB=1`` (set by
``make test-db-migrate-cycle``): then a missing configuration is a failure, so the cycle can
never pass vacuously. Passwords are read from the throwaway secret files
named there and are never printed. These tests never target the persistent project.
"""

import os
from collections.abc import AsyncIterator
from pathlib import Path

import pytest
import pytest_asyncio
from pgtools import REQUIRED, Db, PgEnv


@pytest.fixture(scope="session")
def pg() -> PgEnv:
    missing = [name for name in REQUIRED if not os.environ.get(name)]
    if missing and os.environ.get("AEGIS_REQUIRE_DB") == "1":
        pytest.fail(f"AEGIS_REQUIRE_DB=1 but not configured: {', '.join(missing)}", pytrace=False)
    if missing:
        pytest.skip("disposable test DB not configured (run via make test-db-migrate-cycle)")
    return PgEnv(
        host=os.environ["AEGIS_TEST_PG_HOST"],
        port=int(os.environ["AEGIS_TEST_PG_PORT"]),
        database=os.environ["AEGIS_TEST_PG_DB"],
        owner_password_file=Path(os.environ["AEGIS_TEST_PG_OWNER_PASSWORD_FILE"]),
        app_password_file=Path(os.environ["AEGIS_TEST_PG_APP_PASSWORD_FILE"]),
    )


@pytest.fixture(scope="session")
def migrated(pg: PgEnv) -> PgEnv:
    """Database at head. Idempotent; never downgrades (the cycle test does that itself)."""
    result = pg.alembic("upgrade", "head")
    assert result.returncode == 0, result.stderr
    return pg


@pytest_asyncio.fixture
async def owner(migrated: PgEnv) -> AsyncIterator[Db]:
    db = await migrated.connect("aegis_owner")
    # Disposable DB: start every test from empty tables (owner TRUNCATE is permitted).
    await db.execute("TRUNCATE public.audit_log, public.users")
    try:
        yield db
    finally:
        await db.close()


@pytest_asyncio.fixture
async def app(migrated: PgEnv, owner: Db) -> AsyncIterator[Db]:
    db = await migrated.connect("aegis_app")
    try:
        yield db
    finally:
        await db.close()
