"""Independent QA harness for S1-T04 (database + migration 0001_platform).

Black-box and written without reusing the implementer's pgtools. Talks to the DISPOSABLE test
database only (compose project aegissoc-test) through asyncpg. Connection values come from
``make test-db-env`` as AEGIS_TEST_PG_* variables; without them every test is skipped.
The superuser password of the throwaway cluster is read from the sibling secret file; it is used
only to prove that the triggers also fire under session_replication_role = replica.
Passwords are never printed.
"""

import os
from collections.abc import AsyncIterator
from pathlib import Path

import asyncpg
import pytest
import pytest_asyncio

REQ = (
    "AEGIS_TEST_PG_HOST",
    "AEGIS_TEST_PG_OWNER_PASSWORD_FILE",
    "AEGIS_TEST_PG_APP_PASSWORD_FILE",
)


def _secret(var: str, sibling: str | None = None) -> str:
    p = Path(os.environ[var])
    if sibling:
        p = p.parent / sibling
    return p.read_text().strip()


def host() -> str:
    missing = [v for v in REQ if not os.environ.get(v)]
    if missing:
        pytest.skip("disposable test DB not configured (make test-db-env)")
    h = os.environ["AEGIS_TEST_PG_HOST"]
    return h


async def connect(role: str) -> asyncpg.Connection:
    h = host()
    if role == "aegis_owner":
        pw = _secret("AEGIS_TEST_PG_OWNER_PASSWORD_FILE")
    elif role == "aegis_app":
        pw = _secret("AEGIS_TEST_PG_APP_PASSWORD_FILE")
    else:
        pw = _secret("AEGIS_TEST_PG_OWNER_PASSWORD_FILE", "postgres_superuser_password")
    return await asyncpg.connect(
        host=h,
        port=int(os.environ.get("AEGIS_TEST_PG_PORT", "5432")),
        user=role,
        password=pw,
        database=os.environ.get("AEGIS_TEST_PG_DB", "aegissoc"),
    )


@pytest_asyncio.fixture
async def owner() -> AsyncIterator[asyncpg.Connection]:
    c = await connect("aegis_owner")
    # the DB must be at head; tables are emptied (owner TRUNCATE is allowed by design)
    await c.execute("TRUNCATE public.audit_log, public.users")
    try:
        yield c
    finally:
        await c.close()


@pytest_asyncio.fixture
async def app(owner: asyncpg.Connection) -> AsyncIterator[asyncpg.Connection]:
    c = await connect("aegis_app")
    try:
        yield c
    finally:
        await c.close()


@pytest_asyncio.fixture
async def su() -> AsyncIterator[asyncpg.Connection]:
    c = await connect("postgres")
    try:
        yield c
    finally:
        await c.close()


@pytest.fixture(scope="session", autouse=True)
def _ensure_head() -> None:
    """The suite assumes the disposable DB is at head (a failed cycle test could leave it at base)."""
    import subprocess
    import sys

    if not os.environ.get("AEGIS_TEST_PG_HOST"):
        return
    api_dir = Path(os.environ.get("AEGIS_QA_API_DIR", ""))
    if not api_dir.is_dir():
        return
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith("AEGIS_") or k.startswith("AEGIS_TEST_")
    }
    env["AEGIS_ENV"] = "ci"
    env["AEGIS_DATABASE_URL"] = (
        f"postgresql+asyncpg://aegis_app@{os.environ['AEGIS_TEST_PG_HOST']}:5432/aegissoc"
    )
    env["AEGIS_DATABASE_OWNER_PASSWORD_FILE"] = os.environ[
        "AEGIS_TEST_PG_OWNER_PASSWORD_FILE"
    ]
    subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=api_dir,
        env=env,
        check=True,
        capture_output=True,
    )


@pytest_asyncio.fixture(autouse=True)
async def _checkpoint_after_test() -> AsyncIterator[None]:
    """The disposable volume is a 256 MB tmpfs and WAL is not recycled between tests: without a
    checkpoint, bulk tests can fill it and crash the server (observed once, see report)."""
    yield
    if not os.environ.get("AEGIS_TEST_PG_HOST"):
        return
    try:
        c = await connect("postgres")
    except Exception:  # noqa: BLE001
        return
    try:
        await c.execute("CHECKPOINT")
    finally:
        await c.close()


@pytest_asyncio.fixture
async def temp_granted(su: asyncpg.Connection) -> AsyncIterator[None]:
    """Defence-in-depth tests: 0001 revokes TEMPORARY from PUBLIC, so aegis_app cannot create
    temp objects. These tests grant it back (disposable DB, superuser) to prove that the SQL
    objects stay safe even if a later change re-opens it; revoked again in finally."""
    await su.execute("GRANT TEMPORARY ON DATABASE aegissoc TO aegis_app")
    try:
        yield
    finally:
        await su.execute("REVOKE TEMPORARY ON DATABASE aegissoc FROM aegis_app")
