"""Helpers for the integration tests: SQLSTATE-based assertions and role connections.

Only the disposable test database is ever targeted (protocol section 6).
"""

import os
import subprocess
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import text
from sqlalchemy.engine import URL
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncConnection, create_async_engine
from sqlalchemy.pool import NullPool

API_DIR = Path(__file__).resolve().parents[2]
REQUIRED = (
    "AEGIS_TEST_PG_HOST",
    "AEGIS_TEST_PG_PORT",
    "AEGIS_TEST_PG_DB",
    "AEGIS_TEST_PG_OWNER_PASSWORD_FILE",
    "AEGIS_TEST_PG_APP_PASSWORD_FILE",
)

# SQLSTATE codes used by the tests.
INSUFFICIENT_PRIVILEGE = "42501"
INVALID_PARAMETER_VALUE = "22023"
NULL_VALUE_NOT_ALLOWED = "22004"
CHECK_VIOLATION = "23514"


class PgError(Exception):
    """A database error reduced to its SQLSTATE and message (no driver types in tests)."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@contextmanager
def raises_pg(*codes: str, match: str | None = None) -> Iterator[None]:
    """Expect a PgError with one of ``codes`` (and ``match`` in the message, if given)."""
    with pytest.raises(PgError) as info:
        yield
    assert info.value.code in codes, f"unexpected SQLSTATE {info.value.code}: {info.value.message}"
    if match is not None:
        assert match in info.value.message, info.value.message


class Db:
    """One autocommit connection as a given role."""

    def __init__(self, conn: AsyncConnection, role: str) -> None:
        self._conn = conn
        self.role = role

    async def execute(self, sql: str, **params: Any) -> int:
        """Run a statement; return its row count."""
        try:
            result = await self._conn.execute(text(sql), params)
        except DBAPIError as exc:
            raise _convert(exc) from None
        return result.rowcount

    async def fetchval(self, sql: str, **params: Any) -> Any:
        try:
            result = await self._conn.execute(text(sql), params)
        except DBAPIError as exc:
            raise _convert(exc) from None
        return result.scalar()

    async def fetchrow(self, sql: str, **params: Any) -> dict[str, Any] | None:
        rows = await self.fetch(sql, **params)
        return rows[0] if rows else None

    async def fetch(self, sql: str, **params: Any) -> list[dict[str, Any]]:
        try:
            result = await self._conn.execute(text(sql), params)
        except DBAPIError as exc:
            raise _convert(exc) from None
        return [dict(row) for row in result.mappings().all()]

    async def close(self) -> None:
        await self._conn.close()


def _convert(exc: DBAPIError) -> PgError:
    orig: Any = exc.orig
    code = getattr(orig, "sqlstate", None) or getattr(orig, "pgcode", None) or "?????"
    return PgError(str(code), str(orig).splitlines()[0] if str(orig) else "")


@dataclass(frozen=True)
class PgEnv:
    host: str
    port: int
    database: str
    owner_password_file: Path
    app_password_file: Path

    def database_url(self) -> str:
        return f"postgresql+asyncpg://aegis_app@{self.host}:{self.port}/{self.database}"

    async def connect(self, role: str) -> Db:
        file = self.owner_password_file if role == "aegis_owner" else self.app_password_file
        url = URL.create(
            "postgresql+asyncpg",
            username=role,
            password=file.read_text().strip(),
            host=self.host,
            port=self.port,
            database=self.database,
        )
        engine = create_async_engine(url, poolclass=NullPool, isolation_level="AUTOCOMMIT")
        return Db(await engine.connect(), role)

    def alembic(
        self,
        *args: str,
        with_owner_password: bool = True,
        allow_destructive: bool = False,
        opt_in_value: str | None = None,
    ) -> subprocess.CompletedProcess[str]:
        """Run alembic in a subprocess (env.py uses asyncio.run) as aegis_owner."""
        return subprocess.run(  # noqa: S603  fixed argv, no shell
            self.alembic_argv(*args),
            cwd=API_DIR,
            env=self.alembic_env(
                with_owner_password=with_owner_password,
                allow_destructive=allow_destructive,
                opt_in_value=opt_in_value,
            ),
            capture_output=True,
            text=True,
            timeout=120,
            check=False,
        )

    @staticmethod
    def alembic_argv(*args: str) -> list[str]:
        return [sys.executable, "-m", "alembic", *args]

    def alembic_env(
        self,
        *,
        with_owner_password: bool = True,
        allow_destructive: bool = False,
        opt_in_value: str | None = None,
    ) -> dict[str, str]:
        """Environment for an alembic subprocess. ``opt_in_value`` sets
        AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE to an arbitrary value (to test non-opt-ins)."""
        env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
        env |= {
            "AEGIS_ENV": "ci",
            "AEGIS_DATABASE_URL": self.database_url(),
        }
        if allow_destructive:  # harness-only opt-in; every other AEGIS_ variable is stripped
            env["AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE"] = "1"
        elif opt_in_value is not None:
            env["AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE"] = opt_in_value
        if with_owner_password:
            env["AEGIS_DATABASE_OWNER_PASSWORD_FILE"] = str(self.owner_password_file)
        return env


async def assert_platform_schema(db: Db) -> None:
    """Schema, constraint, trigger, function and grant assertions for 0001_platform."""
    tables = {
        r["relname"]: r["owner"]
        for r in await db.fetch(
            "SELECT c.relname, pg_get_userbyid(c.relowner) AS owner FROM pg_class c "
            "JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relkind = 'r' AND c.relname IN ('users', 'audit_log')"
        )
    }
    assert tables == {"users": "aegis_owner", "audit_log": "aegis_owner"}
    assert await db.fetchval("SELECT count(*) FROM pg_extension WHERE extname = 'citext'") == 1

    columns = {
        (r["table_name"], r["column_name"]): (r["data_type"], r["is_nullable"])
        for r in await db.fetch(
            "SELECT table_name, column_name, data_type, is_nullable "
            "FROM information_schema.columns WHERE table_schema = 'public' "
            "AND table_name IN ('users', 'audit_log')"
        )
    }
    expected_users = {
        "id": ("uuid", "NO"),
        "username": ("USER-DEFINED", "NO"),  # citext
        "display_name": ("text", "NO"),
        "email": ("USER-DEFINED", "YES"),
        "password_hash": ("text", "NO"),
        "role": ("text", "NO"),
        "is_active": ("boolean", "NO"),
        "last_failed_login_at": ("timestamp with time zone", "YES"),
        "last_login_at": ("timestamp with time zone", "YES"),
        "password_changed_at": ("timestamp with time zone", "NO"),
        "created_at": ("timestamp with time zone", "NO"),
        "updated_at": ("timestamp with time zone", "NO"),
    }
    expected_audit = {
        "id": ("bigint", "NO"),
        "occurred_at": ("timestamp with time zone", "NO"),
        "actor_type": ("text", "NO"),
        "actor_id": ("uuid", "YES"),
        "actor_label": ("text", "YES"),
        "action": ("text", "NO"),
        "target_type": ("text", "YES"),
        "target_id": ("text", "YES"),
        "outcome": ("text", "NO"),
        "ip": ("inet", "YES"),
        "request_id": ("text", "YES"),
        "details": ("jsonb", "NO"),
    }
    assert {k[1]: v for k, v in columns.items() if k[0] == "users"} == expected_users
    assert {k[1]: v for k, v in columns.items() if k[0] == "audit_log"} == expected_audit
    identity = await db.fetchval(
        "SELECT attidentity::text FROM pg_attribute WHERE attrelid = 'public.audit_log'::regclass "
        "AND attname = 'id'"
    )
    assert identity == "a"  # GENERATED ALWAYS AS IDENTITY

    constraints = {
        r["conname"]
        for r in await db.fetch(
            "SELECT conname FROM pg_constraint WHERE conrelid IN "
            "('public.users'::regclass, 'public.audit_log'::regclass)"
        )
    }
    assert constraints == {
        "pk_users",
        "uq_users_username",
        "uq_users_email",
        "ck_users_username_format",
        "ck_users_role",
        "ck_users_email_not_empty",
        "pk_audit_log",
        "ck_audit_log_actor_type",
        "ck_audit_log_outcome",
        "ck_audit_log_action_format",
    }

    triggers = {
        r["tgname"]: r
        for r in await db.fetch(
            "SELECT tgname, tgenabled::text AS tgenabled, pg_get_triggerdef(oid) AS definition "
            "FROM pg_trigger "
            "WHERE tgrelid = 'public.audit_log'::regclass AND NOT tgisinternal"
        )
    }
    assert set(triggers) == {
        "audit_log_immutable",
        "audit_log_no_truncate",
        "audit_log_insert_guard",
    }
    insert_guard = triggers["audit_log_insert_guard"]["definition"]
    assert "BEFORE INSERT" in insert_guard
    assert "FOR EACH ROW" in insert_guard
    assert all(t["tgenabled"] == "A" for t in triggers.values())  # ENABLE ALWAYS
    immutable = triggers["audit_log_immutable"]["definition"]
    # pg_get_triggerdef normalises the event order to "DELETE OR UPDATE".
    assert "BEFORE DELETE OR UPDATE" in immutable
    assert "FOR EACH ROW" in immutable
    no_truncate = triggers["audit_log_no_truncate"]["definition"]
    assert "BEFORE TRUNCATE" in no_truncate
    assert "FOR EACH STATEMENT" in no_truncate

    purge = await db.fetchrow(
        "SELECT pg_get_userbyid(proowner) AS owner, prosecdef, proconfig, "
        "prorettype::regtype::text AS ret FROM pg_proc "
        "WHERE proname = 'aegis_purge_audit_before' AND pronamespace = 'public'::regnamespace"
    )
    assert purge is not None
    assert purge["owner"] == "aegis_owner"
    assert purge["prosecdef"] is True
    assert purge["proconfig"] == ["search_path=public, pg_temp"]
    assert purge["ret"] == "bigint"
    guard = await db.fetchrow(
        "SELECT pg_get_userbyid(proowner) AS owner, prosecdef FROM pg_proc "
        "WHERE proname = 'audit_log_guard' AND pronamespace = 'public'::regnamespace"
    )
    assert guard == {"owner": "aegis_owner", "prosecdef": False}
    insert_fn = await db.fetchrow(
        "SELECT pg_get_userbyid(proowner) AS owner, prosecdef, proconfig FROM pg_proc "
        "WHERE proname = 'audit_log_insert_guard' AND pronamespace = 'public'::regnamespace"
    )
    assert insert_fn == {
        "owner": "aegis_owner",
        "prosecdef": False,
        "proconfig": ["search_path=pg_catalog, pg_temp"],
    }
    assert not await db.fetchval(
        "SELECT has_function_privilege('aegis_app', 'public.audit_log_insert_guard()', 'EXECUTE')"
    )
    # USAGE (nextval) but not UPDATE (setval) on the only sequence aegis_app needs.
    assert not await db.fetchval(
        "SELECT has_sequence_privilege('aegis_app', 'public.audit_log_id_seq', 'UPDATE')"
    )
    assert not await db.fetchval(
        "SELECT has_database_privilege('aegis_app', current_database(), 'TEMPORARY')"
    )

    async def can_table(table: str, privilege: str) -> bool:
        value = await db.fetchval(
            "SELECT has_table_privilege('aegis_app', :t, :p)", t=f"public.{table}", p=privilege
        )
        return bool(value)

    for privilege in ("SELECT", "INSERT", "UPDATE"):
        assert await can_table("users", privilege), privilege
    for privilege in ("DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
        assert not await can_table("users", privilege), privilege
    for privilege in ("SELECT", "INSERT"):
        assert await can_table("audit_log", privilege), privilege
    for privilege in ("UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"):
        assert not await can_table("audit_log", privilege), privilege
    assert await db.fetchval(
        "SELECT has_sequence_privilege('aegis_app', 'public.audit_log_id_seq', 'USAGE')"
    )
    assert await db.fetchval(
        "SELECT has_function_privilege("
        "'aegis_app', 'public.aegis_purge_audit_before(timestamptz)', 'EXECUTE')"
    )
    assert not await db.fetchval(
        "SELECT has_function_privilege('aegis_app', 'public.audit_log_guard()', 'EXECUTE')"
    )
    assert not await db.fetchval("SELECT has_schema_privilege('aegis_app', 'public', 'CREATE')")
    assert not await db.fetchval("SELECT has_database_privilege('aegis_app', 'aegissoc', 'CREATE')")


async def assert_platform_absent(db: Db) -> None:
    """After downgrade base nothing created by 0001_platform is left."""
    assert (
        await db.fetchval(
            "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
            "WHERE n.nspname = 'public' AND c.relname IN ('users', 'audit_log', 'audit_log_id_seq')"
        )
        == 0
    )
    assert (
        await db.fetchval(
            "SELECT count(*) FROM pg_proc WHERE pronamespace = 'public'::regnamespace "
            "AND proname IN ('aegis_purge_audit_before', 'audit_log_guard', "
            "'audit_log_insert_guard')"
        )
        == 0
    )
    assert await db.fetchval("SELECT count(*) FROM pg_trigger WHERE tgname LIKE 'audit_log_%'") == 0
    assert await db.fetchval("SELECT count(*) FROM pg_extension WHERE extname = 'citext'") == 0
    assert await db.fetchval("SELECT count(*) FROM alembic_version") == 0
