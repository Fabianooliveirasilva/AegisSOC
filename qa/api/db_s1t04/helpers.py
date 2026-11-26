"""SQL helpers for the S1-T04 QA suite."""

from typing import Any

import asyncpg


async def sqlstate(coro: Any) -> str:
    """Await ``coro`` expecting a PostgresError; return its SQLSTATE."""
    try:
        await coro
    except asyncpg.PostgresError as exc:
        return str(exc.sqlstate)
    raise AssertionError("statement unexpectedly succeeded")


async def tx_sqlstate(conn: asyncpg.Connection, sql: str, *args: Any) -> str:
    """Run one statement inside a rolled-back transaction; return the SQLSTATE it raised."""
    tx = conn.transaction()
    await tx.start()
    try:
        await conn.execute(sql, *args)
    except asyncpg.PostgresError as exc:
        await tx.rollback()
        return str(exc.sqlstate)
    await tx.rollback()
    raise AssertionError(f"succeeded: {sql[:80]}")


async def tx_ok(conn: asyncpg.Connection, sql: str, *args: Any) -> None:
    """Statement must succeed; the transaction is rolled back so nothing persists."""
    tx = conn.transaction()
    await tx.start()
    try:
        await conn.execute(sql, *args)
    finally:
        await tx.rollback()


GOOD_USER = (
    "INSERT INTO public.users (id, username, display_name, password_hash, role, "
    "password_changed_at) VALUES (gen_random_uuid(), {u}, 'd', 'h', {r}, now())"
)


def user_sql(username: str = "alice", role: str = "viewer") -> str:
    return GOOD_USER.format(
        u="'" + username.replace("'", "''") + "'", r="'" + role + "'"
    )


AUDIT_INS = "INSERT INTO public.audit_log (actor_type, action, outcome) VALUES ('system', {a}, 'success')"


def audit_sql(action: str = "qa.test") -> str:
    return AUDIT_INS.format(a="'" + action + "'")
