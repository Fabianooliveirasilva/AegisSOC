"""ck_audit_log_action_format (fix cycle 2, 8f4221f): independent boundary and parser-differential tests.

AC-PLAT-08 / SR-17. The CHECK is ``action ~ '^[a-z][a-z0-9_]*(\\.[a-z0-9_]+)+$' AND length(action) <= 100``.
It binds every role (owner included). Disposable DB only.
"""

import asyncpg
import pytest
from helpers import tx_ok, tx_sqlstate

pytestmark = pytest.mark.asyncio

INS = "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system', $1, 'success')"
CHECK_FAIL = "23514"

VALID = [
    "auth.login.success",
    "a.b",
    "a_b.c_d",
    "a.0",
    "a1.2",
    "a.b.c.d.e.f",
    "a" + "_" * 5 + ".b",
    "a." + "b" * 98,  # exactly 100 characters
    "audit.retention.purge.x",
    "x.y",
    "user.password_changed",
    "a.__",
    "z9.9z",
]
INVALID = [
    "",
    "x",
    "login",
    "a.",
    ".a",
    "a..b",
    "a.b.",
    "A.b",
    "a.B",
    "1a.b",
    "_a.b",
    "a-b.c",
    "a.b-c",
    "a b.c",
    "a. b",
    " a.b",
    "a.b ",
    "a.b\n",  # `$` must not accept a trailing newline in PostgreSQL ARE
    "a.b\r",
    "a.b\r\n",
    "a.b\t",
    "\na.b",
    "a\nb.c",
    "a.\nb",
    "a.b\n\n",
    "a.b\x0b",
    "a.b\x0c",
    "a.b\x1f",
    "a.b\x7f",
    "a.b\u0085",
    "a.b\u200b",  # zero-width space
    "a.b ",
    "a.b ",
    "a.b﻿",
    "а.b",  # Cyrillic a
    "a.б",
    "ａ.b",  # fullwidth a
    "a．b",  # fullwidth full stop
    "a․b.c",  # one dot leader
    "é.a",
    "a.b́",  # combining acute
    "a.\U0001f600",
    "a.b;",
    "a.b'",
    'a.b"',
    "a.b%",
    "a.b/c",
    "a.b\\c",
    "a.b*",
    "a.b(c)",
    "a.b|c",
    "a.b+c",
    "a." + "b" * 99,  # 101 characters
    "a." + "b" * 5000,
    "(?i)a.b",
    "***=a.b",
]


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.parametrize("action", VALID)
async def test_valid_actions_accepted_for_app_and_owner(
    app: asyncpg.Connection, owner: asyncpg.Connection, action: str
) -> None:
    await tx_ok(app, INS, action)
    await tx_ok(owner, INS, action)


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.parametrize("action", INVALID, ids=[repr(a)[:40] for a in INVALID])
async def test_invalid_actions_rejected_for_app_and_owner(
    app: asyncpg.Connection, owner: asyncpg.Connection, action: str
) -> None:
    assert await tx_sqlstate(app, INS, action) == CHECK_FAIL
    assert (
        await tx_sqlstate(owner, INS, action) == CHECK_FAIL
    )  # the CHECK binds the owner too


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_length_boundary_is_in_characters_and_exact(
    owner: asyncpg.Connection,
) -> None:
    assert len("a." + "b" * 98) == 100
    await tx_ok(owner, INS, "a." + "b" * 98)
    assert await tx_sqlstate(owner, INS, "a." + "b" * 99) == CHECK_FAIL


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_null_action_still_rejected_by_not_null(app: asyncpg.Connection) -> None:
    assert (
        await tx_sqlstate(
            app,
            "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system', NULL, 'success')",
        )
        == "23502"
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_nul_byte_cannot_reach_the_column(app: asyncpg.Connection) -> None:
    with pytest.raises((asyncpg.PostgresError, ValueError)):
        await app.execute(INS, "a.b\x00")


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_check_applies_to_the_purge_summary_row_name(
    owner: asyncpg.Connection,
) -> None:
    """The reserved action itself is a valid action name (the purge function must keep working)."""
    await tx_ok(owner, INS, "audit.retention.purge")


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.parametrize("how", ["insert_select", "copy", "do_block", "merge", "cte"])
async def test_check_cannot_be_dodged_by_statement_shape(
    app: asyncpg.Connection, how: str
) -> None:
    bad = "Bad.Action"
    stmts = {
        "insert_select": f"INSERT INTO audit_log (actor_type, action, outcome) SELECT 'system','{bad}','success'",
        "do_block": f"DO $$ BEGIN INSERT INTO public.audit_log (actor_type, action, outcome) VALUES ('system','{bad}','success'); END $$",
        "merge": (
            "MERGE INTO audit_log t USING (SELECT 1) s ON false WHEN NOT MATCHED THEN INSERT (actor_type, action, outcome)"
            f" VALUES ('system','{bad}','success')"
        ),
        "cte": f"WITH x AS (SELECT '{bad}'::text a) INSERT INTO audit_log (actor_type, action, outcome) SELECT 'system', a, 'success' FROM x",
        "copy": "",
    }
    if how == "copy":
        tx = app.transaction()
        await tx.start()
        try:
            with pytest.raises(asyncpg.CheckViolationError):
                await app.copy_records_to_table(
                    "audit_log",
                    records=[("system", bad, "success")],
                    columns=["actor_type", "action", "outcome"],
                )
        finally:
            await tx.rollback()
        return
    assert await tx_sqlstate(app, stmts[how]) == CHECK_FAIL


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_constraint_is_validated_and_not_deferrable_or_novalid(
    owner: asyncpg.Connection,
) -> None:
    r = await owner.fetchrow(
        "SELECT convalidated, condeferrable, connoinherit FROM pg_constraint WHERE conname='ck_audit_log_action_format'"
    )
    assert r["convalidated"] is True and r["condeferrable"] is False


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_app_cannot_drop_or_alter_the_check(app: asyncpg.Connection) -> None:
    for sql in (
        "ALTER TABLE audit_log DROP CONSTRAINT ck_audit_log_action_format",
        "ALTER TABLE audit_log ALTER CONSTRAINT ck_audit_log_action_format DEFERRABLE",
        "ALTER TABLE audit_log ADD CONSTRAINT ck2 CHECK (true) NOT VALID",
    ):
        assert await tx_sqlstate(app, sql) == "42501", sql


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_regex_pattern_in_orm_model_matches_database(
    owner: asyncpg.Connection,
) -> None:
    """models.ACTION_CHECK mirrors the migration; both must give the same verdict on a sample (alembic check
    also asserts no drift; this guards the executable behaviour)."""
    import re

    from aegissoc.platform.audit.models import ACTION_PATTERN

    for a in VALID:
        assert re.search(ACTION_PATTERN, a) and len(a) <= 100
    for a in INVALID:
        py_ok = bool(re.search(ACTION_PATTERN, a)) and len(a) <= 100
        if py_ok:
            # Python `$` accepts a trailing newline, PostgreSQL does not: record the differential, DB wins
            assert a.endswith("\n") and not a.endswith("\n\n"), a
