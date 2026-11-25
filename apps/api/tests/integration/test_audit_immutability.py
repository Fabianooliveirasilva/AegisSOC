"""TC-SEC-19: audit_log immutability, purge function and privilege model (S1-T04).

Requirements: AC-PLAT-08, SR-17, B-5, HC-3. Runs against the disposable database only.
"""

import asyncio
from datetime import UTC, datetime, timedelta

import pytest
from pgtools import (
    INSUFFICIENT_PRIVILEGE,
    INVALID_PARAMETER_VALUE,
    NULL_VALUE_NOT_ALLOWED,
    Db,
    raises_pg,
)

INSERT_AUDIT = (
    "INSERT INTO public.audit_log (actor_type, action, outcome, occurred_at) "
    "VALUES ('system', :a, 'success', :b)"
)


async def _insert(conn: Db, action: str, age_days: float) -> None:
    await conn.execute(INSERT_AUDIT, a=action, b=datetime.now(UTC) - timedelta(days=age_days))


async def _count(conn: Db, where: str = "true") -> int:
    value = await conn.fetchval(f"SELECT count(*) FROM public.audit_log WHERE {where}")  # noqa: S608
    assert isinstance(value, int)
    return value


@pytest.mark.req("TC-SEC-19")
async def test_app_can_select_and_insert_audit_rows(app: Db) -> None:
    await _insert(app, "auth.login.success", 0)
    assert await _count(app) == 1


@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize(
    "statement",
    [
        "UPDATE public.audit_log SET action = 'tampered.row'",
        "DELETE FROM public.audit_log",
        "TRUNCATE public.audit_log",
    ],
)
async def test_app_cannot_update_delete_or_truncate_audit_log(
    app: Db,
    owner: Db,
    statement: str,
) -> None:
    await _insert(app, "keep.me", 0)
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        await app.execute(statement)
    assert await _count(owner, "action = 'keep.me'") == 1


@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize(
    ("statement", "fragment"),
    [
        ("UPDATE public.audit_log SET action = 'tampered.row'", "UPDATE denied"),
        ("DELETE FROM public.audit_log", "DELETE denied"),
        ("TRUNCATE public.audit_log", "TRUNCATE denied"),
    ],
)
async def test_triggers_block_a_non_owner_even_if_grants_were_wrong(
    app: Db,
    owner: Db,
    statement: str,
    fragment: str,
) -> None:
    """Defence in depth: give aegis_app the privileges by mistake; the triggers still refuse."""
    await _insert(app, "keep.me", 0)
    await owner.execute("GRANT UPDATE, DELETE, TRUNCATE ON public.audit_log TO aegis_app")
    try:
        with raises_pg(INSUFFICIENT_PRIVILEGE, match=fragment):
            await app.execute(statement)
        # A custom setting cannot switch the protection off either.
        await app.execute("SET aegis.bypass = 'on'")
        with raises_pg(INSUFFICIENT_PRIVILEGE, match=fragment):
            await app.execute(statement)
    finally:
        await owner.execute("REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_log FROM aegis_app")
    assert await _count(owner, "action = 'keep.me'") == 1


@pytest.mark.req("TC-SEC-19")
async def test_owner_direct_dml_is_permitted_by_design(owner: Db) -> None:
    """HC-3 note: DATABASE_DESIGN section 2.1 raises 'unless current_user = aegis_owner', so the
    owner (migrations, maintenance) is NOT blocked by the triggers; only the migrate job holds
    that password. This test pins the behaviour so a change is a conscious decision."""
    await _insert(owner, "owner.row", 0)
    assert await owner.execute("UPDATE public.audit_log SET action = 'owner.edit'") == 1
    assert await owner.execute("DELETE FROM public.audit_log") == 1


@pytest.mark.req("TC-SEC-19")
async def test_purge_refuses_a_cutoff_inside_the_90_day_floor(app: Db, owner: Db) -> None:
    await _insert(owner, "old.row", 200)
    for age in (0, 30, 89):
        cutoff = datetime.now(UTC) - timedelta(days=age)
        with raises_pg(INVALID_PARAMETER_VALUE, match="90-day"):
            await app.fetchval("SELECT public.aegis_purge_audit_before(:a)", a=cutoff)
    with raises_pg(NULL_VALUE_NOT_ALLOWED):
        await app.fetchval("SELECT public.aegis_purge_audit_before(NULL)")
    with raises_pg(INVALID_PARAMETER_VALUE):
        await app.fetchval("SELECT public.aegis_purge_audit_before('infinity'::timestamptz)")
    assert await _count(owner) == 1


@pytest.mark.req("TC-SEC-19")
async def test_purge_deletes_only_older_rows_and_writes_a_summary_row(app: Db, owner: Db) -> None:
    for _ in range(3):
        await _insert(owner, "very.old", 120)
    await _insert(owner, "old.enough.to.keep", 95)
    await _insert(owner, "recent.row", 10)
    cutoff = datetime.now(UTC) - timedelta(days=100)

    deleted = await app.fetchval("SELECT public.aegis_purge_audit_before(:a)", a=cutoff)

    assert deleted == 3
    assert await _count(owner, "action = 'very.old'") == 0
    assert await _count(owner, "action IN ('old.enough.to.keep', 'recent.row')") == 2
    summary = await owner.fetchrow(
        "SELECT actor_type, actor_id, outcome, details::text AS d, "
        "(details->>'deleted_count')::bigint AS n, (details->>'cutoff')::timestamptz AS c, "
        "details->>'invoked_by' AS who FROM public.audit_log WHERE action = 'audit.retention.purge'"
    )
    assert summary is not None
    assert (summary["actor_type"], summary["actor_id"], summary["outcome"]) == (
        "system",
        None,
        "success",
    )
    assert summary["n"] == 3
    assert abs(summary["c"] - cutoff) < timedelta(seconds=1)
    assert summary["who"] == "aegis_app"


@pytest.mark.req("TC-SEC-19")
async def test_purge_works_in_batches(app: Db, owner: Db) -> None:
    await owner.execute(
        "INSERT INTO public.audit_log (actor_type, action, outcome, occurred_at) "
        "SELECT 'system', 'bulk.row', 'success', now() - interval '200 days' "
        "FROM generate_series(1, 5100)"
    )
    deleted = await app.fetchval(
        "SELECT public.aegis_purge_audit_before(now() - interval '150 days')"
    )
    assert deleted == 5100
    assert await _count(owner, "action = 'bulk.row'") == 0


@pytest.mark.req("TC-SEC-19")
async def test_purge_execute_is_limited_to_the_app_and_owner_roles(owner: Db) -> None:
    rows = await owner.fetch(
        "SELECT g.rolname AS grantee FROM pg_proc p "
        "CROSS JOIN LATERAL aclexplode(p.proacl) a "
        "LEFT JOIN pg_roles g ON g.oid = a.grantee "
        "WHERE p.proname = 'aegis_purge_audit_before'"
    )
    # grantee oid 0 (PUBLIC) would come back as NULL.
    assert sorted(str(r["grantee"]) for r in rows) == ["aegis_app", "aegis_owner"]


@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize(
    "statement",
    [
        "CREATE TABLE public.evil (id int)",
        "CREATE FUNCTION public.evil() RETURNS int LANGUAGE sql AS 'SELECT 1'",
        "CREATE SCHEMA evil",
        "ALTER TABLE public.users ADD COLUMN evil int",
        "ALTER TABLE public.audit_log ADD COLUMN evil int",
        "DROP TABLE public.audit_log",
        "DROP TABLE public.users",
        "DROP FUNCTION public.aegis_purge_audit_before(timestamptz)",
        "DROP TRIGGER audit_log_immutable ON public.audit_log",
        "CREATE TRIGGER evil BEFORE INSERT ON public.audit_log "
        "FOR EACH ROW EXECUTE FUNCTION public.audit_log_guard()",
        "CREATE OR REPLACE FUNCTION public.audit_log_guard() RETURNS trigger "
        "LANGUAGE plpgsql AS 'BEGIN RETURN NEW; END'",
        "CREATE EXTENSION pgcrypto",
        "ALTER TABLE public.audit_log DISABLE TRIGGER audit_log_immutable",
        "ALTER TABLE public.audit_log DISABLE TRIGGER ALL",
        "ALTER TABLE public.audit_log OWNER TO aegis_app",
        "ALTER FUNCTION public.aegis_purge_audit_before(timestamptz) SECURITY INVOKER",
    ],
)
async def test_app_cannot_run_ddl_or_weaken_the_protection(app: Db, statement: str) -> None:
    with raises_pg(INSUFFICIENT_PRIVILEGE, "42704"):
        await app.execute(statement)


@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize(
    "statement",
    [
        "SET session_replication_role = replica",
        "SET SESSION session_replication_role = 'replica'",
        "SET ROLE aegis_owner",
        "SET SESSION AUTHORIZATION aegis_owner",
        "SET SESSION AUTHORIZATION postgres",
    ],
)
async def test_app_cannot_change_replication_role_or_impersonate_the_owner(
    app: Db,
    statement: str,
) -> None:
    """PROOF for the session_replication_role question: aegis_app cannot set it (superuser
    or a granted SET privilege is required), and the triggers are ENABLE ALWAYS so they would
    fire under 'replica' anyway (see the schema test)."""
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        await app.execute(statement)
    assert await app.fetchval("SHOW session_replication_role") == "origin"


@pytest.mark.req("TC-SEC-19")
async def test_search_path_hijack_does_not_change_what_the_purge_does(app: Db, owner: Db) -> None:
    """TEMP is revoked from PUBLIC, so the test grants it to aegis_app explicitly (a future
    grant or a role with TEMP must stay harmless). aegis_app puts a
    shadow audit_log and shadow now()/jsonb_build_object in pg_temp and moves pg_temp first;
    the function's own search_path (public, pg_temp) and qualified names must still win."""
    await _insert(owner, "real.old", 200)
    await owner.execute("GRANT TEMPORARY ON DATABASE aegissoc TO aegis_app")
    await app.execute("CREATE TEMP TABLE audit_log (LIKE public.audit_log INCLUDING ALL)")
    await app.execute(
        "INSERT INTO pg_temp.audit_log (actor_type, action, outcome, occurred_at) "
        "VALUES ('system', 'shadow.old', 'success', now() - interval '200 days')"
    )
    await app.execute(
        "CREATE FUNCTION pg_temp.now() RETURNS timestamptz LANGUAGE sql AS "
        "$$SELECT '1970-01-01'::timestamptz$$"
    )
    await app.execute(
        "CREATE FUNCTION pg_temp.jsonb_build_object(VARIADIC anyarray) RETURNS jsonb "
        "LANGUAGE sql AS $$SELECT '{\"hijacked\": true}'::jsonb$$"
    )
    await app.execute("SET search_path = pg_temp, pg_catalog, public")
    # Without the hijack-proofing a shadow now() (epoch) would make the floor check pass for
    # any cutoff, and the shadow table would receive the DELETE.
    with raises_pg(INVALID_PARAMETER_VALUE):
        await app.fetchval("SELECT public.aegis_purge_audit_before(now() - interval '10 days')")
    deleted = await app.fetchval(
        "SELECT public.aegis_purge_audit_before(pg_catalog.now() - interval '150 days')"
    )
    assert deleted == 1
    assert await app.fetchval("SELECT count(*) FROM pg_temp.audit_log") == 1
    details = await owner.fetchval(
        "SELECT details FROM public.audit_log WHERE action = 'audit.retention.purge'"
    )
    assert '"hijacked"' not in details
    assert await _count(owner, "action = 'real.old'") == 0
    await owner.execute("REVOKE TEMPORARY ON DATABASE aegissoc FROM aegis_app")


@pytest.mark.req("TC-SEC-19")
async def test_app_cannot_grant_itself_more_privileges(app: Db) -> None:
    """Postgres only warns (no error) when a non-owner grants; the point is it has no effect."""
    await app.execute("GRANT DELETE, UPDATE, TRUNCATE ON public.audit_log TO aegis_app")
    for privilege in ("DELETE", "UPDATE", "TRUNCATE"):
        assert (
            await app.fetchval(
                "SELECT has_table_privilege('aegis_app', 'public.audit_log', :p)", p=privilege
            )
            is False
        )


@pytest.mark.req("SR-17")
async def test_statement_timeout_is_not_a_security_boundary(app: Db, owner: Db) -> None:
    """Finding pinned as a test: Postgres lets a role change its OWN role-level defaults, so
    aegis_app could lift its statement_timeout (it could also just SET it per session). It
    is a safeguard against runaway queries, not a control against a compromised app role.
    The owner cannot set it for aegis_app (needs CREATEROLE with ADMIN OPTION)."""
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        await owner.execute("ALTER ROLE aegis_app SET statement_timeout = '15s'")
    await app.execute("ALTER ROLE aegis_app SET statement_timeout = 0")
    try:
        assert await app.fetchval("SELECT count(*) FROM pg_db_role_setting") >= 1
    finally:
        await app.execute("ALTER ROLE aegis_app RESET statement_timeout")


@pytest.mark.req("TC-SEC-19")
async def test_app_cannot_create_temp_objects_by_default(app: Db) -> None:
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        await app.execute("CREATE TEMP TABLE t (x int)")


# ---- S1T04-SEC-01: id and occurred_at are server-controlled for the app role ----


@pytest.mark.req("TC-SEC-19")
async def test_app_supplied_id_and_occurred_at_are_overridden(app: Db, owner: Db) -> None:
    row = await app.fetchrow(
        "INSERT INTO public.audit_log (id, occurred_at, actor_type, action, outcome) "
        "OVERRIDING SYSTEM VALUE "
        "VALUES (999999, now() - interval '400 days', 'system', 'forged.row', 'success') "
        "RETURNING id, occurred_at, now() AS tx_now, clock_timestamp() AS wall_now"
    )
    assert row is not None
    assert row["id"] != 999999
    # not backdated: server wall clock (clock_timestamp, S1-T04-SEC-11), at or after the
    # transaction start and not after the end of the statement
    assert row["tx_now"] <= row["occurred_at"] <= row["wall_now"]
    stored = await owner.fetchrow("SELECT id, occurred_at FROM public.audit_log")
    assert stored is not None
    assert stored["id"] == row["id"]
    assert stored["occurred_at"] == row["occurred_at"]
    # The forged id was not reserved: later inserts keep working and ids keep increasing.
    await _insert(app, "after.row", 0)
    first = await owner.fetchval("SELECT min(id) FROM public.audit_log")
    last = await owner.fetchval("SELECT max(id) FROM public.audit_log")
    assert last > first


@pytest.mark.req("TC-SEC-19")
async def test_app_cannot_pre_claim_ids_or_break_later_inserts(app: Db, owner: Db) -> None:
    for forged in (1, 2, 3, 10**12):
        await app.execute(
            "INSERT INTO public.audit_log (id, actor_type, action, outcome) "
            "OVERRIDING SYSTEM VALUE VALUES (:i, 'system', 'claim.row', 'success')",
            i=forged,
        )
    for n in range(5):
        await _insert(app, f"normal.{n}", 0)
    deleted = await owner.fetchval(
        "SELECT public.aegis_purge_audit_before(now() - interval '1 day' * 100)"
    )
    assert deleted == 0
    assert await _count(owner) == 10  # 9 inserts + the purge summary row
    ids = [r["id"] for r in await owner.fetch("SELECT id FROM public.audit_log")]
    assert len(set(ids)) == len(ids)
    assert 10**12 not in ids


@pytest.mark.req("TC-SEC-19")
async def test_app_cannot_write_the_reserved_purge_action(app: Db, owner: Db) -> None:
    with raises_pg(INSUFFICIENT_PRIVILEGE, match="reserved"):
        await app.execute(
            "INSERT INTO public.audit_log (actor_type, action, outcome) "
            "VALUES ('system', 'audit.retention.purge', 'success')"
        )
    assert await _count(owner, "action = 'audit.retention.purge'") == 0
    # The real purge function (runs as owner) still writes its summary row.
    await app.fetchval("SELECT public.aegis_purge_audit_before(now() - interval '1 day' * 100)")
    assert await _count(owner, "action = 'audit.retention.purge'") == 1


@pytest.mark.req("TC-SEC-19")
async def test_app_cannot_disable_or_drop_the_insert_guard(app: Db) -> None:
    for statement in (
        "ALTER TABLE public.audit_log DISABLE TRIGGER audit_log_insert_guard",
        "ALTER TABLE public.audit_log DISABLE TRIGGER ALL",
        "DROP TRIGGER audit_log_insert_guard ON public.audit_log",
        "CREATE OR REPLACE FUNCTION public.audit_log_insert_guard() RETURNS trigger "
        "LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
        "SELECT pg_catalog.setval('public.audit_log_id_seq', 1)",
    ):
        with raises_pg(INSUFFICIENT_PRIVILEGE):
            await app.execute(statement)


@pytest.mark.req("TC-SEC-19")
async def test_insert_guard_still_applies_when_replication_role_is_attempted(app: Db) -> None:
    with raises_pg(INSUFFICIENT_PRIVILEGE):
        await app.execute("SET session_replication_role = replica")


@pytest.mark.req("TC-SEC-19")
async def test_owner_inserts_keep_their_own_id_and_timestamp(owner: Db) -> None:
    await owner.execute(
        "INSERT INTO public.audit_log (actor_type, action, outcome, occurred_at) "
        "VALUES ('system', 'owner.backfill', 'success', now() - interval '30 days')"
    )
    age = await owner.fetchval("SELECT now() - occurred_at FROM public.audit_log")
    assert age >= timedelta(days=29)


@pytest.mark.req("TC-SEC-19")
async def test_purge_summary_row_is_not_backdated_by_a_long_transaction(app: Db, owner: Db) -> None:
    """S1-T04-SEC-16: the summary row gets the wall clock, not the transaction start."""
    await _insert(owner, "very.old", 120)
    await app.execute("BEGIN")
    try:
        await app.fetchval("SELECT now()")  # fixes the transaction start
        await asyncio.sleep(2)
        await app.fetchval(
            "SELECT public.aegis_purge_audit_before(:a)", a=datetime.now(UTC) - timedelta(days=100)
        )
    finally:
        await app.execute("COMMIT")
    lag = await owner.fetchval(
        "SELECT extract(epoch FROM clock_timestamp() - occurred_at) "
        "FROM public.audit_log WHERE action = 'audit.retention.purge'"
    )
    assert lag < 1.5  # a transaction-start stamp would be about 2 s behind or more


# ---- ck_audit_log_action_format and guard normalisation (QA-S1T04-011/-021, SEC-14) ----

_VALID_ACTIONS = ["auth.login.success", "a.b", "a_b.c_d", "a.0", "a." + "b" * 98]
_INVALID_ACTIONS = [
    "",
    "x",
    "a.",
    ".a",
    "a..b",
    "A.b",
    "a.B",
    "1a.b",
    "a-b.c",
    "a b.c",
    "a.b ",
    "a.b\n",  # `$` must not accept a trailing newline
    "\na.b",
    "a.b\t",
    "a.\u200bb",  # zero-width space
    "a.b\u00a0",  # no-break space
    "\u0430.b",  # Cyrillic a
    "a." + "b" * 99,  # 101 characters
]
_INSERT_ACTION = (
    "INSERT INTO public.audit_log (actor_type, action, outcome) VALUES ('system', :a, 'success')"
)


@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize("who", ["app", "owner"])
async def test_action_check_accepts_valid_and_rejects_everything_else(
    app: Db, owner: Db, who: str
) -> None:
    db = app if who == "app" else owner
    for action in _VALID_ACTIONS:
        assert await db.execute(_INSERT_ACTION, a=action) == 1
    for action in _INVALID_ACTIONS:
        with raises_pg("23514"):
            await db.execute(_INSERT_ACTION, a=action)
    assert await _count(owner) == len(_VALID_ACTIONS)


@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize(
    "action",
    [
        "AUDIT.RETENTION.PURGE",
        "Audit.Retention.Purge",
        " audit.retention.purge",
        "audit.retention.purge\n",
        "\taudit.retention.purge",
        "audit.retention.purge\r",
        "\r\n Audit.Retention.PURGE \t",
    ],
)
async def test_reserved_action_lookalikes_are_refused_not_stored(
    app: Db, owner: Db, action: str
) -> None:
    # The insert guard (BEFORE INSERT, runs before the CHECK) normalises with
    # lower(btrim(action, ' \t\r\n')), so every lookalike gets the reserved error itself,
    # not only the action CHECK violation (QA-S1T04-021 residual: A08, A09, A15).
    with raises_pg(INSUFFICIENT_PRIVILEGE, match="reserved"):
        await app.execute(_INSERT_ACTION, a=action)
    assert await _count(owner) == 0
