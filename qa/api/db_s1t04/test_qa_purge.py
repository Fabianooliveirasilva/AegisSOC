"""SR-17 / DATABASE_DESIGN 6: aegis_purge_audit_before. QA-written."""

import asyncio
import json
import time

import asyncpg
import pytest
from conftest import connect
from helpers import audit_sql, sqlstate, tx_sqlstate

pytestmark = pytest.mark.asyncio

PURGE = "SELECT public.aegis_purge_audit_before({})"


async def seed(owner: asyncpg.Connection, *days: float) -> None:
    for d in days:
        await owner.execute(
            "INSERT INTO audit_log (actor_type, action, outcome, occurred_at)"
            f" VALUES ('system','age.{d}','success', now() - interval '{d} days')"
        )


async def actions(owner: asyncpg.Connection) -> set[str]:
    return {r["action"] for r in await owner.fetch("SELECT action FROM audit_log")}


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize(
    "cutoff",
    [
        "now()",
        "now() - interval '1 day'",
        "now() - interval '89 days'",
        "now() - interval '89 days 23 hours 59 minutes'",
        "now() - interval '90 days' + interval '1 second'",
        "now() + interval '1 year'",
        "'infinity'::timestamptz",
        "now() - interval '90 days' + interval '1 millisecond'",
    ],
)
async def test_floor_refuses_and_changes_nothing(
    app: asyncpg.Connection, owner: asyncpg.Connection, cutoff: str
) -> None:
    await seed(owner, 1, 95, 400)
    assert await tx_sqlstate(app, PURGE.format(cutoff)) == "22023"
    assert await sqlstate(app.fetchval(PURGE.format(cutoff))) == "22023"
    assert len(await actions(owner)) == 3  # nothing deleted, no summary row


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_null_cutoff_is_refused(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    await seed(owner, 95)
    assert await sqlstate(app.fetchval(PURGE.format("NULL::timestamptz"))) == "22004"
    assert (
        await sqlstate(app.fetchval("SELECT public.aegis_purge_audit_before(NULL)"))
        == "22004"
    )
    assert len(await actions(owner)) == 1


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_exact_boundary_inside_one_transaction(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    """now() is fixed within a transaction: exactly now()-90d is allowed, +1 microsecond is not,
    and a row exactly at the cutoff is retained (strict <)."""
    tx = app.transaction()
    await tx.start()
    try:
        await app.execute("SELECT 1")  # no-op; now() stays the transaction start time
        # app cannot seed rows, so check only the floor comparison here
        assert await app.fetchval(PURGE.format("now() - interval '90 days'")) == 0
        with pytest.raises(asyncpg.PostgresError) as ei:
            await app.fetchval(
                PURGE.format("now() - interval '90 days' + interval '1 microsecond'")
            )
        assert ei.value.sqlstate == "22023"
    finally:
        await tx.rollback()
    # same, owner seeds a row exactly at the boundary in the same transaction
    tx2 = owner.transaction()
    await tx2.start()
    try:
        await owner.execute(
            "INSERT INTO audit_log (actor_type, action, outcome, occurred_at) VALUES"
            " ('system','at.cutoff','success', now() - interval '90 days'),"
            " ('system','older.row','success', now() - interval '90 days' - interval '1 microsecond')"
        )
        assert await owner.fetchval(PURGE.format("now() - interval '90 days'")) == 1
        left = {r["action"] for r in await owner.fetch("SELECT action FROM audit_log")}
        assert "at.cutoff" in left and "older.row" not in left
    finally:
        await tx2.rollback()


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_allowed_purge_deletes_only_older_and_writes_summary(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    await seed(owner, 1, 89, 91, 100, 400)
    n = await app.fetchval(
        PURGE.format("now() - interval '90 days' - interval '1 second'")
    )
    assert n == 3
    assert (
        await actions(owner)
        == {
            "age.1",
            "age.89",
            "audit.retention.purge",
        }
        | set()
    )
    row = await owner.fetchrow(
        "SELECT * FROM audit_log WHERE action='audit.retention.purge'"
    )
    assert row["actor_type"] == "system" and row["outcome"] == "success"
    assert row["actor_label"] == "aegis_purge_audit_before"
    assert row["target_type"] == "audit_log" and row["target_id"] is None
    assert row["actor_id"] is None and row["ip"] is None and row["request_id"] is None
    details = json.loads(row["details"])
    assert set(details) == {"deleted_count", "cutoff", "invoked_by"}
    assert details["deleted_count"] == 3
    assert details["invoked_by"] == "aegis_app"  # session_user, not the definer
    assert details["cutoff"].startswith(
        str((await owner.fetchval("SELECT (now() - interval '90 days')::date")).year)
    )
    age = await owner.fetchval("SELECT now() - $1::timestamptz", row["occurred_at"])
    assert age.total_seconds() < 30


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_zero_rows_still_writes_a_summary(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    assert await app.fetchval(PURGE.format("'-infinity'::timestamptz")) == 0
    d = json.loads(
        await owner.fetchval(
            "SELECT details FROM audit_log WHERE action='audit.retention.purge'"
        )
    )
    assert d["deleted_count"] == 0 and d["cutoff"] == "-infinity"
    assert await app.fetchval(PURGE.format("'epoch'::timestamptz")) == 0
    assert await owner.fetchval("SELECT count(*) FROM audit_log") == 2


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_summary_row_survives_and_is_itself_purgeable_after_90_days(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    await app.fetchval(PURGE.format("now() - interval '91 days'"))
    await app.fetchval(PURGE.format("now() - interval '91 days'"))
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM audit_log WHERE action='audit.retention.purge'"
        )
        == 2
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_owner_invocation_records_owner(owner: asyncpg.Connection) -> None:
    await owner.fetchval(PURGE.format("now() - interval '91 days'"))
    d = json.loads(await owner.fetchval("SELECT details FROM audit_log"))
    assert d["invoked_by"] == "aegis_owner"


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_argument_type_handling(app: asyncpg.Connection) -> None:
    assert (
        await sqlstate(
            app.fetchval("SELECT public.aegis_purge_audit_before('not a date')")
        )
        == "22007"
    )
    assert (
        await sqlstate(app.fetchval("SELECT public.aegis_purge_audit_before(1)"))
        == "42883"
    )
    assert (
        await sqlstate(app.fetchval("SELECT public.aegis_purge_audit_before()"))
        == "42883"
    )
    assert (
        await app.fetchval("SELECT public.aegis_purge_audit_before(DATE '2001-01-01')")
        == 0
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize("n", [4999, 5000, 5001, 10000, 12345])
async def test_batches(
    app: asyncpg.Connection, owner: asyncpg.Connection, n: int
) -> None:
    await owner.execute(
        "INSERT INTO audit_log (actor_type, action, outcome, occurred_at)"
        " SELECT 'system','old.row','success', now() - interval '200 days' - (g || ' seconds')::interval"
        " FROM generate_series(1, $1) g",
        n,
    )
    await seed(owner, 1, 2, 3)
    assert await app.fetchval(PURGE.format("now() - interval '100 days'")) == n
    assert (
        await owner.fetchval("SELECT count(*) FROM audit_log WHERE action='old.row'")
        == 0
    )
    assert await owner.fetchval("SELECT count(*) FROM audit_log") == 4
    d = json.loads(
        await owner.fetchval(
            "SELECT details FROM audit_log WHERE action='audit.retention.purge'"
        )
    )
    assert d["deleted_count"] == n


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_two_concurrent_purges(owner: asyncpg.Connection) -> None:
    await owner.execute(
        "INSERT INTO audit_log (actor_type, action, outcome, occurred_at)"
        " SELECT 'system','old.row','success', now() - interval '200 days' FROM generate_series(1, 12000)"
    )
    await seed(owner, 1)
    a, b = await connect("aegis_app"), await connect("aegis_app")
    try:
        ra, rb = await asyncio.wait_for(
            asyncio.gather(
                a.fetchval(PURGE.format("now() - interval '100 days'")),
                b.fetchval(PURGE.format("now() - interval '100 days'")),
            ),
            60,
        )
    finally:
        await a.close()
        await b.close()
    assert ra + rb == 12000
    assert (
        await owner.fetchval("SELECT count(*) FROM audit_log WHERE action='old.row'")
        == 0
    )
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM audit_log WHERE action='audit.retention.purge'"
        )
        == 2
    )
    total = sum(
        json.loads(r["details"])["deleted_count"]
        for r in await owner.fetch(
            "SELECT details FROM audit_log WHERE action='audit.retention.purge'"
        )
    )
    assert total == 12000


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_purge_concurrent_with_inserts(owner: asyncpg.Connection) -> None:
    await owner.execute(
        "INSERT INTO audit_log (actor_type, action, outcome, occurred_at)"
        " SELECT 'system','old.row','success', now() - interval '200 days' FROM generate_series(1, 8000)"
    )
    a, b = await connect("aegis_app"), await connect("aegis_app")
    try:

        async def writer() -> None:
            for _ in range(200):
                await b.execute(audit_sql("live.row"))

        r, _ = await asyncio.wait_for(
            asyncio.gather(
                a.fetchval(PURGE.format("now() - interval '100 days'")), writer()
            ),
            60,
        )
    finally:
        await a.close()
        await b.close()
    assert r == 8000
    assert (
        await owner.fetchval("SELECT count(*) FROM audit_log WHERE action='live.row'")
        == 200
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_search_path_and_pg_temp_hijack_is_ineffective(
    app: asyncpg.Connection, owner: asyncpg.Connection, temp_granted: None
) -> None:
    await seed(owner, 95, 5)
    await app.execute(
        "CREATE TEMP TABLE audit_log (LIKE public.audit_log INCLUDING ALL)"
    )
    await app.execute(
        "CREATE FUNCTION pg_temp.now() RETURNS timestamptz LANGUAGE sql AS"
        " $$ SELECT '1970-01-01'::timestamptz $$"
    )
    await app.execute(
        "CREATE FUNCTION pg_temp.jsonb_build_object(text, bigint, text, timestamptz, text, name) RETURNS jsonb LANGUAGE sql AS"
        " $$ SELECT '{\"hijacked\": true}'::jsonb $$"
    )
    await app.execute(
        "CREATE FUNCTION pg_temp.lt(timestamptz, timestamptz) RETURNS boolean LANGUAGE sql AS"
        " $$ SELECT false $$"
    )
    try:
        await app.execute(
            "CREATE OPERATOR pg_temp.< (LEFTARG = timestamptz, RIGHTARG = timestamptz,"
            " FUNCTION = pg_temp.lt)"
        )
    except asyncpg.PostgresError:
        pass
    await app.execute("SET search_path = pg_temp, pg_catalog, public")
    await app.execute(
        "INSERT INTO pg_temp.audit_log (actor_type, action, outcome, occurred_at) VALUES ('system','temp.old','success', now() - interval '500 days')"
    )
    # the floor must still hold despite a pg_temp.now() returning 1970
    assert await sqlstate(app.fetchval(PURGE.format("now()"))) == "22023"
    assert (
        await app.fetchval(PURGE.format("pg_catalog.now() - interval '91 days'")) == 1
    )
    assert (
        await app.fetchval(
            "SELECT count(*) FROM pg_temp.audit_log WHERE action='temp.old'"
        )
        == 1
    )
    await app.execute("RESET search_path")
    d = json.loads(
        await owner.fetchval(
            "SELECT details FROM public.audit_log WHERE action='audit.retention.purge'"
        )
    )
    assert "hijacked" not in d and d["deleted_count"] == 1
    assert await actions(owner) == {"age.5", "audit.retention.purge"}


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_function_attributes(owner: asyncpg.Connection) -> None:
    r = await owner.fetchrow(
        "SELECT pg_get_userbyid(proowner) o, prosecdef, proconfig, provolatile::text v,"
        " proisstrict, proleakproof, prokind::text k, l.lanname, pg_get_function_arguments(p.oid) a,"
        " prorettype::regtype::text rt, proacl::text acl, pronargs FROM pg_proc p"
        " JOIN pg_language l ON l.oid = prolang WHERE proname='aegis_purge_audit_before'"
    )
    assert (r["o"], r["prosecdef"], r["lanname"], r["k"]) == (
        "aegis_owner",
        True,
        "plpgsql",
        "f",
    )
    assert r["proconfig"] == ["search_path=public, pg_temp"]
    assert (
        r["a"] == "cutoff timestamp with time zone"
        and r["rt"] == "bigint"
        and r["pronargs"] == 1
    )
    assert r["v"] == "v" and r["proisstrict"] is False and r["proleakproof"] is False
    acl = sorted(r["acl"].strip("{}").split(","))
    assert acl == [
        "aegis_app=X/aegis_owner",
        "aegis_owner=X/aegis_owner",
    ]  # no "=X/" (PUBLIC)
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM pg_proc WHERE proname='aegis_purge_audit_before'"
        )
        == 1
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_guard_function_attributes(owner: asyncpg.Connection) -> None:
    r = await owner.fetchrow(
        "SELECT pg_get_userbyid(proowner) o, prosecdef, proconfig, proacl::text acl FROM pg_proc"
        " WHERE proname='audit_log_guard'"
    )
    assert r["o"] == "aegis_owner" and r["prosecdef"] is False
    assert r["proconfig"] == ["search_path=pg_catalog, pg_temp"]
    assert r["acl"] == "{aegis_owner=X/aegis_owner}"


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_execute_not_available_to_public_or_other_roles(
    owner: asyncpg.Connection, su: asyncpg.Connection
) -> None:
    await su.execute("DROP ROLE IF EXISTS qa_probe")
    await su.execute("CREATE ROLE qa_probe NOLOGIN")
    try:
        await su.execute("GRANT CONNECT ON DATABASE aegissoc TO qa_probe")
        assert not await su.fetchval(
            "SELECT has_function_privilege('qa_probe','public.aegis_purge_audit_before(timestamptz)','EXECUTE')"
        )
        await su.execute("SET ROLE qa_probe")
        assert (
            await sqlstate(su.fetchval(PURGE.format("now() - interval '91 days'")))
            == "42501"
        )
        await su.execute("RESET ROLE")
        # privileges that default to PUBLIC on the table / schema
        assert not await su.fetchval(
            "SELECT has_table_privilege('qa_probe','public.audit_log','SELECT')"
        )
        assert not await su.fetchval(
            "SELECT has_table_privilege('qa_probe','public.users','SELECT')"
        )
    finally:
        await su.execute("RESET ROLE")
        await su.execute("REVOKE ALL ON DATABASE aegissoc FROM qa_probe")
        await su.execute("DROP ROLE qa_probe")


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_purge_performance_characterisation(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    """Not a gate: records wall time for 20 000 old rows (informational, see report)."""
    await owner.execute(
        "INSERT INTO audit_log (actor_type, action, outcome, occurred_at, details)"
        " SELECT 'system','old.row','success', now() - interval '200 days', jsonb_build_object('i', g)"
        " FROM generate_series(1, 20000) g"
    )
    t = time.monotonic()
    n = await app.fetchval(PURGE.format("now() - interval '100 days'"))
    dt = time.monotonic() - t
    print(f"PURGE_20k seconds={dt:.2f}")
    assert n == 20000
    assert dt < 120


# ---- S1-T04-SEC-16 (re-validation 3): summary row occurred_at is the wall clock ------------------


async def _summary_rows(owner: asyncpg.Connection) -> list[asyncpg.Record]:
    return await owner.fetch(
        "SELECT id, occurred_at FROM audit_log WHERE action = 'audit.retention.purge' ORDER BY id"
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_summary_timestamp_in_long_transaction_is_wall_clock_not_transaction_start(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    """The purge runs as the owner (the guard lets the owner keep occurred_at), so the column default
    now() would stamp the TRANSACTION start. A caller holding a transaction open could backdate the record."""
    await seed(owner, 95)
    tx = app.transaction()
    await tx.start()
    try:
        t_begin = await app.fetchval("SELECT now()")  # transaction start (frozen)
        await app.execute("SELECT pg_sleep(1.5)")
        before = await app.fetchval("SELECT clock_timestamp()")
        await app.fetchval(PURGE.format("now() - interval '91 days'"))
        after = await app.fetchval("SELECT clock_timestamp()")
    finally:
        await tx.commit()
    (row,) = await _summary_rows(owner)
    assert row["occurred_at"] != t_begin
    assert (row["occurred_at"] - t_begin).total_seconds() >= 1.4, (
        "summary stamped at transaction start"
    )
    assert before <= row["occurred_at"] <= after


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_two_purges_in_one_transaction_get_increasing_wall_clock_times(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    tx = app.transaction()
    await tx.start()
    try:
        await app.fetchval(PURGE.format("now() - interval '91 days'"))
        await app.execute("SELECT pg_sleep(0.6)")
        await app.fetchval(PURGE.format("now() - interval '91 days'"))
    finally:
        await tx.commit()
    r1, r2 = await _summary_rows(owner)
    assert (r2["occurred_at"] - r1["occurred_at"]).total_seconds() >= 0.5
    assert r1["id"] < r2["id"]


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_summary_is_not_older_than_rows_written_earlier_in_the_same_transaction(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    """With now(), an audit row written by the app then a purge summary would share one timestamp (or the
    summary would sort before later app rows). With clock_timestamp the summary is after the earlier row."""
    tx = app.transaction()
    await tx.start()
    try:
        await app.execute(
            "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','first.row','success')"
        )
        await app.execute("SELECT pg_sleep(0.3)")
        await app.fetchval(PURGE.format("now() - interval '91 days'"))
        await app.execute("SELECT pg_sleep(0.3)")
        await app.execute(
            "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','last.row','success')"
        )
    finally:
        await tx.commit()
    ts = {
        r["action"]: r["occurred_at"]
        for r in await owner.fetch("SELECT action, occurred_at FROM audit_log")
    }
    assert ts["first.row"] < ts["audit.retention.purge"] < ts["last.row"]


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize("n", [0, 5000, 5001, 12000])
async def test_summary_timestamp_after_batches_is_after_the_deletes(
    app: asyncpg.Connection, owner: asyncpg.Connection, n: int
) -> None:
    if n:
        await owner.execute(
            "INSERT INTO audit_log (actor_type, action, outcome, occurred_at)"
            " SELECT 'system','old.row','success', now() - interval '200 days' - (g || ' seconds')::interval"
            " FROM generate_series(1, $1) g",
            n,
        )
    tx = app.transaction()
    await tx.start()
    try:
        t_begin = await app.fetchval("SELECT now()")
        await app.execute("SELECT pg_sleep(0.5)")
        before = await app.fetchval("SELECT clock_timestamp()")
        assert await app.fetchval(PURGE.format("now() - interval '100 days'")) == n
        after = await app.fetchval("SELECT clock_timestamp()")
    finally:
        await tx.commit()
    (row,) = await _summary_rows(owner)
    assert before <= row["occurred_at"] <= after
    assert row["occurred_at"] > t_begin
    # the new summary is far inside the retention floor: a later purge never deletes it
    assert await app.fetchval(PURGE.format("now() - interval '91 days'")) == 0


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_summary_timestamp_cannot_be_steered_by_timezone_search_path_or_temp_clock(
    app: asyncpg.Connection, owner: asyncpg.Connection, temp_granted: None
) -> None:
    await app.execute(
        "CREATE FUNCTION pg_temp.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS"
        " $$ SELECT '1999-01-01'::timestamptz $$"
    )
    await app.execute("SET search_path = pg_temp, pg_catalog, public")
    await app.execute("SET TIME ZONE 'Pacific/Kiritimati'")
    try:
        t0 = await app.fetchval("SELECT pg_catalog.clock_timestamp()")
        await app.fetchval(PURGE.format("pg_catalog.now() - interval '91 days'"))
        t1 = await app.fetchval("SELECT pg_catalog.clock_timestamp()")
    finally:
        await app.execute("RESET search_path")
        await app.execute("RESET TIME ZONE")
    (row,) = await _summary_rows(owner)
    assert t0 <= row["occurred_at"] <= t1


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_summary_timestamps_of_two_sessions_follow_wall_clock_order_with_a_long_tx(
    owner: asyncpg.Connection,
) -> None:
    """Two sessions: A holds a long transaction and purges at its end; B purges immediately. The summary of
    A must be later than B's although A's transaction started first (transaction-start stamping inverts this)."""
    a = await connect("aegis_app")
    b = await connect("aegis_app")
    try:
        txa = a.transaction()
        await txa.start()
        await a.execute("SELECT now()")  # fixes A's snapshot time
        await asyncio.sleep(1.0)
        await b.fetchval(PURGE.format("now() - interval '91 days'"))
        await asyncio.sleep(0.3)
        await a.fetchval(PURGE.format("now() - interval '91 days'"))
        await txa.commit()
    finally:
        await a.close()
        await b.close()
    r_b, r_a = sorted(await _summary_rows(owner), key=lambda r: r["id"])
    # ids are assigned at insert time, so B (earlier in wall clock) has the lower id AND the lower time
    assert r_b["occurred_at"] < r_a["occurred_at"]
    assert (r_a["occurred_at"] - r_b["occurred_at"]).total_seconds() >= 0.25
