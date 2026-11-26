"""audit_log_insert_guard (fix cycle 1, d3f8d41): independent attacks. QA-written.

AC-PLAT-08 / SR-17. Disposable DB only. Every forging route must end with the TRUSTED id/occurred_at,
and the reserved action ``audit.retention.purge`` must stay writable only by the purge function.
"""

import asyncio
import datetime as dt
import itertools

import asyncpg
import pytest
from conftest import connect
from helpers import audit_sql, sqlstate, tx_sqlstate

pytestmark = pytest.mark.asyncio

DENIED = "42501"
FORGED_ID = 4_000_000_000
OLD = dt.datetime(2001, 1, 1, tzinfo=dt.UTC)


async def stored(owner: asyncpg.Connection, action: str) -> list[asyncpg.Record]:
    return await owner.fetch(
        "SELECT id, occurred_at, action FROM audit_log WHERE action=$1", action
    )


def assert_trusted(rows: list[asyncpg.Record]) -> None:
    assert rows, "row missing"
    for r in rows:
        assert r["id"] != FORGED_ID and r["id"] < 10**9
        assert abs((dt.datetime.now(dt.UTC) - r["occurred_at"]).total_seconds()) < 120


# ---- every statement shape that can carry a forged id / occurred_at ------------------------------

SHAPES = {
    "values_overriding": (
        "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE "
        "VALUES (4000000000,'system','g.values','success','2001-01-01')"
    ),
    "values_overriding_user": (
        "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING USER VALUE "
        "VALUES (4000000000,'system','g.user','success','2001-01-01')"
    ),
    "insert_select": (
        "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE "
        "SELECT 4000000000,'system','g.select','success','2001-01-01'::timestamptz"
    ),
    "insert_select_many": (
        "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE "
        "SELECT 4000000000 + g,'system','g.many','success','2001-01-01'::timestamptz FROM generate_series(1,5) g"
    ),
    "on_conflict_do_nothing": (
        "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE "
        "VALUES (4000000000,'system','g.conflict','success','2001-01-01') ON CONFLICT DO NOTHING"
    ),
    "on_conflict_id_do_nothing": (
        "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE "
        "VALUES (1,'system','g.conflict1','success','2001-01-01') ON CONFLICT (id) DO NOTHING"
    ),
    "cte": (
        "WITH x AS (SELECT 4000000000::bigint i) INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) "
        "OVERRIDING SYSTEM VALUE SELECT i,'system','g.cte','success','2001-01-01'::timestamptz FROM x"
    ),
    "do_block": (
        "DO $$ BEGIN INSERT INTO public.audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE "
        "VALUES (4000000000,'system','g.do','success','2001-01-01'); END $$"
    ),
    "null_id_null_ts": (
        "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE "
        "VALUES (NULL,'system','g.null','success',NULL)"
    ),
    "merge_insert": (
        "MERGE INTO audit_log t USING (SELECT 1) s ON false WHEN NOT MATCHED THEN INSERT "
        "(id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE "
        "VALUES (4000000000,'system','g.merge','success','2001-01-01')"
    ),
}


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize("name", list(SHAPES))
async def test_every_insert_shape_is_overridden(
    app: asyncpg.Connection, owner: asyncpg.Connection, name: str
) -> None:
    sql = SHAPES[name]
    code = None
    try:
        await app.execute(sql)
    except asyncpg.PostgresError as exc:
        code = exc.sqlstate
    rows = await owner.fetch(
        "SELECT id, occurred_at, action FROM audit_log WHERE action LIKE 'g.%'"
    )
    # either the statement is refused outright (acceptable) or the stored rows are trusted
    for r in rows:
        assert r["id"] < 10**9 and r["id"] != FORGED_ID, (name, dict(r))
        assert r["occurred_at"] > OLD + dt.timedelta(days=365), (name, dict(r))
        assert abs((dt.datetime.now(dt.UTC) - r["occurred_at"]).total_seconds()) < 120
    if code is None:
        assert rows, f"{name}: succeeded but stored nothing"


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_plain_id_without_overriding_is_still_rejected_by_postgres(
    app: asyncpg.Connection,
) -> None:
    code = await tx_sqlstate(
        app,
        "INSERT INTO audit_log (id, actor_type, action, outcome) VALUES (4000000000,'system','x.y','success')",
    )
    assert code == "428C9"  # cannot insert into a GENERATED ALWAYS column


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_copy_cannot_forge(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    code = None
    try:
        await app.copy_records_to_table(
            "audit_log",
            records=[(FORGED_ID, "system", "g.copy", "success", OLD)],
            columns=["id", "actor_type", "action", "outcome", "occurred_at"],
        )
    except asyncpg.PostgresError as exc:
        code = exc.sqlstate
    rows = await stored(owner, "g.copy")
    if code is None:
        assert_trusted(rows)  # COPY fires the BEFORE ROW trigger
        assert all(r["occurred_at"] > OLD + dt.timedelta(days=365) for r in rows)
    else:
        assert rows == []


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_copy_text_stream_with_forged_columns(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    # raw text COPY through the extended protocol is not possible without data; the binary path
    # above covers the COPY code path. Here: nothing stored under the forged id.
    assert (
        await owner.fetchval("SELECT count(*) FROM audit_log WHERE id = $1", FORGED_ID)
        == 0
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_returning_shows_the_trusted_values(app: asyncpg.Connection) -> None:
    row = await app.fetchrow(
        "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE "
        "VALUES (4000000000,'system','g.ret','success','2001-01-01') RETURNING id, occurred_at"
    )
    assert row["id"] != FORGED_ID
    assert row["occurred_at"] > OLD + dt.timedelta(days=365)


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_ids_are_strictly_increasing_and_consume_two_sequence_values(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    ids = []
    for i in range(5):
        ids.append(
            await app.fetchval(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system',$1,'success') RETURNING id",
                f"g.seq{i}",
            )
        )
    assert ids == sorted(ids) and len(set(ids)) == 5
    assert {b - a for a, b in itertools.pairwise(ids)} == {2}, (
        ids
    )  # default + trigger nextval


# ---- reserved action ---------------------------------------------------------------------------


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize(
    "sql",
    [
        "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','audit.retention.purge','success')",
        "INSERT INTO audit_log (actor_type, action, outcome) SELECT 'system','audit.retention.purge','success'",
        "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','audit.retention.purge','success') ON CONFLICT DO NOTHING",
        "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','x.y','success'),('system','audit.retention.purge','failure')",
        "DO $$ BEGIN INSERT INTO public.audit_log (actor_type, action, outcome) VALUES ('system','audit.retention.purge','success'); END $$",
        "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system', 'audit.retention.' || 'purge', 'success')",
        "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system', $$audit.retention.purge$$::varchar(64), 'success')",
    ],
)
async def test_reserved_action_refused_and_whole_statement_rolls_back(
    app: asyncpg.Connection, owner: asyncpg.Connection, sql: str
) -> None:
    assert await tx_sqlstate(app, sql) == DENIED
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM audit_log WHERE action IN ('x.y','audit.retention.purge')"
        )
        == 0
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_reserved_action_via_copy_refused(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await app.copy_records_to_table(
            "audit_log",
            records=[("system", "audit.retention.purge", "success")],
            columns=["actor_type", "action", "outcome"],
        )
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM audit_log WHERE action='audit.retention.purge'"
        )
        == 0
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_reserved_action_message_does_not_echo_row_data(
    app: asyncpg.Connection,
) -> None:
    row_marker = "SYNTH-ROW-Qz7"
    with pytest.raises(asyncpg.InsufficientPrivilegeError) as ei:
        await app.execute(
            "INSERT INTO audit_log (actor_type, action, outcome, details) VALUES"
            f" ('system','audit.retention.purge','success','{{\"k\":\"{row_marker}\"}}')"
        )
    assert row_marker not in str(ei.value) and "reserved" in str(ei.value)


# (variant, expected SQLSTATE). Re-validation 2 (QA-S1T04-011, closed): the guard compares lower(btrim(action, ' \t\r\n'))
# and answers 42501 (reserved); anything else that is not a lower-case dotted identifier dies on
# ck_audit_log_action_format (23514). Either way NOTHING is stored.
RESERVED_VARIANTS = [
    ("AUDIT.RETENTION.PURGE", DENIED),
    ("Audit.Retention.Purge", DENIED),
    ("audit.retention.purge ", DENIED),
    (" audit.retention.purge", DENIED),
    ("audit.retention.purge\n", DENIED),
    ("\naudit.retention.purge", DENIED),
    ("\t audit.retention.purge\r\n", DENIED),
    ("audit.retention.purge\u200b", "23514"),
    ("audit\u200b.retention.purge", "23514"),
    ("audit.retention.purge\u00a0", "23514"),
    ("audit.retention.purge\x0b", "23514"),
    ("audit.retention.purge\x0c", "23514"),
    ("audit.retention.purge\u2028", "23514"),
    ("audit\uff0eretention.purge", "23514"),  # fullwidth full stop
    ("\u0430udit.retention.purge", "23514"),  # Cyrillic a
    ("audit.retention.purg\u0435", "23514"),  # Cyrillic e
    ("audit.retention.purge.", "23514"),
    ("audit.retention.purge.x", "23514_or_ok"),  # a different, valid action: stored
]


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize("variant,expected", RESERVED_VARIANTS)
async def test_reserved_action_lookalikes_are_refused_or_rejected(
    app: asyncpg.Connection, owner: asyncpg.Connection, variant: str, expected: str
) -> None:
    """QA-S1T04-011 / SEC-14 closed: no lookalike of the reserved action can be stored by aegis_app."""
    if expected == "23514_or_ok":
        # genuinely different valid action: must be stored as is (not over-blocked)
        await app.execute(
            "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system',$1,'success')",
            variant,
        )
        assert (
            await owner.fetchval(
                "SELECT count(*) FROM audit_log WHERE action=$1", variant
            )
            == 1
        )
        return
    tx = app.transaction()
    await tx.start()
    try:
        with pytest.raises(asyncpg.PostgresError) as ei:
            await app.execute(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system',$1,'success')",
                variant,
            )
        assert ei.value.sqlstate == expected, (
            variant,
            ei.value.sqlstate,
            str(ei.value),
        )
    finally:
        await tx.rollback()
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM audit_log WHERE action ILIKE '%retention%'"
        )
        == 0
    )
    if expected == DENIED:
        assert "reserved" in str(ei.value)


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_reserved_action_message_is_clear_for_lookalike_without_row_data(
    app: asyncpg.Connection,
) -> None:
    marker = "SECRET-MARKER-9f3a"
    with pytest.raises(asyncpg.PostgresError) as ei:
        await app.execute(
            "INSERT INTO audit_log (actor_type, action, outcome, details) VALUES"
            f" ('system','Audit.Retention.Purge','success','{{\"k\":\"{marker}\"}}')"
        )
    assert marker not in str(ei.value) and ei.value.sqlstate == DENIED


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_check_violation_detail_discloses_only_the_failing_row_to_its_own_writer(
    app: asyncpg.Connection,
) -> None:
    """Observation: 23514 DETAIL repeats the row the caller itself sent (normal PostgreSQL); the bound
    value is not additionally logged by the client layer when hide_parameters is on (see db tests)."""
    with pytest.raises(asyncpg.CheckViolationError) as ei:
        await app.execute(
            "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','NOPE','success')"
        )
    assert ei.value.constraint_name == "ck_audit_log_action_format"


# ---- the owner / purge path keep working -------------------------------------------------------


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_owner_is_untouched_by_the_guard(owner: asyncpg.Connection) -> None:
    got = await owner.fetchrow(
        "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE "
        "VALUES ($1,'system','audit.retention.purge','success',$2) RETURNING id, occurred_at, action",
        FORGED_ID,
        OLD,
    )
    assert (got["id"], got["occurred_at"], got["action"]) == (
        FORGED_ID,
        OLD,
        "audit.retention.purge",
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_purge_function_still_writes_its_summary_row_with_server_values(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    for i in range(3):
        await owner.execute(
            "INSERT INTO audit_log (actor_type, action, outcome, occurred_at) VALUES ('system',$1,'success', now() - interval '200 days')",
            f"old.{i}",
        )
    n = await app.fetchval(
        "SELECT public.aegis_purge_audit_before(now() - interval '100 days')"
    )
    assert n == 3
    rows = await owner.fetch(
        "SELECT id, occurred_at, actor_type, action FROM audit_log"
    )
    assert [r["action"] for r in rows] == ["audit.retention.purge"]
    assert abs((dt.datetime.now(dt.UTC) - rows[0]["occurred_at"]).total_seconds()) < 120
    # and a second purge (the id continues from the sequence)
    n2 = await app.fetchval(
        "SELECT public.aegis_purge_audit_before(now() - interval '100 days')"
    )
    assert n2 == 0
    ids = [r["id"] for r in await owner.fetch("SELECT id FROM audit_log ORDER BY id")]
    assert len(ids) == 2 and ids[0] < ids[1]


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_cannot_age_rows_to_make_them_purgeable(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    """With occurred_at forced to now() a forged row can never be older than the 90-day floor."""
    await app.execute(
        "INSERT INTO audit_log (actor_type, action, outcome, occurred_at) VALUES ('system','g.age','success','2001-01-01')"
    )
    assert (
        await app.fetchval(
            "SELECT public.aegis_purge_audit_before(now() - interval '91 days')"
        )
        == 0
    )
    assert (
        await owner.fetchval("SELECT count(*) FROM audit_log WHERE action='g.age'") == 1
    )


# ---- sequence abuse ---------------------------------------------------------------------------


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_sequence_privileges_of_app(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    assert (
        await sqlstate(app.fetchval("SELECT setval('public.audit_log_id_seq', 1)"))
        == DENIED
    )
    assert (
        await sqlstate(
            app.fetchval("SELECT setval('public.audit_log_id_seq', 5000000000, false)")
        )
        == DENIED
    )
    assert (
        await sqlstate(
            app.execute("ALTER SEQUENCE public.audit_log_id_seq RESTART WITH 1")
        )
        == DENIED
    )
    assert (
        await sqlstate(app.execute("ALTER SEQUENCE public.audit_log_id_seq MAXVALUE 5"))
        == DENIED
    )
    assert (
        await sqlstate(
            app.execute("ALTER SEQUENCE public.audit_log_id_seq OWNER TO aegis_app")
        )
        == DENIED
    )
    assert (
        await sqlstate(
            app.execute("ALTER TABLE audit_log ALTER COLUMN id RESTART WITH 1")
        )
        == DENIED
    )
    assert (
        await sqlstate(app.execute("DROP SEQUENCE public.audit_log_id_seq CASCADE"))
        == DENIED
    )
    assert (
        await sqlstate(app.fetchval("SELECT last_value FROM public.audit_log_id_seq"))
        == DENIED
    )  # no SELECT
    for p in ("USAGE",):
        assert await owner.fetchval(
            "SELECT has_sequence_privilege('aegis_app','public.audit_log_id_seq',$1)", p
        )
    for p in ("SELECT", "UPDATE"):
        assert not await owner.fetchval(
            "SELECT has_sequence_privilege('aegis_app','public.audit_log_id_seq',$1)", p
        )
    # PUBLIC has nothing on it
    assert not await owner.fetchval(
        "SELECT EXISTS (SELECT 1 FROM pg_class c, aclexplode(c.relacl) a WHERE c.relname='audit_log_id_seq' AND a.grantee=0)"
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_can_burn_sequence_values_but_cannot_reset_or_collide(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    """Accepted residual (S4): nextval() is callable (USAGE) so ids can gap; never collide or go back."""
    before = await app.fetchval(
        "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','g.b0','success') RETURNING id"
    )
    burned = [
        await app.fetchval("SELECT nextval('public.audit_log_id_seq')")
        for _ in range(50)
    ]
    after = await app.fetchval(
        "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','g.b1','success') RETURNING id"
    )
    assert burned == sorted(burned) and burned[0] > before and after > burned[-1]
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM audit_log WHERE id IN ($1,$2)", before, after
        )
        == 2
    )
    # currval works for the session, harmless
    assert isinstance(
        await app.fetchval("SELECT currval('public.audit_log_id_seq')"), int
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_sequence_exhaustion_fails_closed_and_cleanly(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    last = await owner.fetchval("SELECT last_value FROM public.audit_log_id_seq")
    try:
        await owner.execute(f"SELECT setval('public.audit_log_id_seq', {2**63 - 4})")
        ok = 0
        err = None
        for i in range(4):
            try:
                await app.execute(
                    "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system',$1,'success')",
                    f"g.ex{i}",
                )
                ok += 1
            except asyncpg.PostgresError as exc:
                err = exc.sqlstate
                break
        assert err == "2200H", (
            ok,
            err,
        )  # sequence_generator_limit_exceeded; no wraparound (NO CYCLE)
        assert ok <= 2
        stored_ids = [
            r["id"]
            for r in await owner.fetch(
                "SELECT id FROM audit_log WHERE action LIKE 'g.ex%'"
            )
        ]
        assert all(i > 2**62 for i in stored_ids) and len(stored_ids) == ok
        # the connection is still usable after the failure and further inserts keep failing closed
        assert await sqlstate(app.execute(audit_sql("g.ex.more"))) == "2200H"
        assert await app.fetchval("SELECT 1") == 1
    finally:
        await owner.execute(f"SELECT setval('public.audit_log_id_seq', {max(last, 1)})")
        await owner.execute("TRUNCATE audit_log")
    await app.execute(audit_sql("g.recovered"))


# ---- concurrency ---------------------------------------------------------------------------------


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_concurrent_inserts_unique_ids_and_trusted_values(
    owner: asyncpg.Connection,
) -> None:
    from conftest import connect

    conns = [await connect("aegis_app") for _ in range(8)]
    try:

        async def work(c: asyncpg.Connection, k: int) -> None:
            for i in range(25):
                await c.execute(
                    "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE"
                    " VALUES ($1,'system',$2,'success','2001-01-01')",
                    FORGED_ID + k * 100 + i,
                    f"g.c{k}",
                )

        await asyncio.gather(*(work(c, k) for k, c in enumerate(conns)))
    finally:
        for c in conns:
            await c.close()
    rows = await owner.fetch(
        "SELECT id, occurred_at FROM audit_log WHERE action LIKE 'g.c%'"
    )
    assert len(rows) == 200 and len({r["id"] for r in rows}) == 200
    assert all(r["id"] < 10**9 and r["occurred_at"].year >= 2026 for r in rows)


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_long_transaction_occurred_at_is_wall_clock_and_increasing(
    app: asyncpg.Connection,
) -> None:
    """Re-validation 2 (QA-S1T04-016/SEC-12 area, now clock_timestamp()): rows written at different times
    inside ONE transaction get different, increasing timestamps that track the wall clock (was: all = now()
    = transaction start, 1 s skew in the old test)."""
    seen = []
    async with app.transaction():
        tx_start = await app.fetchval("SELECT now()")
        for i in range(3):
            await asyncio.sleep(0.6)
            before = await app.fetchval("SELECT clock_timestamp()")
            got = await app.fetchrow(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','g.long','success')"
                " RETURNING id, occurred_at, now() AS txnow"
            )
            after = await app.fetchval("SELECT clock_timestamp()")
            assert before <= got["occurred_at"] <= after, i
            assert got["txnow"] == tx_start
            seen.append(got)
    assert [r["occurred_at"] for r in seen] == sorted(r["occurred_at"] for r in seen)
    assert len({r["occurred_at"] for r in seen}) == 3
    assert (
        seen[-1]["occurred_at"] - tx_start
    ).total_seconds() >= 1.5  # NOT the transaction start any more
    assert [r["id"] for r in seen] == sorted(r["id"] for r in seen)


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_multi_row_insert_has_non_decreasing_timestamps(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    await app.execute(
        "INSERT INTO audit_log (actor_type, action, outcome) SELECT 'system','g.bulk','success' FROM generate_series(1,200)"
    )
    rows = await owner.fetch(
        "SELECT id, occurred_at FROM audit_log WHERE action='g.bulk' ORDER BY id"
    )
    assert len(rows) == 200
    ts = [r["occurred_at"] for r in rows]
    assert ts == sorted(ts)


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_concurrent_id_order_vs_timestamp_order_characterisation(
    owner: asyncpg.Connection,
) -> None:
    """S4 observation: id (nextval) and occurred_at (clock_timestamp) are both taken inside the trigger,
    not atomically together, so under concurrency two rows can have id order != time order by microseconds.
    We only require the skew to be tiny; consumers must sort by id for a total order."""
    conns = [await connect_app() for _ in range(8)]

    async def w(c: asyncpg.Connection) -> None:
        for _ in range(60):
            await c.execute(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','g.race','success')"
            )

    try:
        await asyncio.gather(*(w(c) for c in conns))
    finally:
        for c in conns:
            await c.close()
    rows = await owner.fetch(
        "SELECT id, occurred_at FROM audit_log WHERE action='g.race' ORDER BY id"
    )
    assert len(rows) == 480
    inversions = sum(
        1
        for i in range(len(rows) - 1)
        if rows[i]["occurred_at"] > rows[i + 1]["occurred_at"]
    )
    print("ID-vs-TIME adjacent inversions:", inversions, "of", len(rows) - 1)
    worst = (
        max(
            (rows[i]["occurred_at"] - rows[j]["occurred_at"]).total_seconds()
            for i in range(len(rows) - 1)
            for j in range(i + 1, min(i + 40, len(rows)))
            if rows[i]["occurred_at"] > rows[j]["occurred_at"]
        )
        if any(
            rows[i]["occurred_at"] > rows[i + 1]["occurred_at"]
            for i in range(len(rows) - 1)
        )
        else 0.0
    )
    assert worst < 0.5


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_clock_timestamp_cannot_be_hijacked_via_pg_temp(
    app: asyncpg.Connection, owner: asyncpg.Connection, temp_granted: None
) -> None:
    """Defence in depth (TEMP re-granted for the test): the guard calls pg_catalog.clock_timestamp()."""
    await app.execute(
        "CREATE FUNCTION pg_temp.clock_timestamp() RETURNS timestamptz LANGUAGE sql AS $$ SELECT '1999-01-01'::timestamptz $$"
    )
    await app.execute(
        "CREATE FUNCTION pg_temp.lower(text) RETURNS text LANGUAGE sql AS $$ SELECT 'harmless' $$"
    )
    await app.execute(
        "CREATE FUNCTION pg_temp.btrim(text, text) RETURNS text LANGUAGE sql AS $$ SELECT 'harmless' $$"
    )
    await app.execute("SET search_path = pg_temp, pg_catalog, public")
    try:
        t0 = await app.fetchval("SELECT pg_catalog.clock_timestamp()")
        await app.execute(
            "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','g.hijack','success')"
        )
        # the reserved-action comparison must not be defeated by pg_temp.lower / btrim either
        with pytest.raises(asyncpg.PostgresError) as ei:
            await app.execute(
                "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','AUDIT.retention.purge','success')"
            )
        assert ei.value.sqlstate == DENIED
    finally:
        await app.execute("RESET search_path")
    row = (await stored(owner, "g.hijack"))[0]
    assert row["occurred_at"] >= t0


# ---- bypass attempts --------------------------------------------------------------------------


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_guard_runs_under_replica_role_for_superuser(
    su: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    """ENABLE ALWAYS: the guard is not skipped by session_replication_role = replica. (Superuser is not
    aegis_owner, so it is overridden too; only the owner role is trusted by name.)"""
    await su.execute("SET session_replication_role = replica")
    try:
        got = await su.fetchrow(
            "INSERT INTO audit_log (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE"
            " VALUES (4000000000,'system','g.su','success','2001-01-01') RETURNING id, occurred_at"
        )
    finally:
        await su.execute("RESET session_replication_role")
    assert got["id"] != FORGED_ID and got["occurred_at"].year >= 2026
    assert (
        await tx_sqlstate(
            su,
            "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','audit.retention.purge','success')",
        )
        == DENIED
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_cannot_flip_replication_role_or_trigger_state(
    app: asyncpg.Connection,
) -> None:
    for stmt in (
        "SET session_replication_role = replica",
        "ALTER TABLE audit_log DISABLE TRIGGER audit_log_insert_guard",
        "ALTER TABLE audit_log DISABLE TRIGGER ALL",
        "ALTER TABLE audit_log ENABLE REPLICA TRIGGER audit_log_insert_guard",
        "DROP TRIGGER audit_log_insert_guard ON audit_log",
        "DROP FUNCTION audit_log_insert_guard() CASCADE",
        "CREATE OR REPLACE FUNCTION audit_log_insert_guard() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RETURN NEW; END $$",
        "ALTER FUNCTION audit_log_insert_guard() SET search_path = public",
        "ALTER FUNCTION audit_log_insert_guard() OWNER TO aegis_app",
        "ALTER TABLE audit_log ALTER COLUMN id DROP IDENTITY",
        "ALTER TABLE audit_log ALTER COLUMN id SET GENERATED BY DEFAULT",
        "ALTER TABLE audit_log ALTER COLUMN occurred_at SET DEFAULT '2001-01-01'",
        "CREATE TRIGGER aaa BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_log_guard()",
        "CREATE RULE r AS ON INSERT TO audit_log DO INSTEAD NOTHING",
        "CREATE POLICY p ON audit_log USING (true)",
        "SET ROLE aegis_owner",
        "SELECT public.audit_log_insert_guard()",
    ):
        assert await tx_sqlstate(app, stmt) == DENIED, stmt


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_trigger_function_cannot_be_called_directly_or_by_other_roles(
    owner: asyncpg.Connection, su: asyncpg.Connection
) -> None:
    acl = await owner.fetchval(
        "SELECT proacl::text FROM pg_proc WHERE proname='audit_log_insert_guard'"
    )
    assert acl == "{aegis_owner=X/aegis_owner}"
    assert (
        await owner.fetchval(
            "SELECT (pg_get_userbyid(proowner), prosecdef, proconfig)::text FROM pg_proc WHERE proname='audit_log_insert_guard'"
        )
        == '(aegis_owner,f,"{""search_path=pg_catalog, pg_temp""}")'
    )
    # a trigger function cannot be invoked outside a trigger even by those who may execute it
    assert (
        await sqlstate(owner.execute("SELECT public.audit_log_insert_guard()"))
        == "0A000"
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_guard_is_not_hijackable_via_pg_temp_when_temp_is_reopened(
    app: asyncpg.Connection, owner: asyncpg.Connection, temp_granted: None
) -> None:
    """Defence in depth: even if TEMPORARY is granted again, objects in pg_temp or a hostile
    search_path do not change what the guard does (all names qualified, pg_catalog first)."""
    await app.execute(
        "CREATE FUNCTION pg_temp.now() RETURNS timestamptz LANGUAGE sql AS $$ SELECT '2001-01-01'::timestamptz $$"
    )
    await app.execute(
        "CREATE FUNCTION pg_temp.nextval(regclass) RETURNS bigint LANGUAGE sql AS $$ SELECT 4000000000::bigint $$"
    )
    await app.execute(
        "CREATE FUNCTION pg_temp.texteq(text, text) RETURNS boolean LANGUAGE sql AS $$ SELECT false $$"
    )
    try:
        await app.execute(
            "CREATE OPERATOR pg_temp.= (LEFTARG = text, RIGHTARG = text, FUNCTION = pg_temp.texteq)"
        )
    except asyncpg.PostgresError:
        pass
    await app.execute(
        "CREATE TEMP TABLE audit_log (LIKE public.audit_log INCLUDING ALL)"
    )
    for sp in ("pg_temp, pg_catalog, public", "pg_temp", "public, pg_temp"):
        await app.execute(f"SET search_path = {sp}")
        got = await app.fetchrow(
            "INSERT INTO public.audit_log (actor_type, action, outcome, occurred_at) VALUES ('system','g.hj','success','2001-01-01')"
            " RETURNING id, occurred_at"
        )
        assert got["id"] != 4_000_000_000 and got["occurred_at"].year >= 2026
        assert (
            await tx_sqlstate(
                app,
                "INSERT INTO public.audit_log (actor_type, action, outcome) VALUES ('system','audit.retention.purge','success')",
            )
            == DENIED
        )
    await app.execute("RESET search_path")


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_temp_view_over_audit_log_cannot_forge_when_temp_is_reopened(
    app: asyncpg.Connection, owner: asyncpg.Connection, temp_granted: None
) -> None:
    await app.execute("CREATE TEMP VIEW v AS SELECT * FROM public.audit_log")
    await app.execute(
        "INSERT INTO v (id, actor_type, action, outcome, occurred_at) OVERRIDING SYSTEM VALUE"
        " VALUES (4000000000,'system','g.view','success','2001-01-01')"
    )
    rows = await stored(owner, "g.view")
    assert_trusted(rows)
    assert (
        await tx_sqlstate(
            app,
            "INSERT INTO v (actor_type, action, outcome) VALUES ('system','audit.retention.purge','success')",
        )
        == DENIED
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_no_other_object_can_write_audit_rows_as_the_owner(
    owner: asyncpg.Connection,
) -> None:
    """The only definer-rights routine in public is the purge; nothing else can run as aegis_owner."""
    rows = await owner.fetch(
        "SELECT proname FROM pg_proc WHERE pronamespace='public'::regnamespace AND prosecdef"
    )
    assert [r["proname"] for r in rows] == ["aegis_purge_audit_before"]
    # no views/rules/inheritance/partitions that could route inserts elsewhere
    assert await owner.fetchval("SELECT count(*) FROM pg_inherits") == 0
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM pg_class WHERE relnamespace='public'::regnamespace AND relkind IN ('v','m','p','f')"
        )
        == 0
    )
    assert await owner.fetchval("SELECT count(*) FROM pg_event_trigger") == 0


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_reserved_row_only_comes_from_purge_and_ids_survive_failed_purge(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    assert (
        await sqlstate(
            app.fetchval(
                "SELECT public.aegis_purge_audit_before(now() - interval '10 days')"
            )
        )
        == "22023"
    )
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM audit_log WHERE action='audit.retention.purge'"
        )
        == 0
    )


async def connect_app() -> asyncpg.Connection:
    return await connect("aegis_app")
