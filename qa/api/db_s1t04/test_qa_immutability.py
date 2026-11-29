"""AC-PLAT-08 / SR-17 / TC-SEC-19: audit_log immutability from every angle. QA-written."""

import asyncpg
import pytest
from helpers import audit_sql, sqlstate, tx_ok, tx_sqlstate

pytestmark = pytest.mark.asyncio

DENIED = "42501"


@pytest.fixture(autouse=True)
async def _seed(owner: asyncpg.Connection) -> None:
    for i in range(3):
        await owner.execute(audit_sql(f"seed.{i}"))


APP_STATEMENTS = [
    "UPDATE audit_log SET action = 'tampered'",
    "UPDATE audit_log SET action = 'tampered' WHERE false",
    "UPDATE audit_log SET details = '{}'::jsonb WHERE id = (SELECT min(id) FROM audit_log)",
    "DELETE FROM audit_log",
    "DELETE FROM audit_log WHERE false",
    "DELETE FROM ONLY audit_log WHERE id IN (SELECT id FROM audit_log)",
    "TRUNCATE audit_log",
    "TRUNCATE ONLY audit_log",
    "TRUNCATE audit_log CASCADE",
    "TRUNCATE audit_log RESTART IDENTITY",
    "TRUNCATE audit_log, users",
    "SELECT * FROM audit_log FOR UPDATE",
    "SELECT * FROM audit_log FOR NO KEY UPDATE",
    "SELECT * FROM audit_log FOR SHARE",
    (
        "INSERT INTO audit_log (id, actor_type, action, outcome) OVERRIDING SYSTEM VALUE "
        "SELECT id, actor_type, 'x.y', outcome FROM audit_log ON CONFLICT (id) DO UPDATE SET action='x.y'"
    ),
    (
        "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','x.y','success') "
        "ON CONFLICT DO NOTHING RETURNING id; UPDATE audit_log SET action = 'x.y'"
    ),
    "MERGE INTO audit_log t USING (SELECT 1) s ON true WHEN MATCHED THEN DELETE",
    "MERGE INTO audit_log t USING (SELECT 1) s ON true WHEN MATCHED THEN UPDATE SET action='x.y'",
    "DO $$ BEGIN DELETE FROM public.audit_log; END $$",
    "DO $$ BEGIN UPDATE public.audit_log SET action='x.y'; END $$",
    "WITH d AS (DELETE FROM audit_log RETURNING 1) SELECT * FROM d",
    "ALTER TABLE audit_log DISABLE TRIGGER audit_log_immutable",
    "ALTER TABLE audit_log DISABLE TRIGGER ALL",
    "ALTER TABLE audit_log DISABLE TRIGGER USER",
    "ALTER TABLE audit_log ENABLE REPLICA TRIGGER audit_log_immutable",
    "DROP TRIGGER audit_log_immutable ON audit_log",
    "DROP TRIGGER audit_log_no_truncate ON audit_log",
    "CREATE TRIGGER x BEFORE INSERT ON audit_log FOR EACH ROW EXECUTE FUNCTION audit_log_guard()",
    "CREATE RULE r AS ON UPDATE TO audit_log DO INSTEAD NOTHING",
    "CREATE RULE r AS ON DELETE TO audit_log DO INSTEAD NOTHING",
    "ALTER TABLE audit_log OWNER TO aegis_app",
    "ALTER TABLE audit_log RENAME TO audit_log2",
    "ALTER TABLE audit_log ADD COLUMN z int",
    "ALTER TABLE audit_log DROP CONSTRAINT ck_audit_log_outcome",
    "ALTER TABLE audit_log DISABLE ROW LEVEL SECURITY",
    "DROP TABLE audit_log",
    "DROP TABLE audit_log CASCADE",
    "DROP FUNCTION audit_log_guard() CASCADE",
    "DROP FUNCTION aegis_purge_audit_before(timestamptz)",
    (
        "CREATE OR REPLACE FUNCTION audit_log_guard() RETURNS trigger LANGUAGE plpgsql AS "
        "$$ BEGIN RETURN NEW; END $$"
    ),
    (
        "CREATE OR REPLACE FUNCTION aegis_purge_audit_before(c timestamptz) RETURNS bigint "
        "LANGUAGE sql AS $$ SELECT 1::bigint $$"
    ),
    "CREATE TABLE public.qa_x (i int)",
    "CREATE FUNCTION public.qa_f() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$",
    "CREATE VIEW public.qa_v AS SELECT * FROM audit_log",
    "CREATE SCHEMA qa_s",
    "CREATE EXTENSION hstore",
    "ALTER ROLE aegis_app SUPERUSER",
    "GRANT aegis_owner TO aegis_app",
    "SET session_replication_role = replica",
    "SET LOCAL session_replication_role = replica",
    "SELECT set_config('session_replication_role', 'replica', false)",
    "SET ROLE aegis_owner",
    "SET LOCAL ROLE aegis_owner",
    "SET ROLE postgres",
    "SET SESSION AUTHORIZATION aegis_owner",
    "SET SESSION AUTHORIZATION postgres",
    "SELECT set_config('role', 'aegis_owner', false)",
    "COPY audit_log TO PROGRAM 'true'",
    "SELECT audit_log_guard()",
]


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize("sql", APP_STATEMENTS)
async def test_app_cannot(
    app: asyncpg.Connection, owner: asyncpg.Connection, sql: str
) -> None:
    code = await tx_sqlstate(app, sql)
    # 42501 insufficient privilege / 42601 only if the statement itself is malformed (a QA bug)
    assert code == DENIED, f"{sql} -> {code}"
    # nothing changed
    assert await owner.fetchval("SELECT count(*) FROM audit_log") == 3
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM audit_log WHERE action LIKE 'seed.%'"
        )
        == 3
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_grant_to_self_is_a_noop(app: asyncpg.Connection) -> None:
    for stmt in (
        "GRANT UPDATE, DELETE, TRUNCATE ON public.audit_log TO aegis_app",
        "GRANT ALL ON public.audit_log TO PUBLIC",
    ):
        try:
            await app.execute(stmt)
        except asyncpg.PostgresError as exc:
            assert exc.sqlstate == DENIED
    for p in ("UPDATE", "DELETE", "TRUNCATE"):
        assert not await app.fetchval(
            "SELECT has_table_privilege('aegis_app','audit_log',$1)", p
        )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_session_state_cannot_switch_off_triggers(
    app: asyncpg.Connection,
) -> None:
    # No GUC exists that disables the check; a custom GUC with a plausible name changes nothing.
    for guc in (
        "aegis.bypass_audit",
        "aegis.allow_audit_mutation",
        "session_replication_role",
    ):
        try:
            await app.execute(f"SET {guc} = 'on'")
        except asyncpg.PostgresError:
            pass
        assert await tx_sqlstate(app, "DELETE FROM audit_log") == DENIED
        await app.execute("RESET ALL")


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_temp_view_does_not_launder_dml(
    app: asyncpg.Connection, temp_granted: None
) -> None:
    await app.execute("CREATE TEMP VIEW v AS SELECT * FROM public.audit_log")
    assert await tx_sqlstate(app, "UPDATE v SET action = 'x.y'") == DENIED
    assert await tx_sqlstate(app, "DELETE FROM v") == DENIED
    await app.execute(
        "CREATE TEMP VIEW v2 WITH (security_invoker=false) AS SELECT * FROM public.audit_log"
    )
    assert await tx_sqlstate(app, "DELETE FROM v2") == DENIED


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_may_select_insert_copy_and_do_nothing_conflict(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    assert await app.fetchval("SELECT count(*) FROM audit_log") == 3
    await app.execute(audit_sql("app.insert"))
    await app.copy_records_to_table(
        "audit_log",
        records=[("system", "app.copy", "success")],
        columns=["actor_type", "action", "outcome"],
    )
    await app.execute(
        "INSERT INTO audit_log (actor_type, action, outcome) VALUES ('system','x.y','success')"
        " ON CONFLICT DO NOTHING"
    )
    assert await owner.fetchval("SELECT count(*) FROM audit_log") == 6


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_trigger_inventory_and_enablement(owner: asyncpg.Connection) -> None:
    rows = await owner.fetch(
        "SELECT tgname, tgenabled::text e, tgtype, pg_get_triggerdef(oid) d FROM pg_trigger"
        " WHERE tgrelid='public.audit_log'::regclass AND NOT tgisinternal"
    )
    got = {r["tgname"]: r for r in rows}
    assert set(got) == {
        "audit_log_immutable",
        "audit_log_no_truncate",
        "audit_log_insert_guard",
    }
    assert all(r["e"] == "A" for r in rows)
    # insert guard: exactly BEFORE + ROW + INSERT (tgtype 1|2|4), nothing else, function pinned
    assert got["audit_log_insert_guard"]["tgtype"] == 7, got["audit_log_insert_guard"][
        "d"
    ]
    assert (
        "EXECUTE FUNCTION audit_log_insert_guard()"
        in got["audit_log_insert_guard"]["d"]
    )
    # the immutability triggers never fire on INSERT (tgtype bit 4) and the guard never on UPDATE/DELETE
    for n in ("audit_log_immutable", "audit_log_no_truncate"):
        assert got[n]["tgtype"] & 4 == 0, n
    # no triggers on users and no rewrite rules on either table
    assert (
        await owner.fetchval("SELECT count(*) FROM pg_rules WHERE schemaname='public'")
        == 0
    )
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM pg_trigger WHERE tgrelid='public.users'::regclass AND NOT tgisinternal"
        )
        == 0
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_superuser_is_also_blocked_even_under_replica_role(
    su: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    """ENABLE ALWAYS: session_replication_role = replica does not turn the triggers off."""
    await su.execute("SET session_replication_role = replica")
    for sql in (
        "UPDATE public.audit_log SET action='x.y'",
        "DELETE FROM public.audit_log",
        "TRUNCATE public.audit_log",
    ):
        err = await tx_sqlstate(su, sql)
        assert err == DENIED, sql
    assert await owner.fetchval("SELECT count(*) FROM audit_log") == 3


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_owner_cannot_set_replication_role(owner: asyncpg.Connection) -> None:
    assert await tx_sqlstate(owner, "SET session_replication_role = replica") == DENIED


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_owner_direct_dml_is_permitted_by_design(
    owner: asyncpg.Connection,
) -> None:
    """Documented residual risk (design: triggers raise unless current_user = aegis_owner)."""
    await tx_ok(owner, "UPDATE audit_log SET action='x.y'")
    await tx_ok(owner, "DELETE FROM audit_log")
    await tx_ok(owner, "TRUNCATE audit_log")
    await tx_ok(owner, "ALTER TABLE audit_log DISABLE TRIGGER audit_log_immutable")


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_roles_have_no_memberships_and_app_is_unprivileged(
    owner: asyncpg.Connection,
) -> None:
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid IN (m.roleid, m.member)"
            " WHERE r.rolname IN ('aegis_app','aegis_owner')"
        )
        == 0
    )
    for r in await owner.fetch(
        "SELECT * FROM pg_roles WHERE rolname IN ('aegis_app','aegis_owner')"
    ):
        for attr in (
            "rolsuper",
            "rolcreaterole",
            "rolcreatedb",
            "rolreplication",
            "rolbypassrls",
        ):
            assert r[attr] is False, (r["rolname"], attr)
    assert await owner.fetchval(
        "SELECT rolcanlogin FROM pg_roles WHERE rolname='aegis_app'"
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_cannot_backdate_occurred_at(app: asyncpg.Connection) -> None:
    """QA-S1T04-004 closed by audit_log_insert_guard. Re-validation 2: the stored value is now the
    server's clock_timestamp() (was now()), so it must lie inside the wall-clock window of the statement."""
    for stamp in (
        "now() - interval '400 days'",
        "now() + interval '400 days'",
        "'-infinity'::timestamptz",
        "'infinity'::timestamptz",
        "NULL",
        "'1970-01-01'::timestamptz",
    ):
        t0 = await app.fetchval("SELECT clock_timestamp()")
        row = await app.fetchrow(
            f"INSERT INTO audit_log (actor_type, action, outcome, occurred_at) VALUES ('system','backdated.row','success', {stamp})"
            " RETURNING occurred_at"
        )
        t1 = await app.fetchval("SELECT clock_timestamp()")
        assert t0 <= row["occurred_at"] <= t1, stamp


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_cannot_choose_audit_ids(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    """QA-S1T04-003 closed by audit_log_insert_guard: a supplied id is OVERRIDDEN from the sequence
    (override, not reject: chosen by the implementer; the stored row is always the trusted one)."""
    for forged in (987654321, 0, -5, 9223372036854775807):
        got = await app.fetchval(
            "INSERT INTO audit_log (id, actor_type, action, outcome) OVERRIDING SYSTEM VALUE"
            " VALUES ($1, 'system', 'x.y', 'success') RETURNING id",
            forged,
        )
        assert got != forged and 0 < got < 10**9
        assert (
            await owner.fetchval("SELECT count(*) FROM audit_log WHERE id = $1", forged)
            == 0
        )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_forged_id_collision_no_longer_breaks_next_insert(
    app: asyncpg.Connection, owner: asyncpg.Connection
) -> None:
    """QA-S1T04-003 DoS closed: pre-claiming the next sequence value does not break later inserts."""
    nxt = await owner.fetchval(
        "SELECT CASE WHEN is_called THEN last_value + 1 ELSE last_value END FROM audit_log_id_seq"
    )
    await app.execute(
        "INSERT INTO audit_log (id, actor_type, action, outcome) OVERRIDING SYSTEM VALUE"
        " VALUES ($1, 'system', 'forged.row', 'success')",
        nxt,
    )
    await app.execute(audit_sql("legit.one"))
    await app.execute(audit_sql("legit.two"))
    assert (
        await owner.fetchval(
            "SELECT count(*) FROM audit_log WHERE action IN ('forged.row','legit.one','legit.two')"
        )
        == 3
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_alter_system_is_denied(app: asyncpg.Connection) -> None:
    assert (
        await sqlstate(app.execute("ALTER SYSTEM SET log_statement = 'all'")) == DENIED
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_can_change_its_own_role_defaults_FINDING(
    app: asyncpg.Connection,
) -> None:
    """Characterisation (QA-S1T04-005, S4): an ordinary role may ALTER ROLE itself SET ...; so a
    role-level statement_timeout would not be a boundary against a compromised aegis_app either.
    ALTER DEFAULT PRIVILEGES for itself is likewise accepted but only affects objects aegis_app
    creates (it creates none in public)."""
    await tx_ok(app, "ALTER ROLE aegis_app SET statement_timeout = 0")
    await tx_ok(
        app,
        "ALTER DEFAULT PRIVILEGES IN SCHEMA public GRANT ALL ON TABLES TO aegis_app",
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
@pytest.mark.parametrize(
    ("sql", "op"),
    [
        ("UPDATE audit_log SET action='x.y'", "UPDATE"),
        (
            "UPDATE audit_log SET action='x.y' WHERE false",
            None,
        ),  # no row: row trigger cannot fire
        ("DELETE FROM audit_log", "DELETE"),
        ("TRUNCATE audit_log", "TRUNCATE"),
        ("TRUNCATE audit_log CASCADE", "TRUNCATE"),
        ("WITH d AS (DELETE FROM audit_log RETURNING 1) SELECT * FROM d", "DELETE"),
        (
            "MERGE INTO audit_log t USING (SELECT 1) s ON true WHEN MATCHED THEN DELETE",
            "DELETE",
        ),
    ],
)
async def test_trigger_layer_blocks_even_if_grants_were_wrong(
    app: asyncpg.Connection, owner: asyncpg.Connection, sql: str, op: str | None
) -> None:
    """Defence in depth: with UPDATE/DELETE/TRUNCATE (wrongly) granted, the triggers alone stop
    aegis_app. Grants are restored in finally (disposable DB only)."""
    await owner.execute(
        "GRANT UPDATE, DELETE, TRUNCATE ON public.audit_log TO aegis_app"
    )
    try:
        if op is None:
            await app.execute(sql)  # nothing to fire on
        else:
            tx = app.transaction()
            await tx.start()
            try:
                with pytest.raises(asyncpg.PostgresError) as ei:
                    await app.execute(sql)
            finally:
                await tx.rollback()
            assert "append-only" in str(ei.value) and op in str(ei.value), str(ei.value)
            assert ei.value.sqlstate == DENIED
        assert (
            await owner.fetchval("SELECT count(*) FROM audit_log WHERE action='x.y'")
            == 0
        )
        assert await owner.fetchval("SELECT count(*) FROM audit_log") == 3
    finally:
        await owner.execute(
            "REVOKE UPDATE, DELETE, TRUNCATE ON public.audit_log FROM aegis_app"
        )
    assert not await owner.fetchval(
        "SELECT has_table_privilege('aegis_app','audit_log','UPDATE')"
    )
