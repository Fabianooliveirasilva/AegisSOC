"""AC-PLAT-08: users / audit_log versus DATABASE_DESIGN section 2.1, column by column. QA-written."""

import asyncpg
import pytest
from helpers import audit_sql, sqlstate, tx_ok, tx_sqlstate, user_sql

pytestmark = pytest.mark.asyncio

# (udt_name, nullable, has_default) per DATABASE_DESIGN 2.1; id/created_at/updated_at are extras.
USERS = {
    "username": ("citext", False),
    "display_name": ("text", False),
    "email": ("citext", True),
    "password_hash": ("text", False),
    "role": ("text", False),
    "is_active": ("bool", False),
    "last_failed_login_at": ("timestamptz", True),
    "last_login_at": ("timestamptz", True),
    "password_changed_at": ("timestamptz", False),
}
AUDIT = {
    "id": ("int8", False),
    "occurred_at": ("timestamptz", False),
    "actor_type": ("text", False),
    "actor_id": ("uuid", True),
    "actor_label": ("text", True),
    "action": ("text", False),
    "target_type": ("text", True),
    "target_id": ("text", True),
    "outcome": ("text", False),
    "ip": ("inet", True),
    "request_id": ("text", True),
    "details": ("jsonb", False),
}


async def cols(c: asyncpg.Connection, table: str) -> dict[str, asyncpg.Record]:
    rows = await c.fetch(
        "SELECT column_name, udt_name, is_nullable, column_default, character_maximum_length,"
        " is_identity, identity_generation FROM information_schema.columns "
        "WHERE table_schema='public' AND table_name=$1",
        table,
    )
    return {r["column_name"]: r for r in rows}


@pytest.mark.req("AC-PLAT-07")
async def test_users_columns_match_design(owner: asyncpg.Connection) -> None:
    got = await cols(owner, "users")
    for name, (udt, nullable) in USERS.items():
        assert name in got, name
        assert got[name]["udt_name"] == udt, name
        assert (got[name]["is_nullable"] == "YES") is nullable, name
    extra = set(got) - set(USERS)
    assert extra == {
        "id",
        "created_at",
        "updated_at",
    }  # not in design 2.1: recorded as S4
    assert got["id"]["udt_name"] == "uuid" and got["id"]["is_nullable"] == "NO"
    assert got["is_active"]["column_default"] == "true"
    assert "now()" in got["created_at"]["column_default"]
    assert got["password_hash"]["character_maximum_length"] is None


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_audit_columns_match_design(owner: asyncpg.Connection) -> None:
    got = await cols(owner, "audit_log")
    assert set(got) == set(AUDIT)  # no updated_at (append-only)
    for name, (udt, nullable) in AUDIT.items():
        assert got[name]["udt_name"] == udt, name
        assert (got[name]["is_nullable"] == "YES") is nullable, name
    assert got["id"]["is_identity"] == "YES"
    assert got["id"]["identity_generation"] == "ALWAYS"
    assert "now()" in got["occurred_at"]["column_default"]
    assert "'{}'" in got["details"]["column_default"]


@pytest.mark.req("AC-PLAT-07")
@pytest.mark.req("AC-PLAT-08")
async def test_constraint_inventory_and_definitions(owner: asyncpg.Connection) -> None:
    rows = await owner.fetch(
        "SELECT conrelid::regclass::text t, conname, contype::text contype, pg_get_constraintdef(oid) d "
        "FROM pg_constraint WHERE connamespace='public'::regnamespace AND conrelid::regclass::text <> 'alembic_version'"
    )
    got = {(r["t"], r["conname"]): (r["contype"], r["d"]) for r in rows}
    assert set(got) == {
        ("users", "pk_users"),
        ("users", "uq_users_username"),
        ("users", "uq_users_email"),
        ("users", "ck_users_username_format"),
        ("users", "ck_users_role"),
        ("users", "ck_users_email_not_empty"),
        ("audit_log", "pk_audit_log"),
        ("audit_log", "ck_audit_log_actor_type"),
        ("audit_log", "ck_audit_log_outcome"),
        ("audit_log", "ck_audit_log_action_format"),
    }
    assert got[("users", "uq_users_username")][1] == "UNIQUE (username)"
    assert got[("users", "uq_users_email")][1] == "UNIQUE (email)"
    # the cast trap: the check must compare as text, not as citext
    assert "::text" in got[("users", "ck_users_username_format")][1]
    assert "{3,64}" in got[("users", "ck_users_username_format")][1]
    em = got[("users", "ck_users_email_not_empty")][1]
    # re-validation 2: now a whitespace-only regex instead of length() > 0
    assert "IS NULL" in em and "!~" in em and "::text" in em and "length" not in em, em
    act = got[("audit_log", "ck_audit_log_action_format")][1]
    assert (
        "[a-z]" in act
        and "[a-z0-9_]" in act
        and "length(action) <= 100" in act
        and "$'" in act
    ), act
    role = got[("users", "ck_users_role")][1]
    for r in ("admin", "detection_engineer", "analyst", "viewer"):
        assert f"'{r}'" in role
    actor = got[("audit_log", "ck_audit_log_actor_type")][1]
    for r in ("user", "api_key", "system", "ai_suggested_user"):
        assert f"'{r}'" in actor
    out = got[("audit_log", "ck_audit_log_outcome")][1]
    for r in ("success", "denied", "failure"):
        assert f"'{r}'" in out


@pytest.mark.req("AC-PLAT-07")
@pytest.mark.parametrize(
    "name", ["abc", "a.b", "a-b", "a_b", "a" * 64, "0" * 3, "a1.-_z"]
)
async def test_username_accepts(owner: asyncpg.Connection, name: str) -> None:
    await tx_ok(owner, user_sql(name))


@pytest.mark.req("AC-PLAT-07")
@pytest.mark.parametrize(
    "name",
    [
        "ADMIN",  # the cast trap: citext regex is case-insensitive, check must still reject
        "Admin",
        "aDmin",
        "ab",
        "a" * 65,
        "",
        "a b c",
        "abc\n",
        "\nabc",
        "ab\tc",
        "abc@x",
        "abç",
        "ａｂｃ",  # full-width
        "ab/c",
        "ab:c",
        "a" * 63 + "É",
    ],
)
async def test_username_rejects(owner: asyncpg.Connection, name: str) -> None:
    assert await tx_sqlstate(owner, user_sql(name)) == "23514"


@pytest.mark.req("AC-PLAT-07")
async def test_username_nul_is_refused_by_postgres(owner: asyncpg.Connection) -> None:
    with pytest.raises((asyncpg.PostgresError, ValueError)):
        await owner.execute(
            "INSERT INTO users (id, username, display_name, password_hash, role,"
            " password_changed_at) VALUES (gen_random_uuid(), $1, 'd','h','viewer', now())",
            "ab\x00c",
        )


@pytest.mark.req("AC-PLAT-07")
async def test_username_uniqueness_is_case_insensitive_even_without_check(
    owner: asyncpg.Connection,
) -> None:
    """Uniqueness itself is citext: drop the check inside a rolled-back DDL transaction."""
    tx = owner.transaction()
    await tx.start()
    try:
        await owner.execute(
            "ALTER TABLE users DROP CONSTRAINT ck_users_username_format"
        )
        await owner.execute(user_sql("alice"))
        assert await sqlstate(owner.execute(user_sql("ALICE"))) == "23505"
    finally:
        await tx.rollback()
    # and with the check in place a duplicate of any case is rejected one way or the other
    await owner.execute(user_sql("alice"))
    assert await tx_sqlstate(owner, user_sql("alice")) == "23505"
    assert await tx_sqlstate(owner, user_sql("ALICE")) in {"23514", "23505"}


@pytest.mark.req("AC-PLAT-07")
async def test_email_unique_case_insensitive_and_nulls_allowed(
    owner: asyncpg.Connection,
) -> None:
    ins = (
        "INSERT INTO users (id, username, display_name, password_hash, role, email,"
        " password_changed_at) VALUES (gen_random_uuid(), $1, 'd','h','viewer', $2, now())"
    )
    await owner.execute(ins, "usr1", "Bob@Example.com")
    assert await tx_sqlstate(owner, ins, "usr2", "bob@example.COM") == "23505"
    await owner.execute(ins, "usr3", None)
    await owner.execute(ins, "usr4", None)  # several NULL emails are fine
    # QA-S1T04-009(d) closed: the empty string is rejected by ck_users_email_not_empty
    assert await tx_sqlstate(owner, ins, "usr5", "") == "23514"
    assert await tx_sqlstate(owner, ins, "usr6", "") == "23514"
    # re-validation 2 (QA-S1T04-017 closed): whitespace-only is rejected too
    for i, blank in enumerate((" ", "  ", "\t", "\n", " \r\n ", "\u2003", "\u3000")):
        assert await tx_sqlstate(owner, ins, f"ws{i}", blank) == "23514", repr(blank)
    # not whitespace: still accepted (the CHECK is not email validation; zero-width space and NBSP are not \s in this PostgreSQL build: S4 note)
    for i, ok in enumerate(("a", " a ", "\u200b", "\u00a0", "x@y")):
        await tx_ok(owner, ins, f"okmail{i}", ok)


@pytest.mark.req("AC-PLAT-07")
@pytest.mark.parametrize("role", ["admin", "detection_engineer", "analyst", "viewer"])
async def test_role_accepts(owner: asyncpg.Connection, role: str) -> None:
    await tx_ok(owner, user_sql("alice", role))


@pytest.mark.req("AC-PLAT-07")
@pytest.mark.parametrize(
    "role",
    [
        "root",
        "Admin",
        "ADMIN",
        "admin ",
        " admin",
        "",
        "viewer\n",
        "detection-engineer",
    ],
)
async def test_role_rejects(owner: asyncpg.Connection, role: str) -> None:
    assert await tx_sqlstate(owner, user_sql("alice", role)) == "23514"


@pytest.mark.req("AC-PLAT-07")
@pytest.mark.parametrize(
    "column",
    ["username", "display_name", "password_hash", "role", "password_changed_at"],
)
async def test_users_not_null(owner: asyncpg.Connection, column: str) -> None:
    vals = {
        "username": "'alice'",
        "display_name": "'d'",
        "password_hash": "'h'",
        "role": "'viewer'",
        "password_changed_at": "now()",
    }
    vals[column] = "NULL"
    sql = (
        "INSERT INTO users (id, username, display_name, password_hash, role, password_changed_at)"
        f" VALUES (gen_random_uuid(), {vals['username']}, {vals['display_name']},"
        f" {vals['password_hash']}, {vals['role']}, {vals['password_changed_at']})"
    )
    assert await tx_sqlstate(owner, sql) == "23502"


@pytest.mark.req("AC-PLAT-07")
async def test_users_id_has_no_default_and_pk(owner: asyncpg.Connection) -> None:
    sql = (
        "INSERT INTO users (username, display_name, password_hash, role, password_changed_at)"
        " VALUES ('alice','d','h','viewer', now())"
    )
    assert await tx_sqlstate(owner, sql) == "23502"  # app side UUIDv7 only
    await owner.execute(user_sql("alice"))
    dup = "INSERT INTO users (id, username, display_name, password_hash, role, password_changed_at) SELECT id, 'bob','d','h','viewer', now() FROM users"
    assert await tx_sqlstate(owner, dup) == "23505"


@pytest.mark.req("AC-PLAT-07")
async def test_users_defaults(owner: asyncpg.Connection) -> None:
    await owner.execute(user_sql("alice"))
    r = await owner.fetchrow(
        "SELECT is_active, created_at, updated_at, last_login_at FROM users"
    )
    assert (
        r["is_active"] is True
        and r["created_at"] is not None
        and r["last_login_at"] is None
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.parametrize("a", ["user", "api_key", "system", "ai_suggested_user"])
async def test_audit_actor_type_accepts(owner: asyncpg.Connection, a: str) -> None:
    await tx_ok(
        owner,
        f"INSERT INTO audit_log (actor_type, action, outcome) VALUES ('{a}','x.y','success')",
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.parametrize("a", ["User", "SYSTEM", "robot", "", "system "])
async def test_audit_actor_type_rejects(owner: asyncpg.Connection, a: str) -> None:
    sql = f"INSERT INTO audit_log (actor_type, action, outcome) VALUES ('{a}','x.y','success')"
    assert await tx_sqlstate(owner, sql) == "23514"


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.parametrize("o", ["success", "denied", "failure"])
async def test_audit_outcome_accepts(owner: asyncpg.Connection, o: str) -> None:
    await tx_ok(
        owner,
        f"INSERT INTO audit_log (actor_type, action, outcome) VALUES ('user','x.y','{o}')",
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.parametrize("o", ["ok", "Success", "", "error", "failure\n"])
async def test_audit_outcome_rejects(owner: asyncpg.Connection, o: str) -> None:
    sql = f"INSERT INTO audit_log (actor_type, action, outcome) VALUES ('user','x.y','{o}')"
    assert await tx_sqlstate(owner, sql) == "23514"


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.parametrize(
    "column", ["actor_type", "action", "outcome", "details", "occurred_at"]
)
async def test_audit_not_null(owner: asyncpg.Connection, column: str) -> None:
    vals = {
        "actor_type": "'system'",
        "action": "'x.y'",
        "outcome": "'success'",
        "details": "'{}'::jsonb",
        "occurred_at": "now()",
    }
    vals[column] = "NULL"
    sql = (
        "INSERT INTO audit_log (actor_type, action, outcome, details, occurred_at) VALUES "
        f"({vals['actor_type']}, {vals['action']}, {vals['outcome']}, {vals['details']},"
        f" {vals['occurred_at']})"
    )
    assert await tx_sqlstate(owner, sql) == "23502"


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_audit_defaults_and_types(owner: asyncpg.Connection) -> None:
    await owner.execute(audit_sql())
    r = await owner.fetchrow("SELECT * FROM audit_log")
    assert r["details"] == "{}" or r["details"] == {}  # asyncpg returns jsonb as str
    assert r["actor_id"] is None and r["ip"] is None and r["id"] >= 1
    await owner.execute(
        "INSERT INTO audit_log (actor_type, action, outcome, ip, actor_id) VALUES"
        " ('user','x.y','success','10.0.0.1'::inet, gen_random_uuid())"
    )
    assert (
        await tx_sqlstate(
            owner,
            "INSERT INTO audit_log (actor_type, action, outcome, ip) VALUES ('user','x.y','success','not-an-ip')",
        )
        == "22P02"
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
async def test_audit_id_is_identity_always_and_monotonic(
    owner: asyncpg.Connection,
) -> None:
    for _ in range(3):
        await owner.execute(audit_sql())
    ids = [r["id"] for r in await owner.fetch("SELECT id FROM audit_log ORDER BY id")]
    assert ids == sorted(ids) and len(set(ids)) == 3
    assert (
        await tx_sqlstate(
            owner,
            "INSERT INTO audit_log (id, actor_type, action, outcome) VALUES (999,'system','x.y','success')",
        )
        == "428C9"
    )


@pytest.mark.req("AC-PLAT-07")
@pytest.mark.req("AC-PLAT-08")
async def test_no_other_objects_in_public(owner: asyncpg.Connection) -> None:
    rels = {
        (r["relname"], r["relkind"])
        for r in await owner.fetch(
            "SELECT relname, relkind::text AS relkind FROM pg_class WHERE relnamespace='public'::regnamespace"
        )
    }
    tables = {n for n, k in rels if k == "r"}
    assert tables == {"users", "audit_log"} | (
        {"alembic_version"} & {n for n, _ in rels}
    )
    assert {n for n, k in rels if k == "S"} == {"audit_log_id_seq"}
    assert {n for n, k in rels if k in {"v", "m"}} == set()
