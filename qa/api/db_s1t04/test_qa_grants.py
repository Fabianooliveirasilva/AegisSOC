"""DATABASE_DESIGN 6: grants matrix of aegis_app on every object, from the catalogs. QA-written."""

import asyncpg
import pytest
from helpers import sqlstate

pytestmark = pytest.mark.asyncio


async def privs(c: asyncpg.Connection, role: str, sql: str, *args: object) -> set[str]:
    return {r[0] for r in await c.fetch(sql, *args)}


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_table_privilege_matrix(owner: asyncpg.Connection) -> None:
    allp = ["SELECT", "INSERT", "UPDATE", "DELETE", "TRUNCATE", "REFERENCES", "TRIGGER"]
    want = {
        "users": {"SELECT", "INSERT", "UPDATE"},
        "audit_log": {"SELECT", "INSERT"},
        "alembic_version": set(),
    }
    for table, expected in want.items():
        got = {
            p
            for p in allp
            if await owner.fetchval(
                "SELECT has_table_privilege('aegis_app', $1, $2)", f"public.{table}", p
            )
        }
        assert got == expected, (table, got)


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_acl_text_has_no_public_or_extra_grantee(
    owner: asyncpg.Connection,
) -> None:
    rows = await owner.fetch(
        "SELECT relname, relkind::text k, relacl::text acl FROM pg_class"
        " WHERE relnamespace='public'::regnamespace AND relkind IN ('r','S','v','m','f','p')"
    )
    acl = {r["relname"]: r["acl"] for r in rows}
    assert acl["users"] == "{aegis_owner=arwdDxt/aegis_owner,aegis_app=arw/aegis_owner}"
    assert (
        acl["audit_log"] == "{aegis_owner=arwdDxt/aegis_owner,aegis_app=ar/aegis_owner}"
    )
    assert (
        acl["audit_log_id_seq"]
        == "{aegis_owner=rwU/aegis_owner,aegis_app=U/aegis_owner}"
    )
    # no grantee-less ("=...") entries (that would be PUBLIC) anywhere
    for name, a in acl.items():
        if a is not None:
            assert "{=" not in a and ",=" not in a, (name, a)
    # extension-created tables or views: none
    assert {r["relname"] for r in rows if r["k"] in {"v", "m", "f", "p"}} == set()


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_sequence_privileges(owner: asyncpg.Connection) -> None:
    got = {
        p
        for p in ("USAGE", "SELECT", "UPDATE")
        if await owner.fetchval(
            "SELECT has_sequence_privilege('aegis_app','public.audit_log_id_seq',$1)", p
        )
    }
    # USAGE needed for identity inserts; UPDATE (setval) must not be granted
    assert "UPDATE" not in got and "USAGE" in got


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_cannot_setval_the_sequence(app: asyncpg.Connection) -> None:
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await app.fetchval("SELECT setval('public.audit_log_id_seq', 1)")


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_column_level_privileges_are_not_widening(
    owner: asyncpg.Connection,
) -> None:
    n = await owner.fetchval(
        "SELECT count(*) FROM information_schema.column_privileges WHERE grantee='aegis_app'"
        " AND table_name='audit_log' AND privilege_type IN ('UPDATE','REFERENCES')"
    )
    assert n == 0


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_information_schema_table_grants(owner: asyncpg.Connection) -> None:
    rows = await owner.fetch(
        "SELECT table_name, privilege_type FROM information_schema.role_table_grants"
        " WHERE grantee='aegis_app' AND table_schema='public'"
    )
    got: dict[str, set[str]] = {}
    for r in rows:
        got.setdefault(r["table_name"], set()).add(r["privilege_type"])
    assert got == {
        "users": {"SELECT", "INSERT", "UPDATE"},
        "audit_log": {"SELECT", "INSERT"},
    }
    # PUBLIC holds nothing on public tables
    n = await owner.fetchval(
        "SELECT count(*) FROM information_schema.role_table_grants WHERE grantee='PUBLIC'"
        " AND table_schema='public'"
    )
    assert n == 0


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_function_privileges(owner: asyncpg.Connection) -> None:
    rows = await owner.fetch(
        "SELECT p.proname, p.proacl::text acl FROM pg_proc p JOIN pg_depend d ON false"
        " WHERE false"
    )
    assert rows == []
    fns = await owner.fetch(
        "SELECT p.proname, p.proacl::text acl, p.prosecdef FROM pg_proc p"
        " WHERE p.pronamespace='public'::regnamespace AND NOT EXISTS ("
        " SELECT 1 FROM pg_depend d WHERE d.objid=p.oid AND d.deptype='e')"
    )
    assert {f["proname"] for f in fns} == {
        "audit_log_guard",
        "audit_log_insert_guard",
        "aegis_purge_audit_before",
    }
    # only the two SECURITY DEFINER-relevant functions are non-extension functions in public,
    # and exactly one (the purge) is SECURITY DEFINER
    assert [f["proname"] for f in fns if f["prosecdef"]] == ["aegis_purge_audit_before"]
    assert not await owner.fetchval(
        "SELECT has_function_privilege('aegis_app','public.audit_log_guard()','EXECUTE')"
    )
    assert not await owner.fetchval(
        "SELECT has_function_privilege('aegis_app','public.audit_log_insert_guard()','EXECUTE')"
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_schema_and_database_privileges(owner: asyncpg.Connection) -> None:
    assert not await owner.fetchval(
        "SELECT has_schema_privilege('aegis_app','public','CREATE')"
    )
    assert await owner.fetchval(
        "SELECT has_schema_privilege('aegis_app','public','USAGE')"
    )
    assert not await owner.fetchval(
        "SELECT has_database_privilege('aegis_app','aegissoc','CREATE')"
    )
    assert await owner.fetchval(
        "SELECT has_database_privilege('aegis_app','aegissoc','CONNECT')"
    )
    acl = await owner.fetchval(
        "SELECT nspacl::text FROM pg_namespace WHERE nspname='public'"
    )
    import re

    public = [e for e in acl.strip("{}").split(",") if e.startswith("=")]
    assert public and all("C" not in e.split("/")[0] for e in public), acl  # USAGE only
    del re


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_TEMP_is_revoked_from_PUBLIC(
    owner: asyncpg.Connection, app: asyncpg.Connection
) -> None:
    """QA-S1T04-007 fixed in 0001: no role (PUBLIC) may create temporary objects."""
    acl = await owner.fetchval(
        "SELECT datacl::text FROM pg_database WHERE datname='aegissoc'"
    )
    public = [e for e in (acl or "").strip("{}").split(",") if e.startswith("=")]
    assert all("T" not in e.split("/")[0] for e in public), acl  # no PUBLIC TEMPORARY
    assert not await owner.fetchval(
        "SELECT has_database_privilege('aegis_app','aegissoc','TEMPORARY')"
    )
    assert await owner.fetchval(
        "SELECT has_database_privilege('aegis_app','aegissoc','CONNECT')"
    )
    assert await sqlstate(app.execute("CREATE TEMP TABLE t (i int)")) == "42501"
    assert await sqlstate(app.execute("CREATE TEMP VIEW v AS SELECT 1")) == "42501"
    # the application's normal work needs no temp objects
    await app.execute("SELECT count(*) FROM audit_log")


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_default_privileges_are_empty(owner: asyncpg.Connection) -> None:
    """No ALTER DEFAULT PRIVILEGES exists: tables from later migrations need explicit grants."""
    assert await owner.fetchval("SELECT count(*) FROM pg_default_acl") == 0


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_no_unexpected_objects_owned_by_roles(owner: asyncpg.Connection) -> None:
    objs = await owner.fetch(
        "SELECT c.relname, pg_get_userbyid(c.relowner) o FROM pg_class c"
        " WHERE c.relnamespace='public'::regnamespace"
    )
    assert {r["o"] for r in objs} == {"aegis_owner"}
    assert (
        await owner.fetchval(
            "SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='public'"
        )
        == "aegis_owner"
    )


@pytest.mark.req("SR-16")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_reads_no_system_secrets(app: asyncpg.Connection) -> None:
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await app.fetch("SELECT * FROM pg_authid")
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await app.fetch("SELECT pg_read_file('/etc/passwd')")
    with pytest.raises(asyncpg.InsufficientPrivilegeError):
        await app.execute("COPY (SELECT 1) TO '/tmp/qa_x'")


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-17")
@pytest.mark.req("TC-SEC-19")
async def test_app_role_has_no_statement_timeout_at_role_level_FINDING(
    owner: asyncpg.Connection, app: asyncpg.Connection
) -> None:
    """Characterisation (QA-S1T04-005, S4): design 6 lists 15 s as role default; not applied."""
    assert (
        await owner.fetchval("SELECT rolconfig FROM pg_roles WHERE rolname='aegis_app'")
        is None
    )
    assert await app.fetchval("SHOW statement_timeout") == "0"
