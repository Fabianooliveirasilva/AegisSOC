"""core.db against the real database as aegis_app, plus the ORM models (S1-T04, SR-17)."""

import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated

import pytest
import pytest_asyncio
from pgtools import CHECK_VIOLATION, Db, PgEnv, raises_pg
from sqlalchemy import select, text
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from aegissoc.core.config import Settings
from aegissoc.core.db import build_engine, build_sessionmaker, session_dependency
from aegissoc.core.ids import new_id
from aegissoc.platform.audit.models import AuditLog
from aegissoc.platform.auth.models import User


def _settings(pg: PgEnv, monkeypatch: pytest.MonkeyPatch) -> Settings:
    for key in [k for k in os.environ if k.startswith("AEGIS_")]:
        monkeypatch.delenv(key)
    monkeypatch.setenv("AEGIS_ENV", "ci")
    monkeypatch.setenv("AEGIS_DATABASE_URL", pg.database_url())
    monkeypatch.setenv("AEGIS_DATABASE_PASSWORD_FILE", str(Path(pg.app_password_file)))
    return Settings()


@pytest_asyncio.fixture
async def sessionmaker_(
    migrated: PgEnv, owner: Db, monkeypatch: pytest.MonkeyPatch
) -> AsyncIterator[async_sessionmaker[AsyncSession]]:
    engine = build_engine(_settings(migrated, monkeypatch))
    try:
        yield build_sessionmaker(engine)
    finally:
        await engine.dispose()


def _user(username: str) -> User:
    return User(
        username=username,
        display_name="Synthetic User",
        password_hash="$argon2id$synthetic",  # noqa: S106  fake value, not a credential
        role="analyst",
        password_changed_at=datetime.now(UTC),
    )


@pytest.mark.req("SR-16")
async def test_engine_connects_as_the_app_role_with_a_15s_statement_timeout(
    sessionmaker_: async_sessionmaker[AsyncSession],
) -> None:
    async with sessionmaker_() as session:
        assert (await session.execute(text("SELECT current_user"))).scalar() == "aegis_app"
        assert (await session.execute(text("SHOW statement_timeout"))).scalar() == "15s"


@pytest.mark.req("SR-17")
async def test_dependency_commits_on_success_and_rolls_back_on_error(
    sessionmaker_: async_sessionmaker[AsyncSession],
) -> None:
    get_session = session_dependency(sessionmaker_)

    # success: committed when the generator finishes normally
    gen = get_session()
    session = await anext(gen)
    session.add(_user("committed.user"))
    with pytest.raises(StopAsyncIteration):
        await anext(gen)

    # error: the exception thrown into the generator rolls everything back
    gen = get_session()
    session = await anext(gen)
    session.add(_user("rolled.back.user"))
    await session.flush()
    with pytest.raises(RuntimeError, match="boom"):
        await gen.athrow(RuntimeError("boom"))

    async with sessionmaker_() as check:
        names = set((await check.execute(select(User.username))).scalars())
    assert names == {"committed.user"}


@pytest.mark.req("AC-PLAT-08")
async def test_models_round_trip_and_database_checks_apply(
    sessionmaker_: async_sessionmaker[AsyncSession],
) -> None:
    async with sessionmaker_() as session, session.begin():
        user = _user("model.user")
        session.add(user)
        session.add(
            AuditLog(
                actor_type="user",
                actor_id=user.id,
                actor_label="model.user",
                action="auth.login.success",
                outcome="success",
                ip="192.0.2.10",
                request_id="req-12345678",
                details={"k": "v"},
            )
        )
    async with sessionmaker_() as session:
        row = (await session.execute(select(AuditLog))).scalar_one()
        assert row.id > 0
        assert row.details == {"k": "v"}
        assert row.occurred_at is not None
        stored = (await session.execute(select(User))).scalar_one()
        assert stored.id.version == 7
        assert stored.is_active is True
        assert stored.created_at is not None

    async with sessionmaker_() as session:
        session.add(AuditLog(actor_type="bogus", action="x.y", outcome="success"))
        with pytest.raises(DBAPIError, match="ck_audit_log_actor_type"):
            await session.commit()
    async with sessionmaker_() as session:
        session.add(AuditLog(actor_type="system", action="x.y", outcome="bogus"))
        with pytest.raises(DBAPIError, match="ck_audit_log_outcome"):
            await session.commit()


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize(
    ("username", "role", "constraint"),
    [
        ("ab", "analyst", "ck_users_username_format"),  # too short
        ("a" * 65, "analyst", "ck_users_username_format"),  # too long
        ("Upper.Case", "analyst", "ck_users_username_format"),  # citext regex is case-insensitive
        ("bad name", "analyst", "ck_users_username_format"),
        ("good.name", "superuser", "ck_users_role"),
    ],
)
async def test_user_check_constraints(
    sessionmaker_: async_sessionmaker[AsyncSession],
    username: str,
    role: str,
    constraint: str,
) -> None:
    user = _user(username)
    user.role = role
    async with sessionmaker_() as session:
        session.add(user)
        with pytest.raises(DBAPIError, match=constraint):
            await session.commit()


@pytest.mark.req("AC-PLAT-08")
async def test_username_and_email_are_unique_case_insensitively(
    sessionmaker_: async_sessionmaker[AsyncSession],
) -> None:
    first = _user("dup.user")
    first.email = "Dup@example.test"
    second = _user("dup.user2")
    second.email = "dup@EXAMPLE.test"
    async with sessionmaker_() as session, session.begin():
        session.add(first)
    async with sessionmaker_() as session:
        session.add(second)
        with pytest.raises(DBAPIError, match="uq_users_email"):
            await session.commit()
    assert new_id().version == 7


@pytest.mark.req("SR-17")
async def test_commit_happens_before_the_response_and_a_failing_commit_is_not_a_200(
    sessionmaker_: async_sessionmaker[AsyncSession],
) -> None:
    import httpx
    from fastapi import FastAPI
    from sqlalchemy import event
    from starlette.types import Message, Receive, Scope, Send

    from aegissoc.core.db import session_depends

    log: list[str] = []
    fail_commit = False

    def _on_before_commit(_session: object) -> None:
        if fail_commit:
            raise RuntimeError("commit failed")

    def _on_after_commit(_session: object) -> None:
        log.append("commit")

    event.listen(sessionmaker_.class_.sync_session_class, "before_commit", _on_before_commit)
    event.listen(sessionmaker_.class_.sync_session_class, "after_commit", _on_after_commit)

    app = FastAPI()

    @app.post("/users/{name}")
    async def create(
        name: str, session: Annotated[AsyncSession, session_depends(sessionmaker_)]
    ) -> dict[str, str]:
        session.add(_user(name))
        return {"created": name}

    async def recording(scope: Scope, receive: Receive, send: Send) -> None:
        async def spy(message: Message) -> None:
            if message["type"] == "http.response.start":
                log.append(f"response.start:{message['status']}")
            await send(message)

        await app(scope, receive, spy)

    transport = httpx.ASGITransport(app=recording, raise_app_exceptions=False)
    try:
        async with httpx.AsyncClient(transport=transport, base_url="http://t") as client:
            ok = await client.post("/users/stored.user")
            fail_commit = True
            bad = await client.post("/users/lost.user")
    finally:
        event.remove(sessionmaker_.class_.sync_session_class, "before_commit", _on_before_commit)
        event.remove(sessionmaker_.class_.sync_session_class, "after_commit", _on_after_commit)

    assert ok.status_code == 200
    assert log[:2] == ["commit", "response.start:200"]
    assert bad.status_code == 500
    assert log[2:] == ["response.start:500"]
    async with sessionmaker_() as check:
        names = set((await check.execute(select(User.username))).scalars())
    assert names == {"stored.user"}


_INSERT_USER_EMAIL = (
    "INSERT INTO public.users (id, username, display_name, email, password_hash, role, "
    "password_changed_at) VALUES (gen_random_uuid(), :u, 'X', :e, 'h', 'viewer', now())"
)


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("email", ["", " ", "\t", "\n", " \r\n\t "])
async def test_email_check_rejects_empty_and_whitespace_only(
    app: Db, owner: Db, email: str
) -> None:
    # ck_users_email_not_empty is a whitespace regex, not length() > 0 (QA-S1T04-021: A11).
    with raises_pg(CHECK_VIOLATION, match="ck_users_email_not_empty"):
        await app.execute(_INSERT_USER_EMAIL, u="blank.mail", e=email)
    assert await owner.fetchval("SELECT count(*) FROM public.users") == 0


@pytest.mark.req("AC-PLAT-08")
async def test_email_check_accepts_null_and_a_real_address(app: Db, owner: Db) -> None:
    assert await app.execute(_INSERT_USER_EMAIL, u="no.mail", e=None) == 1
    assert await app.execute(_INSERT_USER_EMAIL, u="has.mail", e=" a@example.test") == 1
    assert await owner.fetchval("SELECT count(*) FROM public.users") == 2
