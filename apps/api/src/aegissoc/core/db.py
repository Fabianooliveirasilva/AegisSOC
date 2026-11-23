"""core.db: async engine, declarative base and the per-request session (S1-T04).

Security reasoning (SR-16, SR-17, DATABASE_DESIGN section 6):

* The database URL never carries a password (enforced by ``Settings``). The password is
  taken from the ``*_FILE`` secret and attached here to a ``sqlalchemy.engine.URL`` object,
  which is handed to the engine as an object and never rendered to a string, so it cannot
  end up in a log line, a repr or an exception message.
* Two roles exist. The api and worker connect as ``aegis_app`` (DML only, no DDL, no
  TRUNCATE, SELECT/INSERT only on ``audit_log``). Migrations connect as ``aegis_owner``;
  its password is read only through ``Settings.database_owner_password`` by the Alembic
  environment. ``build_engine`` never touches the owner password.
* ``statement_timeout`` (15 s) and ``idle_in_transaction_session_timeout`` (30 s, so a
  stalled handler holding a transaction open cannot pin locks or a pool slot) are applied per
  connection from the application (``server_settings``) because ``ALTER ROLE aegis_app SET
  ...`` needs CREATEROLE/superuser, which ``aegis_owner`` deliberately lacks.
* ``hide_parameters=True``: a database error never renders the bound parameter values, so a
  value bound in a failing statement cannot reach a log line or an error message.

SESSION LIFETIME (QA-S1T04-015): ``session_depends`` uses ``scope="function"``, so the
session is committed and closed when the route function returns, BEFORE the response is
streamed. Streaming responses (``StreamingResponse``, SSE) and background tasks therefore
MUST NOT use the injected session; they open their own from the sessionmaker. The only
ready-made ``Depends`` is ``session_depends``; ``session_dependency`` is only the building
block (a plain callable, never a module-level ``Depends``), kept public for tests. Never wrap
it in a bare ``Depends(...)``: that loses ``scope="function"`` and commits after the response.
"""

from collections.abc import AsyncGenerator, Callable
from typing import Final

from fastapi import Depends
from fastapi.params import Depends as DependsParam
from sqlalchemy import MetaData
from sqlalchemy.engine import URL, make_url
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from aegissoc.core.config import Settings

POOL_SIZE: Final = 10
STATEMENT_TIMEOUT_MS: Final = 15_000
IDLE_IN_TRANSACTION_TIMEOUT_MS: Final = 30_000
OWNER_ROLE: Final = "aegis_owner"

NAMING_CONVENTION: Final = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_N_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


class Base(DeclarativeBase):
    """Declarative base shared by every module's models (one metadata, one migration history)."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


def build_app_url(settings: Settings) -> URL:
    """URL for the runtime role (``aegis_app``): configured URL plus the secret-file password."""
    url = make_url(settings.database_url)
    secret = settings.database_password
    if secret is not None:
        url = url.set(password=secret.get_secret_value())
    return url


def build_owner_url(settings: Settings) -> URL:
    """URL for migrations: same host and database, user ``aegis_owner``, owner password file.

    Only the Alembic environment calls this. Raises ``ValueError`` (naming the setting, never
    the value) when the owner password file was not configured.
    """
    secret = settings.database_owner_password
    if secret is None:
        raise ValueError("AEGIS_DATABASE_OWNER_PASSWORD_FILE must be set to run migrations")
    return make_url(settings.database_url).set(
        username=OWNER_ROLE, password=secret.get_secret_value()
    )


def build_engine(settings: Settings) -> AsyncEngine:
    """Async engine for the api/worker: pool of 10, statement and idle-in-transaction timeouts."""
    return create_async_engine(
        build_app_url(settings),
        pool_size=POOL_SIZE,
        max_overflow=0,
        pool_timeout=10,
        pool_pre_ping=True,
        hide_parameters=True,
        connect_args={
            "server_settings": {
                "statement_timeout": str(STATEMENT_TIMEOUT_MS),
                "idle_in_transaction_session_timeout": str(IDLE_IN_TRANSACTION_TIMEOUT_MS),
            }
        },
    )


def build_sessionmaker(engine: AsyncEngine) -> async_sessionmaker[AsyncSession]:
    """Session factory. ``expire_on_commit=False`` keeps returned objects readable."""
    return async_sessionmaker(engine, expire_on_commit=False)


def session_dependency(
    sessionmaker: async_sessionmaker[AsyncSession],
) -> Callable[[], AsyncGenerator[AsyncSession]]:
    """Build a FastAPI dependency yielding one transaction-scoped session per request.

    The transaction commits when the request handler returns normally and rolls back on any
    exception (including ``HTTPException``), so a failed request never leaves partial writes.
    Audit rows that must survive a failed action therefore have to be written by the caller
    in a separate session (S1-T08 decides how).

    IMPORTANT: since FastAPI 0.106 the exit code of a ``yield`` dependency runs AFTER the
    response is sent unless the dependency has ``scope="function"``; then a failed commit
    would still return 200. Declare it through ``session_depends`` (which bakes the scope
    in), never with a bare ``Depends(get_session)``.
    """

    async def get_session() -> AsyncGenerator[AsyncSession]:
        async with sessionmaker() as session, session.begin():
            yield session

    return get_session


def session_depends(sessionmaker: async_sessionmaker[AsyncSession]) -> DependsParam:
    """``Depends`` for the per-request session, with ``scope="function"`` baked in.

    Usage: ``session: Annotated[AsyncSession, session_depends(sessionmaker)]``. The commit
    happens when the route function returns, before the response starts, so a failing commit
    produces an error response and never a 200 for work that was not stored.
    """
    dependency: DependsParam = Depends(session_dependency(sessionmaker), scope="function")
    return dependency
