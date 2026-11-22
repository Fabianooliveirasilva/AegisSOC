"""Alembic environment (S1-T04).

Connects as ``aegis_owner`` (DDL) using the owner password file; the runtime role
``aegis_app`` can never run a migration. The URL is built from ``Settings`` as a
``sqlalchemy.engine.URL`` object: no credential is stored in ``alembic.ini``, rendered to a
string, or logged. Never point this at the persistent project ``aegissoc`` without the
maintainer's approval (SPRINT_01_EXECUTION_PROTOCOL section 6).
"""

import asyncio

from alembic import context
from sqlalchemy.engine import Connection
from sqlalchemy.ext.asyncio import create_async_engine
from sqlalchemy.pool import NullPool

from aegissoc.core.config import Settings
from aegissoc.core.db import Base, build_owner_url

# Importing the models registers them on Base.metadata (used by `alembic check`).
from aegissoc.platform.audit import models as _audit_models  # noqa: F401
from aegissoc.platform.auth import models as _auth_models  # noqa: F401

target_metadata = Base.metadata


def _run(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=target_metadata)
    with context.begin_transaction():
        context.run_migrations()


async def _run_async() -> None:
    engine = create_async_engine(build_owner_url(Settings()), poolclass=NullPool)
    try:
        async with engine.connect() as connection:
            await connection.run_sync(_run)
    finally:
        await engine.dispose()


def run_migrations_online() -> None:
    asyncio.run(_run_async())


if context.is_offline_mode():
    raise RuntimeError("offline migrations are not supported (no SQL script generation)")
run_migrations_online()
