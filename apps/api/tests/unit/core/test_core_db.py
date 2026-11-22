"""core.db: URL building without leaking secrets, engine settings, session transaction rules."""

import os
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import Any, Self

import pytest

from aegissoc.core.config import Settings
from aegissoc.core.db import (
    POOL_SIZE,
    STATEMENT_TIMEOUT_MS,
    Base,
    build_app_url,
    build_engine,
    build_owner_url,
    build_sessionmaker,
    session_dependency,
)


@pytest.fixture
def settings_factory(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Callable[..., Settings]:
    def make(*, owner: bool = True, app: bool = True) -> Settings:
        for key in [k for k in os.environ if k.startswith("AEGIS_")]:
            monkeypatch.delenv(key)
        monkeypatch.setenv("AEGIS_ENV", "ci")
        monkeypatch.setenv("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@db.test:5432/x")
        if app:
            f = tmp_path / "app"
            f.write_text("app-pw-synthetic\n")
            monkeypatch.setenv("AEGIS_DATABASE_PASSWORD_FILE", str(f))
        if owner:
            g = tmp_path / "owner"
            g.write_text("owner-pw-synthetic\n")
            monkeypatch.setenv("AEGIS_DATABASE_OWNER_PASSWORD_FILE", str(g))
        return Settings()

    return make


@pytest.mark.req("SR-16")
def test_app_url_uses_the_app_password_and_hides_it_when_rendered(
    settings_factory: Callable[..., Settings],
) -> None:
    url = build_app_url(settings_factory())
    assert url.username == "aegis_app"
    assert url.password == "app-pw-synthetic"  # noqa: S105
    assert "app-pw-synthetic" not in repr(url)
    assert "app-pw-synthetic" not in str(url)


@pytest.mark.req("SR-16")
def test_app_url_has_no_password_when_none_is_configured(
    settings_factory: Callable[..., Settings],
) -> None:
    assert build_app_url(settings_factory(app=False)).password is None


@pytest.mark.req("SR-16")
def test_app_url_never_uses_the_owner_password(settings_factory: Callable[..., Settings]) -> None:
    url = build_app_url(settings_factory())
    assert url.password != "owner-pw-synthetic"  # noqa: S105


@pytest.mark.req("SR-16")
def test_owner_url_forces_the_owner_role_and_password(
    settings_factory: Callable[..., Settings],
) -> None:
    url = build_owner_url(settings_factory())
    assert url.username == "aegis_owner"
    assert url.password == "owner-pw-synthetic"  # noqa: S105
    assert (url.host, url.port, url.database) == ("db.test", 5432, "x")
    assert "owner-pw-synthetic" not in repr(url)


@pytest.mark.req("SR-16")
def test_owner_url_fails_fast_without_the_owner_password_file(
    settings_factory: Callable[..., Settings],
) -> None:
    with pytest.raises(ValueError, match="AEGIS_DATABASE_OWNER_PASSWORD_FILE") as exc:
        build_owner_url(settings_factory(owner=False))
    assert "pw-synthetic" not in str(exc.value)


@pytest.mark.req("SR-17")
async def test_engine_has_pool_size_10_and_15s_statement_timeout(
    settings_factory: Callable[..., Settings],
) -> None:
    engine = build_engine(settings_factory())
    try:
        assert POOL_SIZE == 10
        assert engine.pool.size() == 10  # type: ignore[attr-defined]
        assert STATEMENT_TIMEOUT_MS == 15_000
        assert engine.url.username == "aegis_app"
        assert "app-pw-synthetic" not in repr(engine)
    finally:
        await engine.dispose()


class _FakeSession:
    def __init__(self, log: list[str]) -> None:
        self.log = log

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *exc: object) -> None:
        self.log.append("close")

    def begin(self) -> "_FakeTransaction":
        return _FakeTransaction(self.log)


class _FakeTransaction:
    def __init__(self, log: list[str]) -> None:
        self.log = log

    async def __aenter__(self) -> Self:
        self.log.append("begin")
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.log.append("rollback" if exc_type else "commit")


def _dependency(log: list[str]) -> Any:
    def factory() -> _FakeSession:
        return _FakeSession(log)

    return session_dependency(factory)  # type: ignore[arg-type]


@pytest.mark.req("SR-17")
async def test_dependency_commits_when_the_request_succeeds() -> None:
    log: list[str] = []
    gen = _dependency(log)()
    await anext(gen)
    with pytest.raises(StopAsyncIteration):
        await anext(gen)
    assert log == ["begin", "commit", "close"]


@pytest.mark.req("SR-17")
async def test_dependency_rolls_back_when_the_request_fails() -> None:
    log: list[str] = []
    gen = _dependency(log)()
    await anext(gen)
    with pytest.raises(RuntimeError, match="boom"):
        await gen.athrow(RuntimeError("boom"))
    assert log == ["begin", "rollback", "close"]


@pytest.mark.req("AC-PLAT-08")
def test_base_metadata_uses_the_naming_convention() -> None:
    assert Base.metadata.naming_convention["pk"] == "pk_%(table_name)s"


@pytest.mark.req("SR-17")
async def test_sessionmaker_keeps_objects_readable_after_commit(
    settings_factory: Callable[..., Settings],
) -> None:
    engine = build_engine(settings_factory())
    try:
        assert build_sessionmaker(engine).kw["expire_on_commit"] is False
    finally:
        await engine.dispose()
