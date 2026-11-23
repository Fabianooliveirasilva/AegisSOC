"""Static checks on migration 0001_platform (the behaviour is tested on the disposable DB)."""

import importlib.util
from pathlib import Path
from types import ModuleType

import pytest

_PATH = Path(__file__).resolve().parents[3] / "src/aegissoc/migrations/versions/0001_platform.py"


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("migration_0001", _PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.req("AC-PLAT-08")
def test_revision_is_the_root_of_a_linear_history() -> None:
    module = _load()
    assert module.revision == "0001"
    assert module.down_revision is None


@pytest.mark.req("AC-PLAT-08")
def test_docstring_declares_data_loss_and_both_directions_exist() -> None:
    module = _load()
    assert "data_loss: none" in (module.__doc__ or "")
    assert callable(module.upgrade)
    assert callable(module.downgrade)


@pytest.mark.req("SR-17")
def test_purge_function_is_hardened() -> None:
    sql = _load()._PURGE_FUNCTION
    assert "SECURITY DEFINER" in sql
    assert "SET search_path = public, pg_temp" in sql
    assert "interval '90 days'" in sql
    assert "audit.retention.purge" in sql


@pytest.mark.req("SR-17")
def test_trigger_function_checks_current_user_only() -> None:
    sql = _load()._TRIGGER_FUNCTION
    assert "current_user = 'aegis_owner'" in sql
    assert "current_setting" not in sql


@pytest.mark.req("SR-17")
def test_insert_guard_is_invoker_pinned_and_forces_server_values() -> None:
    module = _load()
    sql = module._INSERT_GUARD_FUNCTION
    assert "SECURITY DEFINER" not in sql
    assert "SET search_path = pg_catalog, pg_temp" in sql
    assert "current_user = 'aegis_owner'" in sql
    assert "NEW.id := pg_catalog.nextval" in sql
    assert "NEW.occurred_at := pg_catalog.clock_timestamp()" in sql
    assert "audit.retention.purge" in sql
    assert "current_setting" not in sql


@pytest.mark.req("SR-17")
def test_downgrade_refuses_non_empty_tables_without_the_explicit_opt_in(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    module = _load()
    calls: list[str] = []

    class _Bind:
        def execute(self, statement: object) -> "_Bind":
            calls.append(str(statement))
            return self

        def scalar(self) -> bool:
            return True

    monkeypatch.setattr(module.op, "get_bind", lambda: _Bind())
    monkeypatch.setattr(module.op, "execute", lambda sql: calls.append(str(sql)))
    monkeypatch.delenv("AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE", raising=False)
    with pytest.raises(RuntimeError, match="AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE"):
        module.downgrade()
    assert not any("DROP" in c for c in calls)
    for value in ("0", "true", ""):  # only the exact value 1 opts in
        monkeypatch.setenv("AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE", value)
        with pytest.raises(RuntimeError):
            module.downgrade()
