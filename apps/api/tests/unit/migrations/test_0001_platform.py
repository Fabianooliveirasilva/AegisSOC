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
