"""The integration suite must never pass vacuously under ``make test-db-migrate-cycle``.

S1-T04 QA-S1T04-002 / SEC-04: with AEGIS_REQUIRE_DB=1 a missing or unreachable test database
makes the integration tests fail instead of skip.
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest

API_DIR = Path(__file__).resolve().parents[2]


def _run(extra_env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
    env.update(extra_env)
    return subprocess.run(
        [
            sys.executable,
            "-m",
            "pytest",
            "tests/integration/test_migration_cycle.py",
            "--no-cov",
            "-p",
            "no:cacheprovider",
            "-q",
        ],
        cwd=API_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )


@pytest.mark.req("AC-PLAT-08")
def test_unconfigured_db_skips_normally_but_fails_when_required() -> None:
    plain = _run({})
    assert plain.returncode == 0, plain.stdout
    assert "skipped" in plain.stdout

    required = _run({"AEGIS_REQUIRE_DB": "1"})
    assert required.returncode != 0, required.stdout
    assert "skipped" not in required.stdout.splitlines()[-1]
    assert "AEGIS_TEST_PG_HOST" in required.stdout


@pytest.mark.req("AC-PLAT-08")
def test_required_db_that_is_unreachable_fails() -> None:
    result = _run(
        {
            "AEGIS_REQUIRE_DB": "1",
            "AEGIS_TEST_PG_HOST": "192.0.2.1",  # TEST-NET-1, nothing answers
            "AEGIS_TEST_PG_PORT": "1",
            "AEGIS_TEST_PG_DB": "aegissoc",
            "AEGIS_TEST_PG_OWNER_PASSWORD_FILE": "/nonexistent/owner",
            "AEGIS_TEST_PG_APP_PASSWORD_FILE": "/nonexistent/app",
        }
    )
    assert result.returncode != 0, result.stdout
