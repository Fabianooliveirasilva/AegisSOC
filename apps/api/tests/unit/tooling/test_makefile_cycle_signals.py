"""test-db-migrate-cycle tears the disposable DB down on INT/TERM/HUP too (S1-T04, B-5, QA-013).

Drives the real recipe with a fake ``make`` (logs the sub-targets) and a fake ``uv`` that sleeps,
so neither Docker nor a database is touched. A signal sent to the whole process group while the
"tests" run must still run ``test-db-down`` exactly once and exit non-zero.
"""

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[5]
ENV_OUT = """AEGIS_TEST_PG_HOST=127.0.0.1
AEGIS_TEST_PG_PORT=5432
AEGIS_TEST_PG_DB=aegissoc
AEGIS_TEST_PG_OWNER_PASSWORD_FILE=/nonexistent/owner
AEGIS_TEST_PG_APP_PASSWORD_FILE=/nonexistent/app
"""
FAKE_MAKE = """#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$*" in
  *test-db-up*|*test-db-down*) exit 0;;
  *test-db-env*) cat "$FAKE_ENV_FILE"; exit 0;;
esac
exit 99
"""
FAKE_UV = """#!/bin/sh
echo "UV-RUNNING" >> "$FAKE_LOG"
sleep 3
echo "== 1 passed in 3s =="
"""


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.skipif(shutil.which("make") is None, reason="make not available")
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_signal_during_the_run_still_tears_down_and_exits_non_zero(
    tmp_path: Path, sig: signal.Signals
) -> None:
    home_bin = tmp_path / "home" / ".local" / "bin"
    home_bin.mkdir(parents=True)
    fake_make = tmp_path / "fakemake"
    fake_make.write_text(FAKE_MAKE)
    fake_make.chmod(0o700)
    uv = home_bin / "uv"
    uv.write_text(FAKE_UV)
    uv.chmod(0o700)
    log = tmp_path / "log"
    log.write_text("")
    env_file = tmp_path / "env"
    env_file.write_text(ENV_OUT)
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path / "home"),
        "FAKE_LOG": str(log),
        "FAKE_ENV_FILE": str(env_file),
    }
    proc = subprocess.Popen(  # noqa: S603
        ["make", "-C", str(ROOT), f"MAKE={fake_make}", "test-db-migrate-cycle"],  # noqa: S607
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        start_new_session=True,
    )
    for _ in range(100):
        time.sleep(0.1)
        if "UV-RUNNING" in log.read_text():
            break
    os.killpg(proc.pid, sig)
    out, _ = proc.communicate(timeout=60)
    assert proc.returncode != 0, out
    assert log.read_text().count("test-db-down") == 1, log.read_text()


FAKE_MAKE_UP_FAILS = """#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$*" in
  *test-db-up*) echo "$FAKE_UP_MESSAGE" >&2; exit 1;;
  *test-db-down*) exit 0;;
esac
exit 99
"""


def _run_cycle_with_failing_up(tmp_path: Path, message: str) -> tuple[int, str]:
    fake_make = tmp_path / "fakemake"
    fake_make.write_text(FAKE_MAKE_UP_FAILS)
    fake_make.chmod(0o700)
    log = tmp_path / "log"
    log.write_text("")
    env = {"PATH": os.environ["PATH"], "FAKE_LOG": str(log), "FAKE_UP_MESSAGE": message}
    result = subprocess.run(  # noqa: S603
        ["make", "-C", str(ROOT), f"MAKE={fake_make}", "test-db-migrate-cycle"],  # noqa: S607
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    return result.returncode, log.read_text()


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.skipif(shutil.which("make") is None, reason="make not available")
def test_cycle_does_not_tear_down_another_runs_stack_when_up_fails_on_the_lock(
    tmp_path: Path,
) -> None:
    """QA-S1T04-022: this run created nothing, so it must not wait for the lock and remove."""
    rc, log = _run_cycle_with_failing_up(
        tmp_path,
        "test-db: another make test-db-* run is in progress (lock held); retry when it finishes",
    )
    assert rc != 0
    assert "test-db-down" not in log


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.skipif(shutil.which("make") is None, reason="make not available")
def test_cycle_still_tears_down_when_up_fails_for_another_reason(tmp_path: Path) -> None:
    rc, log = _run_cycle_with_failing_up(tmp_path, "compose: something else went wrong")
    assert rc != 0
    assert log.count("test-db-down") == 1
