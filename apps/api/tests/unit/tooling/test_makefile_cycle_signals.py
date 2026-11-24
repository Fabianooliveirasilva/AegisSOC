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


def _runtime_dir(tmp_path: Path) -> Path:
    rt = tmp_path / "run"
    rt.mkdir(mode=0o700, exist_ok=True)
    return rt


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
        "XDG_RUNTIME_DIR": str(_runtime_dir(tmp_path)),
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
  *test-db-up*) exit 1;;
  *test-db-down*) exit 0;;
esac
exit 99
"""


def _run_cycle(tmp_path: Path, fake: str, hold_lock: bool = False) -> tuple[int, str, str]:
    fake_make = tmp_path / "fakemake"
    fake_make.write_text(fake)
    fake_make.chmod(0o700)
    log = tmp_path / "log"
    log.write_text("")
    rt = _runtime_dir(tmp_path)
    env = {"PATH": os.environ["PATH"], "FAKE_LOG": str(log), "XDG_RUNTIME_DIR": str(rt)}
    holder = None
    if hold_lock:
        holder = subprocess.Popen(  # noqa: S603
            ["flock", str(rt / ".aegissoc-test.lock"), "sleep", "30"],  # noqa: S607
        )
        time.sleep(0.5)
    try:
        result = subprocess.run(  # noqa: S603
            ["make", "-C", str(ROOT), f"MAKE={fake_make}", "test-db-migrate-cycle"],  # noqa: S607
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        if holder is not None:
            holder.kill()
            holder.wait()
    return result.returncode, log.read_text(), result.stderr


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.skipif(shutil.which("make") is None or shutil.which("flock") is None, reason="tools")
def test_cycle_refuses_at_once_when_another_run_holds_the_lock_and_touches_nothing(
    tmp_path: Path,
) -> None:
    """S1-T04-SEC-18 / QA-S1T04-022: the lock is taken first, so no sub-make and no teardown."""
    rc, log, err = _run_cycle(tmp_path, FAKE_MAKE_UP_FAILS, hold_lock=True)
    assert rc != 0
    assert "lock held" in err
    assert log == ""


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.skipif(shutil.which("make") is None or shutil.which("flock") is None, reason="tools")
def test_cycle_tears_down_once_when_up_fails_and_passes_the_cycle_lock_marker(
    tmp_path: Path,
) -> None:
    rc, log, _ = _run_cycle(tmp_path, FAKE_MAKE_UP_FAILS)
    assert rc != 0
    assert log.count("test-db-down") == 1
    assert all("AEGIS_CYCLE_LOCK=1" in line for line in log.splitlines())
