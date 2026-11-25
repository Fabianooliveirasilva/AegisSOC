"""AEGIS_TEST_LOCK_WAIT validation and use by the test-db lock guard (S1-T04, B-5, QA-S1T04-023).

Drives the real ``make test-db-down`` recipe with a fake ``docker`` on PATH (logs its
arguments), a private XDG_RUNTIME_DIR, and optionally another process holding the lock, so
neither Docker nor the shared lock of a real run is touched. Ported from the QA suite after
mutation testing showed these rules were protected only there (QA-S1T04-021 residual,
EV-S01-T04-046: M5-M8, M14-M16).
"""

import os
import shutil
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[5]
FAKE_DOCKER = """#!/bin/sh
echo "docker $*" >> "$FAKE_LOG"
exit 0
"""
MESSAGE = "AEGIS_TEST_LOCK_WAIT must be a whole number of seconds (0-9999)"

pytestmark = pytest.mark.skipif(
    shutil.which("make") is None or shutil.which("flock") is None, reason="make/flock missing"
)


def _run_down(
    tmp_path: Path, wait: str | None, hold_for: float | None = None
) -> tuple[int, str, str, float]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    docker = bin_dir / "docker"
    docker.write_text(FAKE_DOCKER)
    docker.chmod(0o700)
    log = tmp_path / "log"
    log.write_text("")
    rt = tmp_path / "run"
    rt.mkdir(mode=0o700, exist_ok=True)
    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "XDG_RUNTIME_DIR": str(rt),
        "FAKE_LOG": str(log),
    }
    if wait is not None:
        env["AEGIS_TEST_LOCK_WAIT"] = wait
    holder = None
    if hold_for is not None:
        holder = subprocess.Popen(  # noqa: S603
            ["flock", str(rt / ".aegissoc-test.lock"), "sleep", str(hold_for)],  # noqa: S607
        )
        time.sleep(0.4)
    start = time.monotonic()
    try:
        result = subprocess.run(  # noqa: S603
            ["make", "--no-print-directory", "-C", str(ROOT), "test-db-down"],  # noqa: S607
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
    elapsed = time.monotonic() - start
    compose_calls = [line for line in log.read_text().splitlines() if " down " in f"{line} "]
    return result.returncode, "\n".join(compose_calls), result.stderr, elapsed


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize(
    "wait",
    ["-1", "1.5", "1s", " 5", "5 ", "1e3", "+3", "0x10", "10000", "99999", "abc", "٣", "1;true"],
)
def test_invalid_wait_is_refused_before_anything_runs(tmp_path: Path, wait: str) -> None:
    rc, compose, err, _ = _run_down(tmp_path, wait)
    assert rc != 0
    assert MESSAGE in err
    assert compose == "", "docker compose ran although the wait value was invalid"


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("wait", [None, "", "0", "1", "60", "9999"])
def test_valid_wait_values_proceed_when_the_lock_is_free(tmp_path: Path, wait: str | None) -> None:
    rc, compose, err, _ = _run_down(tmp_path, wait)
    assert rc == 0, err
    assert MESSAGE not in err
    assert "-p aegissoc-test" in compose


@pytest.mark.req("AC-PLAT-08")
def test_default_wait_fails_at_once_when_the_lock_is_held(tmp_path: Path) -> None:
    rc, compose, err, elapsed = _run_down(tmp_path, None, hold_for=20)
    assert rc != 0
    assert "lock held" in err
    assert compose == ""
    assert elapsed < 5


@pytest.mark.req("AC-PLAT-08")
def test_a_wait_value_makes_the_guard_wait_for_the_lock(tmp_path: Path) -> None:
    """The validated value is what flock -w uses: with the holder releasing after ~2 s, a 30 s
    wait proceeds (and took at least that long), a 0 s wait does not."""
    rc, compose, err, elapsed = _run_down(tmp_path, "30", hold_for=2.4)
    assert rc == 0, err
    assert "-p aegissoc-test" in compose
    assert elapsed >= 1.5

    rc, compose, err, _ = _run_down(tmp_path, "0", hold_for=20)
    assert rc != 0
    assert "lock held" in err
    assert compose == ""
