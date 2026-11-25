"""The cycle's lock marker cannot be forged and the lock outlives an orphaned teardown.

S1-T04-SEC-19 / QA-S1T04-025: ``AEGIS_CYCLE_LOCK=1`` skips the lock only when fd 9 is the
lock file and is already held through that descriptor; a user-set marker is refused.
S1-T04-SEC-20: the teardown inherits the locked fd 9, so a teardown orphaned by a SIGKILL of the
cycle keeps the lock until it finishes. S1-T04-SEC-21 / QA-S1T04-026: docker and pytest never
see fd 9.

Drives the real recipes with fake ``docker`` and ``uv`` and a private XDG_RUNTIME_DIR; no
Docker, database or shared lock is touched. AC-PLAT-08, B-5.
"""

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[5]
REFUSAL = "AEGIS_CYCLE_LOCK=1 is internal to make test-db-migrate-cycle"
LOCK = ".aegissoc-test.lock"

# Logs every call and whether fd 9 was open in it. Teardown ``down`` calls after the fake
# pytest ran are slowed when FAKE_SLOW_DOWN is set, so a test can act during the teardown.
FAKE_DOCKER = """#!/bin/sh
fd9=closed; [ -e /proc/self/fd/9 ] && fd9=open
echo "docker fd9=$fd9 $*" >> "$FAKE_LOG"
case "$*" in
  *" ps -q "*) echo cid0123;;
  inspect*) echo 10.9.9.9;;
  *" down "*)
    if [ -n "${FAKE_SLOW_DOWN:-}" ] && [ -e "$FAKE_LOG.ran" ]; then
      echo DOWN-START >> "$FAKE_LOG"; sleep 3; echo DOWN-END >> "$FAKE_LOG"
    fi;;
esac
exit 0
"""
FAKE_UV = """#!/bin/sh
fd9=closed; [ -e /proc/self/fd/9 ] && fd9=open
echo "uv fd9=$fd9" >> "$FAKE_LOG"
: > "$FAKE_LOG.ran"
echo "== 3 passed in 0.10s =="
"""

pytestmark = pytest.mark.skipif(
    any(shutil.which(tool) is None for tool in ("make", "flock", "setsid"))
    or not Path("/proc/self/fd").is_dir(),
    reason="make/flock/setsid or /proc missing",
)


def _rig(tmp_path: Path) -> tuple[dict[str, str], Path, Path]:
    bin_dir = tmp_path / "bin"
    home_bin = tmp_path / "home" / ".local" / "bin"
    for d in (bin_dir, home_bin):
        d.mkdir(parents=True, exist_ok=True)
    for path, body in ((bin_dir / "docker", FAKE_DOCKER), (home_bin / "uv", FAKE_UV)):
        path.write_text(body)
        path.chmod(0o700)
    log = tmp_path / "log"
    log.write_text("")
    rt = tmp_path / "run"
    rt.mkdir(mode=0o700, exist_ok=True)
    env = {
        "PATH": f"{bin_dir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path / "home"),
        "XDG_RUNTIME_DIR": str(rt),
        "FAKE_LOG": str(log),
    }
    return env, log, rt


def _docker_calls(log: Path) -> list[str]:
    return [line for line in log.read_text().splitlines() if line.startswith("docker ")]


def _make(argv: list[str], env: dict[str, str], fd9: Path | None = None) -> tuple[int, str]:
    """Run make, optionally with fd 9 opened on ``fd9`` (a fresh open file description)."""
    cmd = ["make", "--no-print-directory", "-C", str(ROOT), *argv]
    if fd9 is not None:
        cmd = ["sh", "-c", 'exec 9>"$0"; exec "$@"', str(fd9), *cmd]
    result = subprocess.run(  # noqa: S603
        cmd, env=env, capture_output=True, text=True, timeout=60, check=False
    )
    return result.returncode, result.stderr


def _holder(rt: Path) -> subprocess.Popen[bytes]:
    proc = subprocess.Popen(["flock", str(rt / LOCK), "sleep", "30"])  # noqa: S603, S607
    time.sleep(0.4)
    return proc


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("target", ["test-db-down", "test-db-up", "test-db-env"])
@pytest.mark.parametrize("how", ["env", "cmdline", "makeflags"])
@pytest.mark.parametrize("held", [False, True])
def test_a_user_set_marker_is_refused_and_runs_nothing(
    tmp_path: Path, target: str, how: str, held: bool
) -> None:
    env, log, rt = _rig(tmp_path)
    argv = [target]
    if how == "env":
        env["AEGIS_CYCLE_LOCK"] = "1"
    elif how == "cmdline":
        argv = ["AEGIS_CYCLE_LOCK=1", target]
    else:
        env["MAKEFLAGS"] = "AEGIS_CYCLE_LOCK=1"
    holder = _holder(rt) if held else None
    try:
        rc, err = _make(argv, env)
    finally:
        if holder is not None:
            holder.kill()
            holder.wait()
    assert rc != 0
    assert REFUSAL in err
    assert _docker_calls(log) == []


@pytest.mark.req("AC-PLAT-08")
def test_marker_with_fd9_on_another_file_is_refused(tmp_path: Path) -> None:
    env, log, _ = _rig(tmp_path)
    env["AEGIS_CYCLE_LOCK"] = "1"
    rc, err = _make(["test-db-down"], env, fd9=tmp_path / "not-the-lock")
    assert rc != 0
    assert REFUSAL in err
    assert _docker_calls(log) == []


@pytest.mark.req("AC-PLAT-08")
def test_marker_with_fd9_on_the_lock_held_by_another_run_is_refused(tmp_path: Path) -> None:
    """Opening the lock file yourself is a new open file description: flock -n fails while
    the real cycle holds the lock, so its stack and secrets stay untouched."""
    env, log, rt = _rig(tmp_path)
    env["AEGIS_CYCLE_LOCK"] = "1"
    (rt / LOCK).touch()
    holder = _holder(rt)
    try:
        rc, err = _make(["test-db-down"], env, fd9=rt / LOCK)
    finally:
        holder.kill()
        holder.wait()
    assert rc != 0
    assert REFUSAL in err
    assert _docker_calls(log) == []


@pytest.mark.req("AC-PLAT-08")
def test_real_cycle_runs_its_sub_makes_under_the_lock_and_hides_fd9(tmp_path: Path) -> None:
    """Positive path with the real sub-makes: the inherited, held fd 9 is accepted by their
    guard; docker and pytest (uv) never see fd 9; the lock is free afterwards."""
    env, log, rt = _rig(tmp_path)
    rc, err = _make(["test-db-migrate-cycle"], env)
    assert rc == 0, err + log.read_text()
    calls = _docker_calls(log)
    assert any(" up " in f"{c} " for c in calls)
    assert any(" ps -q " in f"{c} " for c in calls)
    assert sum(" down " in f"{c} " for c in calls) == 2  # up's pre-clean + the teardown
    assert all("fd9=closed" in c for c in calls), calls
    assert "uv fd9=closed" in log.read_text()
    assert not (rt / "aegissoc-test-secrets").exists()
    free = subprocess.run(["flock", "-n", str(rt / LOCK), "true"], check=False)  # noqa: S603, S607
    assert free.returncode == 0


@pytest.mark.req("AC-PLAT-08")
def test_an_orphaned_teardown_keeps_the_lock_until_it_finishes(tmp_path: Path) -> None:
    env, log, rt = _rig(tmp_path)
    env["FAKE_SLOW_DOWN"] = "1"
    proc = subprocess.Popen(  # noqa: S603
        ["make", "--no-print-directory", "-C", str(ROOT), "test-db-migrate-cycle"],  # noqa: S607
        env=env,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
        start_new_session=True,
    )
    try:
        for _ in range(150):
            if "DOWN-START" in log.read_text():
                break
            time.sleep(0.1)
        assert "DOWN-START" in log.read_text(), log.read_text()
        os.killpg(proc.pid, signal.SIGKILL)  # the setsid teardown lives on in its own session
        proc.wait(timeout=10)
        probe = subprocess.run(["flock", "-n", str(rt / LOCK), "true"], check=False)  # noqa: S603, S607
        assert probe.returncode != 0, "lock was free while the orphaned teardown still ran"
        assert "DOWN-END" not in log.read_text()
        waited = subprocess.run(  # noqa: S603
            ["flock", "-w", "20", str(rt / LOCK), "true"],  # noqa: S607
            check=False,
        )
        assert waited.returncode == 0
        assert "DOWN-END" in log.read_text()
    finally:
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGKILL)
            proc.wait()
