"""TEST_GUARD lock behaviour of the REAL Makefile (S1-T04-SEC-17, 0505c07). QA-written.

No Docker is touched: a fake `docker` first in PATH logs its arguments, XDG_RUNTIME_DIR is a private tmp
directory, so lock, secrets dir and 'containers' are all synthetic. A second process holds the lock with
flock(1) on the same file the recipe uses.

Contract under test: default stays non-blocking (a second `make test-db-*` fails at once with the 'lock held'
message and touches nothing); AEGIS_TEST_LOCK_WAIT=<int> waits up to that many seconds, then fails with the
same message without touching the other run's stack; invalid values fail closed and are never evaluated.
"""

import os
import re
import shutil
import subprocess
import time
from pathlib import Path

import pytest

API_DIR = (
    Path(os.environ["AEGIS_QA_API_DIR"]) if os.environ.get("AEGIS_QA_API_DIR") else None
)
ROOT = API_DIR.parents[1] if API_DIR else Path(__file__).resolve().parents[3]
_MK = (ROOT / "Makefile").read_text()
LOCK = re.search(r"exec 9> (\.[\w.-]+)", _MK).group(
    1
)  # the lock file name the recipe really uses
SECRETS = re.search(r"sn=([\w.-]+);", _MK).group(1)
MSG = "another make test-db-* run is in progress (lock held)"

FAKE_DOCKER = """#!/bin/sh
echo "docker $*" >> "$FAKE_DOCKER_LOG"
exit 0
"""


@pytest.fixture
def box(tmp_path: Path):
    if shutil.which("make") is None or shutil.which("flock") is None:
        pytest.skip("make/flock not available")
    rt = tmp_path / "rt"
    rt.mkdir(mode=0o700)
    home = tmp_path / "home"
    (home / ".local" / "bin").mkdir(parents=True)
    d = home / ".local" / "bin" / "docker"
    d.write_text(FAKE_DOCKER)
    d.chmod(0o755)
    log = tmp_path / "docker.log"
    log.write_text("")
    sd = rt / SECRETS
    sd.mkdir(mode=0o700)
    (sd / "postgres_app_password").write_text("sentinel-of-the-other-run")

    class Box:
        pass

    b = Box()
    b.rt, b.sd, b.log, b.tmp = rt, sd, log, tmp_path

    def holder(seconds: float) -> subprocess.Popen:
        """Another run holding the lock for `seconds`."""
        p = subprocess.Popen(
            [
                "sh",
                "-c",
                f'exec 9> "{rt}/{LOCK}"; flock -n 9 && echo held && sleep {seconds}',
            ],
            stdout=subprocess.PIPE,
            text=True,
        )
        assert p.stdout is not None and p.stdout.readline().strip() == "held"
        return p

    def make(
        target: str, wait: str | None = None, timeout: float = 60
    ) -> tuple[subprocess.CompletedProcess, float]:
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(home),
            "XDG_RUNTIME_DIR": str(rt),
            "FAKE_DOCKER_LOG": str(log),
        }
        if wait is not None:
            env["AEGIS_TEST_LOCK_WAIT"] = wait
        t0 = time.monotonic()
        r = subprocess.run(
            ["make", "-C", str(ROOT), target],
            env=env,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return r, time.monotonic() - t0

    b.holder, b.make = holder, make
    return b


def untouched(b) -> bool:
    return (
        b.sd / "postgres_app_password"
    ).read_text() == "sentinel-of-the-other-run" and b.log.read_text() == ""


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("target", ["test-db-up", "test-db-down", "test-db-env"])
def test_default_is_non_blocking_and_touches_nothing(box, target: str) -> None:
    h = box.holder(8)
    try:
        r, dt = box.make(target)
    finally:
        h.kill()
    assert r.returncode != 0 and MSG in r.stderr, (r.returncode, r.stderr)
    assert dt < 3, dt
    assert untouched(box), box.log.read_text()


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("wait", ["", "0"])
def test_empty_or_zero_wait_is_the_default(box, wait: str) -> None:
    h = box.holder(8)
    try:
        r, dt = box.make("test-db-up", wait=wait)
    finally:
        h.kill()
    assert r.returncode != 0 and MSG in r.stderr and dt < 3 and untouched(box)


@pytest.mark.req("AC-PLAT-08")
def test_wait_times_out_then_fails_without_touching_the_other_stack(box) -> None:
    h = box.holder(12)
    try:
        r, dt = box.make("test-db-up", wait="3")
    finally:
        h.kill()
    assert r.returncode != 0 and MSG in r.stderr, (r.returncode, r.stderr)
    assert 2.5 <= dt < 8, dt
    assert untouched(box), box.log.read_text()


@pytest.mark.req("AC-PLAT-08")
def test_wait_succeeds_when_the_lock_is_released_in_time(box) -> None:
    h = box.holder(2)
    try:
        r, dt = box.make("test-db-down", wait="15")
    finally:
        h.kill()
    assert r.returncode == 0, (r.stdout, r.stderr)
    assert 1.5 <= dt < 10, dt  # it really waited for the holder
    assert "down --volumes" in box.log.read_text()
    assert not box.sd.exists()  # the teardown ran to completion once it had the lock


@pytest.mark.req("AC-PLAT-08")
def test_wait_is_not_a_shortcut_around_the_lock(box) -> None:
    """While the holder is alive for the whole window, the waiting run must not run its recipe body."""
    h = box.holder(6)
    try:
        r, _ = box.make("test-db-down", wait="2")
    finally:
        h.kill()
    assert r.returncode != 0 and untouched(box)


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "val", ["abc", "-1", "1e400", "inf", "nan", "99999999999999999999", "3 "]
)
def test_invalid_wait_fails_closed_while_the_lock_is_held(box, val: str) -> None:
    h = box.holder(8)
    try:
        r, dt = box.make("test-db-up", wait=val)
    finally:
        h.kill()
    assert r.returncode != 0 and dt < 4 and untouched(box), (
        val,
        r.returncode,
        r.stderr,
        dt,
    )


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("val", ["abc", "-1", "99999999999999999999", "inf"])
def test_invalid_wait_with_a_free_lock_fails_closed_and_runs_nothing(
    box, val: str
) -> None:
    """Fail closed: a bad value never proceeds to the recipe body (note: the message says 'lock held', QA-S1T04-023)."""
    r, _ = box.make("test-db-down", wait=val)
    assert r.returncode != 0 and untouched(box), (val, r.stderr)


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "val",
    [
        "0; touch PWN",
        "$(touch PWN)",
        "`touch PWN`",
        "3\ntouch PWN",
        "3 && touch PWN",
        "$(id)",
    ],
)
def test_no_injection_through_the_wait_value(box, val: str) -> None:
    for held in (False, True):
        h = box.holder(5) if held else None
        try:
            r, _ = box.make("test-db-down", wait=val)
        finally:
            if h:
                h.kill()
        assert r.returncode != 0
    assert (
        not list(ROOT.glob("PWN"))
        and not list(box.rt.glob("PWN"))
        and not list(box.tmp.glob("PWN"))
    )
    assert not Path("PWN").exists()


@pytest.mark.req("AC-PLAT-08")
def test_integer_wait_with_a_free_lock_is_immediate(box) -> None:
    r, dt = box.make("test-db-down", wait="30")
    assert r.returncode == 0 and dt < 5, (r.stderr, dt)
