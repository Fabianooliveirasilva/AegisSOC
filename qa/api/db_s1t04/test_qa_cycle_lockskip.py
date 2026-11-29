"""QA-S1T04-022 / -023 / -024 (fix 504116f): the cycle takes ONE lock first (guard), so a second run refuses before
any sub-make or teardown; AEGIS_TEST_LOCK_WAIT is validated. QA-written, re-validation 5, adapted to the
single-lock design in re-validation 6 (no more stderr-text scanning or mktemp).

The REAL recipe is driven with a fake make (no Docker): the fake `test-db-up` writes FAKE_UP_MESSAGE to
stderr and exits FAKE_UP_RC. TMPDIR is a private directory so a leaked mktemp file is detectable.
"""

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest
from test_qa_lock_guard import MSG, box, untouched  # noqa: F401  (box is a fixture)

API_DIR = (
    Path(os.environ["AEGIS_QA_API_DIR"]) if os.environ.get("AEGIS_QA_API_DIR") else None
)
ROOT = API_DIR.parents[1] if API_DIR else Path(__file__).resolve().parents[3]
LOCK_LINE = "test-db: another make test-db-* run is in progress (lock held); retry when it finishes"
SKIP_MSG = "another run holds the lock; not tearing its stack down"

FAKE = """#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$*" in
  *test-db-up*) echo "UPSLEEPING" >> "$FAKE_LOG"; [ -z "$FAKE_UP_STDOUT" ] || echo "$FAKE_UP_STDOUT"
                [ -z "$FAKE_UP_MESSAGE" ] || echo "$FAKE_UP_MESSAGE" >&2
                [ -z "$FAKE_UP_SLEEP" ] || sleep "$FAKE_UP_SLEEP"; exit "${FAKE_UP_RC:-0}";;
  *test-db-down*) echo "DOWNDONE" >> "$FAKE_LOG"; exit 0;;
esac
exit 99
"""


@pytest.fixture
def cyc(tmp_path: Path):
    if shutil.which("make") is None:
        pytest.skip("make not available")
    fm = tmp_path / "fakemake"
    fm.write_text(FAKE)
    fm.chmod(0o755)
    tdir = tmp_path / "tmpd"
    tdir.mkdir()
    log = tmp_path / "log"
    log.write_text("")

    def run(
        sig: int | None = None, **extra: str
    ) -> tuple[int, str, str, str, list[str]]:
        rt = tmp_path / "run"
        rt.mkdir(mode=0o700, exist_ok=True)
        env = {
            "PATH": os.environ["PATH"],
            "TMPDIR": str(tdir),
            "XDG_RUNTIME_DIR": str(rt),
            "FAKE_LOG": str(log),
            "FAKE_UP_MESSAGE": "",
            "FAKE_UP_STDOUT": "",
            "FAKE_UP_SLEEP": "",
            **extra,
        }
        p = subprocess.Popen(
            ["make", "-C", str(ROOT), f"MAKE={fm}", "test-db-migrate-cycle"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
            preexec_fn=lambda: [  # noqa: PLW1509  deliberate: restore default signal dispositions in the child
                signal.signal(n, signal.SIG_DFL)
                for n in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM)
            ],
        )
        if sig is not None:
            for _ in range(100):
                time.sleep(0.1)
                if "UPSLEEPING" in log.read_text():
                    break
            os.killpg(p.pid, sig)
        out, err = p.communicate(timeout=60)
        return p.returncode, out, err, log.read_text(), sorted(os.listdir(tdir))

    return run


@pytest.mark.req("AC-PLAT-08")
def test_lock_held_by_another_run_refuses_before_any_sub_make(
    cyc, tmp_path: Path
) -> None:
    """QA-S1T04-024: the guard takes the lock first; with it held, nothing runs (no up, no down, no uv)."""
    import subprocess as sp

    rt = tmp_path / "run"
    rt.mkdir(mode=0o700, exist_ok=True)
    holder = sp.Popen(["flock", str(rt / ".aegissoc-test.lock"), "sleep", "20"])
    time.sleep(0.5)
    try:
        rc, _, err, log, left = cyc()
    finally:
        holder.kill()
        holder.wait()
    assert rc != 0 and LOCK_LINE in err and log == "" and left == []


@pytest.mark.req("AC-PLAT-08")
def test_other_failure_still_tears_down_and_relays_stderr(cyc) -> None:
    rc, _, err, log, left = cyc(FAKE_UP_RC="1", FAKE_UP_MESSAGE="compose: boom")
    assert rc != 0 and log.count("DOWNDONE") == 1
    assert "compose: boom" in err and SKIP_MSG not in err and left == []


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_signal_during_up_tears_down_and_leaves_no_temp_file(cyc, sig: int) -> None:
    rc, _, _, log, left = cyc(sig=sig, FAKE_UP_SLEEP="3", FAKE_UP_RC="0")
    assert rc != 0 and log.count("DOWNDONE") == 1 and "UV " not in log
    assert left == [], left


@pytest.mark.req("AC-PLAT-08")
def test_signal_during_up_that_already_printed_lock_text_is_not_skipped(cyc) -> None:
    """A signal kills the cycle before the failure is classified, so the skip flag is never set."""
    rc, _, _err, log, left = cyc(
        sig=signal.SIGTERM, FAKE_UP_SLEEP="3", FAKE_UP_RC="1", FAKE_UP_MESSAGE=LOCK_LINE
    )
    assert rc != 0 and left == []
    assert log.count("DOWNDONE") == 1


@pytest.mark.req("AC-PLAT-08")
def test_success_leaves_no_temp_file(cyc) -> None:
    _, _, _, _, left = cyc(FAKE_UP_RC="0")
    assert left == []


# --- AEGIS_TEST_LOCK_WAIT validation on the real guard (QA-S1T04-023) ------------------------------------------

BAD = [
    "10000",
    "99999",
    "0.5",
    "-1",
    "+5",
    "1e3",
    " 7",
    "7 ",
    "5\n6",
    "7\n",
    "0x10",
    "1_0",
    "00007",
    "*",
    "?",
    "[0-9]",
    "٣",
    "１２",
    "²",
    "abc",
    "$(touch pwned)",
    "`touch pwned`",
    "1; touch pwned",
    "1 9>&-",
    "7' ; touch pwned #",
]
GOOD = ["", "0", "1", "9999", "0007"]


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("val", BAD)
def test_invalid_wait_is_rejected_before_the_lock_and_never_evaluated(
    box,  # noqa: F811  fixture imported from test_qa_lock_guard
    val: str,
) -> None:
    r, dt = box.make("test-db-down", wait=val)
    assert r.returncode != 0 and dt < 3, (r.returncode, r.stderr)
    assert untouched(box), box.log.read_text()
    assert not (box.tmp / "pwned").exists() and not (Path(ROOT) / "pwned").exists()
    assert (
        "must be a whole number of seconds (0-9999)" in r.stderr or MSG in r.stderr
    )  # bash-as-sh: unicode digits reach flock, which fails


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "val", ["10000", "99999", "0.5", "-1", " 7", "1e3", "abc", "1; touch pwned"]
)
def test_ascii_invalid_wait_gets_the_validation_message_not_the_lock_message(
    box,  # noqa: F811  fixture imported from test_qa_lock_guard
    val: str,
) -> None:
    r, _ = box.make("test-db-down", wait=val)
    assert (
        "must be a whole number of seconds (0-9999)" in r.stderr and MSG not in r.stderr
    )


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("val", GOOD)
def test_valid_wait_values_are_accepted(box, val: str) -> None:  # noqa: F811
    r, _ = box.make("test-db-down", wait=val)
    assert r.returncode == 0, (val, r.stderr)
    assert "must be a whole number" not in r.stderr


@pytest.mark.req("SR-16")
def test_validation_runs_while_the_lock_is_free_and_while_held(box) -> None:  # noqa: F811
    h = box.holder(6)
    try:
        r, dt = box.make("test-db-up", wait="10000")
    finally:
        h.kill()
    assert (
        r.returncode != 0
        and dt < 3
        and "must be a whole number" in r.stderr
        and MSG not in r.stderr
    )


# --- QA-S1T04-025: AEGIS_CYCLE_LOCK=1 from the caller skips lock AND wait validation (characterisation) -------


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("how", ["env", "cmdline"])
def test_caller_supplied_cycle_lock_marker_is_refused_while_another_run_holds_the_lock(
    box,  # noqa: F811  fixture imported from test_qa_lock_guard
    how: str,
) -> None:
    """Re-validation 7: QA-S1T04-025 (S4) is closed. Re-validation 6 recorded that a caller-set AEGIS_CYCLE_LOCK=1
    ran `test-db-down` under another run's lock, with `AEGIS_TEST_LOCK_WAIT=zz` unvalidated. Now the guard refuses the
    marker unless fd 9 is the lock file and already held (SEC-19): nothing runs, the other run's secrets stay."""
    import subprocess as sp

    h = box.holder(8)
    try:
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(box.tmp / "home"),
            "XDG_RUNTIME_DIR": str(box.rt),
            "FAKE_DOCKER_LOG": str(box.log),
            "AEGIS_TEST_LOCK_WAIT": "zz",
        }
        cmd = ["make", "-C", str(ROOT), "test-db-down"]
        if how == "env":
            env["AEGIS_CYCLE_LOCK"] = "1"
        else:
            cmd.insert(3, "AEGIS_CYCLE_LOCK=1")
        r = sp.run(
            cmd, env=env, capture_output=True, text=True, timeout=60, check=False
        )
    finally:
        h.kill()
    assert r.returncode != 0
    assert "AEGIS_CYCLE_LOCK=1 is internal to make test-db-migrate-cycle" in r.stderr
    assert (
        box.log.read_text() == "" and box.sd.exists()
    )  # docker never ran, the other run's secrets are intact


# --- the cycle's lock must not be inherited by sub-make children (mutation M07, re-validation 6) --------------

_LEAK_DOCKER = """#!/bin/sh
case "$*" in
  *" ps -q "*) echo cid0123; [ "$LEAK_AT" = ps ] && (sleep 12 >/dev/null 2>&1 &);;
  inspect*) echo 10.9.9.9; [ "$LEAK_AT" = inspect ] && (sleep 12 >/dev/null 2>&1 &);;
  *" up "*) [ "$LEAK_AT" = up ] && (sleep 12 >/dev/null 2>&1 &);;
  *" down "*) [ "$LEAK_AT" = down ] && (sleep 12 >/dev/null 2>&1 &);;
esac
exit 0
"""
_LEAK_UV = """#!/bin/sh
[ "$LEAK_AT" = uv ] && (sleep 12 >/dev/null 2>&1 &)
echo "== 3 passed in 0.10s =="
"""


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("leak_at", ["up", "down", "ps", "inspect", "uv"])
def test_a_detached_child_of_docker_or_pytest_does_not_keep_the_cycle_lock(
    tmp_path: Path, leak_at: str
) -> None:
    """Re-validation 7 (SEC-21, QA-S1T04-026): the real sub-makes now inherit fd 9 (the guard needs it) but docker
    and pytest are started with it closed. A detached long-lived child of any of them (fake docker `up`, `down`,
    `ps -q` in test-db-env, or fake uv/pytest) must not keep the lock after the cycle ends. Replaces the
    re-validation 6 test that put the orphan under a fake sub-make, a design that no longer exists."""
    import subprocess as sp

    if shutil.which("make") is None or shutil.which("flock") is None:
        pytest.skip("tools")
    bindir, homebin = tmp_path / "bin", tmp_path / "home" / ".local" / "bin"
    bindir.mkdir()
    homebin.mkdir(parents=True)
    for path, body in ((bindir / "docker", _LEAK_DOCKER), (homebin / "uv", _LEAK_UV)):
        path.write_text(body)
        path.chmod(0o755)
    rt = tmp_path / "run"
    rt.mkdir(mode=0o700)
    env = {
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path / "home"),
        "XDG_RUNTIME_DIR": str(rt),
        "LEAK_AT": leak_at,
    }
    r = sp.run(
        ["make", "--no-print-directory", "-C", str(ROOT), "test-db-migrate-cycle"],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    free = sp.run(["flock", "-n", str(rt / ".aegissoc-test.lock"), "true"], check=False)
    assert free.returncode == 0, (
        f"an orphaned child of {leak_at} still holds the cycle lock"
    )


# --- the marker needs fd 9 on the lock file AND the lock held through it (SEC-19; mutants M02, M03) -------------


def _marker_rig(tmp_path: Path):
    bindir = tmp_path / "bin"
    bindir.mkdir()
    (bindir / "docker").write_text('#!/bin/sh\necho "$*" >> "$FAKE_LOG"\nexit 0\n')
    (bindir / "docker").chmod(0o755)
    rt = tmp_path / "run"
    rt.mkdir(mode=0o700)
    log = tmp_path / "log"
    log.write_text("")
    env = {
        "PATH": f"{bindir}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "XDG_RUNTIME_DIR": str(rt),
        "FAKE_LOG": str(log),
        "AEGIS_CYCLE_LOCK": "1",
    }
    return env, rt, log


@pytest.mark.req("SR-16")
def test_marker_with_fd9_on_some_other_file_is_refused(tmp_path: Path) -> None:
    """Kills M02 (the `-ef` identity check dropped): fd 9 is a free, lockable file that is not the lock file."""
    import subprocess as sp

    env, rt, log = _marker_rig(tmp_path)
    (rt / ".aegissoc-test.lock").touch()
    other = tmp_path / "other"
    r = sp.run(
        [
            "sh",
            "-c",
            'exec 9>"$0"; exec "$@"',
            str(other),
            "make",
            "--no-print-directory",
            "-C",
            str(ROOT),
            "test-db-down",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r.returncode != 0 and "internal to make test-db-migrate-cycle" in r.stderr
    assert log.read_text() == ""


@pytest.mark.req("SR-16")
def test_marker_with_fd9_opened_on_the_lock_while_another_run_holds_it_is_refused(
    tmp_path: Path,
) -> None:
    """Kills M03 (`flock -n 9` dropped): forging fd 9 onto the real lock file is a new open file description, so
    it cannot be locked while the other run holds it; nothing runs."""
    import subprocess as sp

    env, rt, log = _marker_rig(tmp_path)
    lock = rt / ".aegissoc-test.lock"
    lock.touch()
    holder = sp.Popen(["flock", str(lock), "sleep", "20"])
    time.sleep(0.5)
    try:
        r = sp.run(
            [
                "sh",
                "-c",
                'exec 9>"$0"; exec "$@"',
                str(lock),
                "make",
                "--no-print-directory",
                "-C",
                str(ROOT),
                "test-db-down",
            ],
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
    finally:
        holder.kill()
        holder.wait()
    assert r.returncode != 0 and "internal to make test-db-migrate-cycle" in r.stderr
    assert log.read_text() == ""


@pytest.mark.req("SR-16")
def test_marker_with_fd9_on_the_free_lock_takes_it_and_serialises(
    tmp_path: Path,
) -> None:
    """Exploratory: a caller who opens fd 9 on the lock file themselves while nobody holds it is accepted, but only
    because the guard then holds the lock itself (flock -n 9 succeeded): exclusion is preserved, not bypassed."""
    import subprocess as sp

    env, rt, log = _marker_rig(tmp_path)
    lock = rt / ".aegissoc-test.lock"
    lock.touch()
    r = sp.run(
        [
            "sh",
            "-c",
            'exec 9>"$0"; exec "$@"',
            str(lock),
            "make",
            "--no-print-directory",
            "-C",
            str(ROOT),
            "test-db-down",
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert r.returncode == 0, r.stderr
    assert "down" in log.read_text()
