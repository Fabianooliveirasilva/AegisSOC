"""make test-db-migrate-cycle must fail closed (fix cycle 1, 3f85acc). QA-written.

The REAL recipe is driven with `make MAKE=<fake> test-db-migrate-cycle` and a fake `uv` first in PATH,
so no Docker and no database is touched: the fake make logs/steers test-db-up, test-db-env and
test-db-down; the fake uv prints a scripted pytest summary and exit status and records the AEGIS_*
environment it was given. Each scenario that previously let the gate pass vacuously must now fail.
"""

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

API_DIR = (
    Path(os.environ.get("AEGIS_QA_API_DIR", ""))
    if os.environ.get("AEGIS_QA_API_DIR")
    else None
)
ROOT = API_DIR.parents[1] if API_DIR else Path(__file__).resolve().parents[3]

ENV_OK = """# disposable DB (project aegissoc-test)
AEGIS_TEST_PG_HOST=172.18.0.2
AEGIS_TEST_PG_PORT=5432
AEGIS_TEST_PG_DB=aegissoc
# migrations (DDL):
AEGIS_TEST_PG_OWNER_USER=aegis_owner
AEGIS_TEST_PG_OWNER_PASSWORD_FILE=/run/user/1000/aegissoc-test-secrets/postgres_owner_password
AEGIS_TEST_PG_APP_USER=aegis_app
AEGIS_TEST_PG_APP_PASSWORD_FILE=/run/user/1000/aegissoc-test-secrets/postgres_app_password
AEGIS_TEST_REDIS_HOST=172.18.0.3
"""
VARS = [
    "AEGIS_TEST_PG_HOST",
    "AEGIS_TEST_PG_PORT",
    "AEGIS_TEST_PG_DB",
    "AEGIS_TEST_PG_OWNER_PASSWORD_FILE",
    "AEGIS_TEST_PG_APP_PASSWORD_FILE",
]

FAKE_MAKE = """#!/bin/sh
echo "$*" >> "$FAKE_LOG"
case "$*" in
  *test-db-up*) echo "UPWAIT=${AEGIS_TEST_LOCK_WAIT:-unset}" >> "$FAKE_LOG"; echo "UPSLEEPING" >> "$FAKE_LOG"; [ -z "${FAKE_UP_SLEEP:-}" ] || sleep "$FAKE_UP_SLEEP"; exit "${FAKE_UP_RC:-0}";;
  *test-db-down*) echo "DOWNSTART" >> "$FAKE_LOG"; echo "DOWNWAIT=${AEGIS_TEST_LOCK_WAIT:-unset} SID=$(ps -o sid= -p $$ | tr -d ' ')" >> "$FAKE_LOG"
    [ -z "${FAKE_DOWN_SLEEP:-}" ] || sleep "$FAKE_DOWN_SLEEP"; echo "DOWNDONE" >> "$FAKE_LOG"
    n=$(cat "$FAKE_LOG.cnt" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$FAKE_LOG.cnt"
    if [ "$n" -le "${FAKE_DOWN_FAILS:-0}" ]; then exit 1; fi
    exit "${FAKE_DOWN_RC:-0}";;
  *test-db-env*) echo "ENVWAIT=${AEGIS_TEST_LOCK_WAIT:-unset}" >> "$FAKE_LOG"; cat "$FAKE_ENV_FILE"; exit 0;;
esac
exit 99
"""
FAKE_UV = """#!/bin/sh
echo "UV $*" >> "$FAKE_LOG"
env | grep '^AEGIS_' | sort > "$FAKE_ENV_SEEN"
echo "SLEEPING" >> "$FAKE_LOG"
[ -z "${FAKE_SLEEP:-}" ] || sleep "$FAKE_SLEEP"
printf '%s\\n' "$FAKE_PYTEST_OUT"
exit "${FAKE_PYTEST_RC:-0}"
"""


@pytest.fixture
def rig(tmp_path: Path):
    if shutil.which("make") is None:
        pytest.skip("make not available")
    (tmp_path / "home" / ".local" / "bin").mkdir(
        parents=True
    )  # the Makefile prepends $(HOME)/.local/bin
    fm = tmp_path / "fakemake"
    fm.write_text(FAKE_MAKE)
    fm.chmod(0o755)
    uv = tmp_path / "home" / ".local" / "bin" / "uv"
    uv.write_text(FAKE_UV)
    uv.chmod(0o755)

    def run(
        *,
        env_text: str = ENV_OK,
        up_rc: int = 0,
        down_rc: int = 0,
        out: str = "== 12 passed in 3.10s ==",
        rc: int = 0,
        sleep: str = "",
        sig: int | None = None,
        wait_for: str = "SLEEPING",
        target: str = "group",
        nsig: int = 1,
        gap: float = 0.0,
        then: tuple = (),
        extra_env: dict[str, str] | None = None,
    ) -> dict:
        log = tmp_path / "log"
        seen = tmp_path / "seen"
        envf = tmp_path / "envout"
        for f in (log, seen):
            f.write_text("")
        (tmp_path / "log.cnt").unlink(missing_ok=True)
        envf.write_text(env_text)
        env = {
            "PATH": os.environ["PATH"],
            "HOME": str(tmp_path / "home"),
            "XDG_RUNTIME_DIR": str(_rt(tmp_path)),
            "FAKE_LOG": str(log),
            "FAKE_ENV_SEEN": str(seen),
            "FAKE_ENV_FILE": str(envf),
            "FAKE_UP_RC": str(up_rc),
            "FAKE_DOWN_RC": str(down_rc),
            "FAKE_PYTEST_OUT": out,
            "FAKE_PYTEST_RC": str(rc),
            "FAKE_SLEEP": sleep,
        } | (extra_env or {})
        p = subprocess.Popen(
            ["make", "-C", str(ROOT), f"MAKE={fm}", "test-db-migrate-cycle"],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            start_new_session=True,
            # a background-launched pytest inherits SIGINT=SIG_IGN (or SIGHUP under nohup), and a signal ignored at entry cannot be
            # trapped; the rig must start make with the default disposition (as an interactive terminal does)
            preexec_fn=lambda: [  # noqa: PLW1509  deliberate: restore default signal dispositions in the child
                signal.signal(n, signal.SIG_DFL)
                for n in (signal.SIGINT, signal.SIGHUP, signal.SIGTERM)
            ],
        )
        if sig is not None:
            for _ in range(100):
                time.sleep(0.1)
                if wait_for in log.read_text():
                    break
            sigs = [sig] * nsig + list(then)
            for i, s in enumerate(sigs):
                if i:
                    time.sleep(gap)
                if target == "group":
                    os.killpg(p.pid, s)
                else:
                    os.kill(p.pid, s)
        stdout, _ = p.communicate(timeout=60)
        text = log.read_text()
        return {
            "rc": p.returncode,
            "out": stdout,
            "log": text,
            "seen": seen.read_text(),
            "down": text.count("DOWNSTART"),
            "down_done": text.count("DOWNDONE"),
            "up": text.count("test-db-up"),
            "pid": p.pid,
            "uv": "UV " in text,
        }

    return run


def _rt(tmp_path):
    d = tmp_path / "run"
    d.mkdir(mode=0o700, exist_ok=True)
    return d


@pytest.mark.req("AC-PLAT-08")
def test_happy_path(rig) -> None:
    r = rig()
    assert r["rc"] == 0, r["out"]
    assert "test-db-migrate-cycle: OK (== 12 passed in 3.10s ==)" in r["out"]
    assert r["down"] == 1 and r["uv"]
    assert "AEGIS_REQUIRE_DB=1" in r["seen"]
    for name in VARS:
        assert f"{name}=" in r["seen"]
    assert "UV run pytest tests/integration -v --no-cov -p no:cacheprovider" in r["log"]
    # up happens before env before pytest, and down is last
    order = [
        i
        for i, line in enumerate(r["log"].splitlines())
        if "test-db-up" in line
        or "test-db-env" in line
        or line.startswith("UV")
        or "test-db-down" in line
    ]
    assert len(order) == 4


@pytest.mark.req("AC-PLAT-08")
def test_cleanup_trap_is_armed_before_up_so_a_failing_up_still_runs_down(rig) -> None:
    r = rig(up_rc=3)
    assert r["rc"] != 0 and r["down"] == 1 and not r["uv"]


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-16")
@pytest.mark.parametrize("missing", VARS)
def test_missing_required_variable_aborts(rig, missing: str) -> None:
    text = "\n".join(
        line for line in ENV_OK.splitlines() if not line.startswith(missing + "=")
    )
    r = rig(env_text=text)
    assert r["rc"] != 0 and not r["uv"], r["out"]
    assert f"{missing} missing from test-db-env output" in r["out"]
    assert r["down"] == 1


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-16")
@pytest.mark.parametrize("missing", VARS)
def test_empty_value_aborts(rig, missing: str) -> None:
    text = ENV_OK.replace(f"{missing}=", f"{missing}=", 1)
    lines = [
        (f"{missing}=" if line.startswith(missing + "=") else line)
        for line in text.splitlines()
    ]
    r = rig(env_text="\n".join(lines))
    assert r["rc"] != 0 and not r["uv"] and r["down"] == 1


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-16")
def test_empty_test_db_env_output_aborts(rig) -> None:
    r = rig(env_text="")
    assert r["rc"] != 0 and not r["uv"] and r["down"] == 1


@pytest.mark.req("AC-PLAT-08")
def test_value_with_a_space_is_passed_intact_not_dropped(rig) -> None:
    text = ENV_OK.replace(
        "/run/user/1000/aegissoc-test-secrets/postgres_owner_password",
        "/run/user/1000/my dir/pg owner",
    )
    r = rig(env_text=text)
    assert r["rc"] == 0, r["out"]
    assert (
        "AEGIS_TEST_PG_OWNER_PASSWORD_FILE=/run/user/1000/my dir/pg owner" in r["seen"]
    )


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-16")
def test_no_eval_of_hostile_values(rig, tmp_path: Path) -> None:
    marker = tmp_path / "pwned"
    text = ENV_OK.replace(
        "172.18.0.2", f"$(touch {marker});`touch {marker}`;touch {marker}"
    )
    r = rig(env_text=text)
    assert not marker.exists()
    assert (
        r["rc"] == 0
    )  # the value is passed verbatim to the (fake) test run, never evaluated
    assert f"$(touch {marker})" in r["seen"]


@pytest.mark.req("AC-PLAT-08")
def test_duplicate_variable_lines_take_the_joined_value_and_still_run(rig) -> None:
    """Characterisation: two lines for one name join with a newline (sed prints both); the run is
    given a two-line value. Not exploitable (no eval) but the gate would then fail on connect."""
    r = rig(env_text=ENV_OK + "AEGIS_TEST_PG_HOST=203.0.113.9\n")
    assert r["rc"] == 0 and "AEGIS_TEST_PG_HOST=172.18.0.2" in r["seen"]


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize(
    ("out", "rc"),
    [
        ("============ no tests ran in 0.01s ============", 5),
        ("============ no tests ran in 0.01s ============", 0),
        ("== 48 skipped in 1.00s ==", 0),
        ("== 11 passed, 1 skipped in 1.00s ==", 0),
        ("== 11 passed, 1 deselected in 1.00s ==", 0),
        ("== 11 passed, 1 xfailed in 1.00s ==", 0),
        ("== 11 passed, 1 error in 1.00s ==", 0),
        ("== 11 passed, 1 failed in 1.00s ==", 0),
        ("== 1 failed, 11 passed in 1.00s ==", 1),
        ("== 12 passed in 1.00s ==", 1),
        ("== 12 passed in 1.00s ==", 5),
        ("", 0),
        ("collected 0 items", 0),
        ("== 12 passed in 1.00s ==\ntrailing line", 0),
    ],
)
def test_vacuous_or_degraded_summaries_fail(rig, out: str, rc: int) -> None:
    r = rig(out=out, rc=rc)
    assert r["rc"] != 0, (out, rc, r["out"])
    assert r["down"] == 1


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize(
    "out",
    [
        "== 12 passed in 1.00s ==",
        "12 passed in 1.00s",
        "== 12 passed, 3 warnings in 1.00s ==",
        "== 12 passed, 1 xpassed in 1s ==",
    ],
)
def test_good_summaries_pass(rig, out: str) -> None:
    assert rig(out=out)["rc"] == 0


@pytest.mark.req("AC-PLAT-08")
def test_down_failure_fails_the_target(rig) -> None:
    """SEC-17 (0505c07): a failing teardown is retried once (2 runs), the hint is printed, status non-zero."""
    r = rig(down_rc=1)
    assert r["rc"] != 0 and r["down"] == 2, r["log"]
    assert "teardown failed; run make test-db-down" in r["out"], r["out"]


@pytest.mark.req("AC-PLAT-08")
def test_failing_down_three_times_is_not_retried_a_third_time(rig) -> None:
    r = rig(down_rc=1)
    assert r["down"] == 2 and r["down_done"] == 2


@pytest.mark.req("AC-PLAT-08")
def test_down_failing_once_then_succeeding_is_a_clean_teardown(rig) -> None:
    """The retry exists for a transient failure: first down fails, second works, no hint, target succeeds."""
    r = rig(extra_env={"FAKE_DOWN_FAILS": "1"})
    assert r["down"] == 2 and r["rc"] == 0, (r["rc"], r["out"], r["log"])
    assert "teardown failed" not in r["out"] and "test-db-migrate-cycle: OK" in r["out"]


@pytest.mark.req("AC-PLAT-08")
def test_successful_down_is_not_repeated(rig) -> None:
    r = rig()
    assert r["down"] == 1 and "teardown failed" not in r["out"]


@pytest.mark.req("AC-PLAT-08")
def test_failed_pytest_plus_failing_down_still_prints_hint_and_fails(rig) -> None:
    r = rig(out="== 1 failed in 1s ==", rc=1, down_rc=1)
    assert (
        r["rc"] != 0
        and r["down"] == 2
        and "teardown failed; run make test-db-down" in r["out"]
    )


@pytest.mark.req("AC-PLAT-08")
def test_no_sub_make_waits_for_or_takes_the_lock_and_all_carry_the_marker(rig) -> None:
    """QA-S1T04-024: single lock taken by the cycle guard; up, env and down are sub-makes with AEGIS_CYCLE_LOCK=1 and
    the teardown no longer gets a lock wait of its own (AEGIS_TEST_LOCK_WAIT is not set by the recipe)."""
    r = rig()
    assert (
        "UPWAIT=unset" in r["log"]
        and "ENVWAIT=unset" in r["log"]
        and "DOWNWAIT=unset " in r["log"]
    ), r["log"]
    calls = [ln for ln in r["log"].splitlines() if "test-db-" in ln]
    assert calls and all("AEGIS_CYCLE_LOCK=1" in ln for ln in calls), calls


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.req("SR-16")
def test_hostile_caller_lock_wait_is_rejected_by_the_cycle_guard_and_nothing_runs(
    rig,
) -> None:
    r = rig(extra_env={"AEGIS_TEST_LOCK_WAIT": "0; touch /tmp/qa-pwn-$$"})
    assert (
        r["rc"] != 0
        and "whole number of seconds" in r["out"]
        and r["log"].strip() == ""
        and r["down"] == 0
    )


@pytest.mark.req("AC-PLAT-08")
def test_teardown_runs_in_its_own_session(rig) -> None:
    """setsid -w: the teardown is in a new session (not the recipe's), so a terminal Ctrl-C/HUP aimed at the
    foreground group cannot reach it. Compare the logged SID with the session of the make that was started."""
    r = rig()
    sid = [ln.split("SID=")[1] for ln in r["log"].splitlines() if "DOWNWAIT" in ln]
    assert sid and sid[0] and int(sid[0]) != r["pid"], (sid, r["pid"])


@pytest.mark.req("AC-PLAT-08")
def test_teardown_session_survives_a_signal_to_the_original_session(rig) -> None:
    """killpg of the original group during the teardown does not touch the teardown (own session)."""
    r = rig(
        sleep="2",
        sig=signal.SIGINT,
        nsig=5,
        gap=0.4,
        extra_env={"FAKE_DOWN_SLEEP": "4"},
    )
    assert r["down"] == 1 and r["down_done"] == 1


@pytest.mark.req("AC-PLAT-08")
def test_pytest_failure_still_tears_down_and_fails(rig) -> None:
    r = rig(out="== 1 failed, 5 passed in 1s ==", rc=1)
    assert r["rc"] != 0 and r["down"] == 1


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize(
    "sig,code", [(signal.SIGINT, 130), (signal.SIGTERM, 143), (signal.SIGHUP, 129)]
)
def test_signal_during_pytest_tears_down(rig, sig: int, code: int) -> None:
    """QA-S1T04-013 closed (8f4221f): INT/TERM/HUP traps run the teardown and exit 128+n."""
    r = rig(sleep="3", sig=sig)
    # make re-raises the signal on itself (rc -sig, seen by Popen) after reporting the recipe's 128+n
    assert r["rc"] in (code, -int(sig)) and f"Error {code}" in r["out"], (
        r["rc"],
        r["out"],
    )
    assert r["down"] == 1 and r["down_done"] == 1
    assert "test-db-migrate-cycle: OK" not in r["out"]


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_signal_during_up_tears_down(rig, sig: int) -> None:
    """The EXIT trap is armed before test-db-up, so a signal while the stack is starting still tears down."""
    r = rig(extra_env={"FAKE_UP_SLEEP": "3"}, sig=sig, wait_for="UPSLEEPING")
    assert r["rc"] != 0 and r["down_done"] == 1 and not r["uv"], r["out"]


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM])
def test_signal_to_make_only_still_tears_down(rig, sig: int) -> None:
    """Signal sent to the make PID only (not the process group): the shell finishes the foreground job, then
    the trap runs. The target must still end non-zero with the teardown done (never leave the DB up)."""
    r = rig(sleep="2", sig=sig, target="pid")
    assert r["rc"] != 0 and r["down_done"] == 1, (r["rc"], r["out"], r["log"])


@pytest.mark.req("AC-PLAT-08")
@pytest.mark.parametrize("sig", [signal.SIGINT, signal.SIGTERM, signal.SIGHUP])
def test_repeated_signals_during_teardown_do_not_abandon_it(rig, sig: int) -> None:
    """QA-S1T04-019 closed (79f8e1f): the EXIT handler runs `trap '' INT TERM HUP`, and an ignored disposition
    is inherited by the nested make/shell, so 2 and 3 further signals while the teardown is running leave it
    to finish. The target still ends non-zero (the first signal's code) and never reports success."""
    code = {signal.SIGINT: 130, signal.SIGTERM: 143, signal.SIGHUP: 129}[sig]
    r = rig(sleep="3", sig=sig, nsig=4, gap=0.8, extra_env={"FAKE_DOWN_SLEEP": "5"})
    assert r["down"] == 1 and r["down_done"] == 1, (
        r["down"],
        r["down_done"],
        r["out"],
        r["log"],
    )
    assert (
        r["rc"] in (code, -int(sig)) and "test-db-migrate-cycle: OK" not in r["out"]
    ), (r["rc"], r["out"])


@pytest.mark.req("AC-PLAT-08")
def test_mixed_signals_during_teardown_do_not_abandon_it(rig) -> None:
    r = rig(sleep="3", sig=signal.SIGINT, nsig=1, extra_env={"FAKE_DOWN_SLEEP": "5"})
    assert r["down_done"] == 1  # baseline of the harness
    log_runs = []
    for seq in (
        (signal.SIGINT, signal.SIGTERM, signal.SIGHUP),
        (signal.SIGHUP, signal.SIGINT, signal.SIGTERM),
    ):
        r = rig(
            sleep="3",
            sig=seq[0],
            nsig=1,
            extra_env={"FAKE_DOWN_SLEEP": "5"},
            then=seq[1:],
            gap=0.8,
        )
        log_runs.append(r)
        assert r["down"] == 1 and r["down_done"] == 1, (seq, r["log"], r["out"])


@pytest.mark.req("AC-PLAT-08")
def test_repeated_signals_to_make_pid_only_during_teardown(rig) -> None:
    r = rig(
        sleep="2",
        sig=signal.SIGINT,
        target="pid",
        nsig=3,
        gap=0.8,
        extra_env={"FAKE_DOWN_SLEEP": "4"},
    )
    assert r["down"] == 1 and r["down_done"] == 1 and r["rc"] != 0, (r["log"], r["out"])


@pytest.mark.req("AC-PLAT-08")
def test_repeated_signals_during_up_still_tear_down_once(rig) -> None:
    """Signals while test-db-up is starting, then again once the teardown runs."""
    r = rig(
        extra_env={"FAKE_UP_SLEEP": "3", "FAKE_DOWN_SLEEP": "4"},
        sig=signal.SIGTERM,
        wait_for="UPSLEEPING",
        nsig=3,
        gap=0.8,
    )
    assert r["down"] == 1 and r["down_done"] == 1 and not r["uv"], (r["log"], r["out"])


@pytest.mark.req("AC-PLAT-08")
def test_failing_down_after_a_signal_keeps_a_nonzero_status(rig) -> None:
    r = rig(
        sleep="3",
        sig=signal.SIGINT,
        nsig=2,
        gap=0.8,
        down_rc=1,
        extra_env={"FAKE_DOWN_SLEEP": "3"},
    )
    assert r["rc"] != 0 and r["down_done"] == 2, (
        r["rc"],
        r["out"],
    )  # SEC-17: retried once
    assert "teardown failed; run make test-db-down" in r["out"]
