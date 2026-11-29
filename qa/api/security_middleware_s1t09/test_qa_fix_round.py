"""S1-T09 fix-round re-verification: QA-S1T09-001/003, S1-T09-SEC-01/02/03, settings_invalid.

Over-the-wire tests use a real uvicorn; no database. Synthetic markers only.
"""

import json
import signal
import socket
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from conftest import HERE, ServeFactory, _env, free_port, raw_http, settings_with
from pydantic import ValidationError

BASE_ARGS = ["--host", "127.0.0.1", "--no-proxy-headers", "--lifespan", "on"]


def _get(port: int, path: str) -> bytes:
    return raw_http(
        port, f"GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".encode()
    )


@dataclass
class Run:
    rc: int
    out: str
    err: str

    @property
    def text(self) -> str:
        return self.out + self.err

    def events(self) -> list[dict[str, Any]]:
        return [json.loads(ln) for ln in self.text.splitlines() if ln.strip()]


def _run_lifespan(factory: str, fail: str, extra_args: list[str] | None = None) -> Run:
    """Start the server; for a shutdown failure wait until it is up, then SIGTERM it."""
    port = free_port()
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            f"qa_s1t09_fix_app:{factory}",
            "--factory",
            "--port",
            str(port),
            *BASE_ARGS,
            *(extra_args or []),
        ],
        env=_env({"QA_LIFESPAN_FAIL": fail}),
        cwd=HERE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        if fail.startswith("shutdown"):
            deadline = time.monotonic() + 20
            while True:
                assert proc.poll() is None, "server exited before SIGTERM"
                try:
                    socket.create_connection(("127.0.0.1", port), timeout=1).close()
                    break
                except OSError:
                    assert time.monotonic() < deadline
                    time.sleep(0.1)
            proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    return Run(proc.returncode, out, err)


# ---- QA-S1T09-001 -------------------------------------------------------------------------


@pytest.mark.req("SR-41")
@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    "raw",
    [
        "fe80::%eth0/64",
        "fe80::1%eth0",
        "fe80::%25eth0/64",
        "fe80::%/64",
        "fe80::/64%eth0",
        "10.0.0.0/8%eth0",
        "10.0.0.0/8, fe80::%SYNTHMARK/64",
        "fe80::%1/128",
        "fe80::％eth0/64",  # full-width percent sign: refused by the address parser
    ],
)
def test_zone_id_in_any_cidr_entry_is_refused_without_echo_QA_S1T09_001(
    raw: str,
) -> None:
    with pytest.raises(ValidationError) as ei:
        settings_with(raw)
    errors = ei.value.errors(include_input=False, include_url=False)
    assert [(e["loc"], e["type"]) for e in errors] == [
        ((), "aegis_trusted_proxy_cidrs_invalid")
    ]
    for text in (str(ei.value), repr(errors)):
        assert "SYNTHMARK" not in text and "eth0" not in text


@pytest.mark.req("SR-41")
def test_link_local_cidr_without_zone_is_still_accepted() -> None:
    assert len(settings_with("fe80::/64,fe80::1").trusted_proxy_networks) == 2


# ---- settings_invalid ---------------------------------------------------------------------

_SECRET_KINDS = [
    "missing",
    "directory",
    "empty",
    "too-large",
    "not-utf8",
    "unreadable",
    "long",
]
_SECRET_VARS = {
    "AEGIS_DATABASE_PASSWORD_FILE": "aegis_database_password_file_invalid",
    "AEGIS_REDIS_PASSWORD_FILE": "aegis_redis_password_file_invalid",
    "AEGIS_DATABASE_OWNER_PASSWORD_FILE": "aegis_database_owner_password_file_invalid",
}


def _bad_secret(tmp: Path, kind: str) -> str:
    path = tmp / f"SYNTHMARK-{kind}"
    if kind == "directory":
        path.mkdir()
    elif kind == "empty":
        path.write_bytes(b"\n")
    elif kind == "too-large":
        path.write_bytes(b"SYNTHMARK" * 2000)
    elif kind == "not-utf8":
        path.write_bytes(b"SYNTHMARK\xff\xfe")
    elif kind == "unreadable":
        path.write_text("SYNTHMARK-content")
        path.chmod(0)
    elif kind == "long":
        return str(tmp / ("SYNTHMARK" * 600))
    return str(path)


def _settings_run(env: dict[str, str]) -> Run:
    done = subprocess.run(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "qa_s1t09_fix_app:served",
            "--factory",
            "--port",
            str(free_port()),
            *BASE_ARGS,
        ],
        check=False,
        env=_env(env),
        cwd=HERE,
        capture_output=True,
        text=True,
        timeout=30,
    )
    return Run(done.returncode, done.stdout, done.stderr)


def _assert_settings_line(run: Run, loc: list[str], error_type: str) -> None:
    assert run.rc == 3, (run.rc, run.text)
    assert "SYNTHMARK" not in run.text and "Traceback" not in run.text, run.text
    events = run.events()
    assert len(events) == 1 and events[0]["event"] == "settings_invalid", events
    assert events[0]["errors"] == [{"loc": loc, "type": error_type}], events[0]
    assert set(events[0]) == {
        "event",
        "level",
        "timestamp",
        "logger_name",
        "error_type",
        "errors",
    }


@pytest.mark.req("SR-18")
@pytest.mark.parametrize("variable", list(_SECRET_VARS))
@pytest.mark.parametrize("kind", _SECRET_KINDS)
def test_settings_invalid_names_the_secret_setting_never_path_or_content(
    tmp_path: Path, variable: str, kind: str
) -> None:
    good = tmp_path / "good"
    good.write_text("qa-synthetic-value\n")
    env = {
        "AEGIS_ENV": "local",
        "AEGIS_DATABASE_PASSWORD_FILE": str(good),
        "AEGIS_REDIS_PASSWORD_FILE": str(good),
        variable: _bad_secret(tmp_path, kind),
    }
    run = _settings_run(env)
    _assert_settings_line(run, [], _SECRET_VARS[variable])
    assert str(tmp_path) not in run.text


@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    "variable", ["AEGIS_DATABASE_PASSWORD_FILE", "AEGIS_REDIS_PASSWORD_FILE"]
)
def test_settings_invalid_names_an_unset_required_secret_file(
    tmp_path: Path, variable: str
) -> None:
    good = tmp_path / "good"
    good.write_text("qa-synthetic-value\n")
    env = {
        "AEGIS_ENV": "local",
        "AEGIS_DATABASE_PASSWORD_FILE": str(good),
        "AEGIS_REDIS_PASSWORD_FILE": str(good),
    }
    del env[variable]
    _assert_settings_line(_settings_run(env), [], _SECRET_VARS[variable])


@pytest.mark.req("SR-18")
@pytest.mark.req("SR-41")
@pytest.mark.parametrize(
    ("env", "loc", "error_type"),
    [
        (
            {"AEGIS_TRUSTED_PROXY_CIDRS": "fe80::%SYNTHMARK/64"},
            [],
            "aegis_trusted_proxy_cidrs_invalid",
        ),
        (
            {"AEGIS_TRUSTED_PROXY_CIDRS": "SYNTHMARK"},
            [],
            "aegis_trusted_proxy_cidrs_invalid",
        ),
        ({"AEGIS_ENV": "SYNTHMARK"}, ["env"], "literal_error"),
        (
            {"AEGIS_DATABASE_URL": "postgresql+asyncpg://u:SYNTHMARK@h/db"},
            ["database_url"],
            "value_error",
        ),
        (
            {"AEGIS_REDIS_URL": "redis://:SYNTHMARK@h/0"},
            ["redis_url"],
            "value_error",
        ),
    ],
)
def test_settings_invalid_names_the_other_failing_settings(
    env: dict[str, str], loc: list[str], error_type: str
) -> None:
    _assert_settings_line(_settings_run(env), loc, error_type)


# ---- S1-T09-SEC-01 ------------------------------------------------------------------------


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
@pytest.mark.parametrize("http_impl", ["h11", "httptools"])
@pytest.mark.parametrize("level", [None, "debug", "trace"])
def test_no_access_log_silences_every_access_line_SEC_01(
    serve: ServeFactory, http_impl: str, level: str | None
) -> None:
    args = ["--no-access-log", "--http", http_impl]
    if level:
        args += ["--log-level", level]
    with serve("", extra_args=args) as s:
        assert b" 200 " in _get(s.port, "/api/v1/health/live?token=SYNTHMARK-q")
        assert b" 404 " in _get(s.port, "/nope?token=SYNTHMARK-q")
        events = s.events()
        text = s.text()
    assert [e for e in events if e.get("logger") == "uvicorn.access"] == []
    # "trace" makes uvicorn dump the ASGI scope on uvicorn.asgi: a different, opt-in channel.
    if level != "trace":
        assert "SYNTHMARK" not in text and "/api/v1/health/live" not in text
    # the server's own log is still there, still JSON
    assert any(e.get("logger") == "uvicorn.error" for e in events)


@pytest.mark.req("SR-18")
@pytest.mark.parametrize("http_impl", ["h11", "httptools"])
def test_access_log_is_on_by_default_and_json_SEC_01(
    serve: ServeFactory, http_impl: str
) -> None:
    with serve("", extra_args=["--http", http_impl]) as s:
        _get(s.port, "/nope-default-access")
        events = s.events()
    assert any(
        e.get("logger") == "uvicorn.access" and "/nope-default-access" in e["event"]
        for e in events
    )


# ---- QA-S1T09-003 / S1-T09-SEC-03 ---------------------------------------------------------


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
@pytest.mark.parametrize("loop_impl", ["asyncio", "uvloop"])
def test_exception_text_does_not_leave_through_foreign_channels_QA_S1T09_003(
    loop_impl: str,
) -> None:
    port = free_port()
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "qa_s1t09_fix_app:served",
            "--factory",
            "--port",
            str(port),
            "--loop",
            loop_impl,
            *BASE_ARGS,
        ],
        env=_env({}),
        cwd=HERE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        deadline = time.monotonic() + 20
        while True:
            try:
                if b" 200 " in _get(port, "/__qa/channels"):
                    break
            except OSError:
                pass
            assert proc.poll() is None and time.monotonic() < deadline
            time.sleep(0.1)
        _get(port, "/__qa/warn")
        time.sleep(0.3)
        proc.send_signal(signal.SIGTERM)
        out, err = proc.communicate(timeout=20)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()
    run = Run(proc.returncode, out, err)
    assert "SYNTHMARK" not in run.text, run.text
    assert run.err == "", run.err
    events = run.events()  # every physical line is JSON
    seen = {(e.get("event"), e.get("error_type")) for e in events}
    assert {
        ("asyncio_exception", "ValueError"),
        ("asyncio_exception", "KeyError"),
        ("unraisable_exception", "RuntimeError"),
        ("thread_exception", "ValueError"),
    } <= seen, seen
    warned = [e for e in events if e.get("logger") == "py.warnings"]
    assert warned and "qa visible warning text" in warned[0]["event"]
    for e in events:
        if e.get("logger") == "aegissoc.runtime":
            assert set(e) <= {
                "event",
                "level",
                "logger",
                "timestamp",
                "error_type",
                "exception",
                "thread_name",
                "request_id",
            }, e


_HOOK_PROBE = r"""
import asyncio, gc, io, json, sys, threading, warnings
from aegissoc.core.logging import configure_logging, get_logger, handle_asyncio_exception

M = "SYNTH" + "MARK"

class Hostile(Exception):
    def __str__(self): raise RuntimeError(M)
    __repr__ = __str__

class Bad:
    def __repr__(self): return M + "-object-repr"
    def __del__(self):
        e = ValueError(M + "-del")
        e.add_note(M + "-note")
        raise e

configure_logging()
configure_logging()
configure_logging()
Bad()
def grp(): raise ExceptionGroup(M, [ValueError(M)])
def host(): raise Hostile(M)
def chain():
    try: raise KeyError(M)
    except KeyError as k: raise RuntimeError(M) from k
for f in (grp, host, chain):
    t = threading.Thread(target=f); t.start(); t.join()
sys.unraisablehook(type("U", (), dict(exc_type=ValueError, exc_value=None,
    exc_traceback=None, err_msg=M, object=M))())
threading.excepthook(threading.ExceptHookArgs((ValueError, None, None, None)))
loop = asyncio.new_event_loop()
loop.set_exception_handler(handle_asyncio_exception)
loop.call_exception_handler({"message": M, "handle": M, "protocol": M})
loop.call_exception_handler({"message": M, "exception": Hostile(M), "task": M})
loop.close()
loop.call_exception_handler({"message": M, "exception": ValueError(M)})

# a finaliser that raises while the same thread is inside the structlog print lock
class Stream(io.TextIOBase):
    fired = False
    def write(self, s):
        if not Stream.fired and "outer-line" in s:
            Stream.fired = True
            Bad()
        sys.__stdout__.write(s); return len(s)
    def flush(self): sys.__stdout__.flush()
stream = Stream()
configure_logging(stream=stream)
get_logger("qa").warning("outer-line")
configure_logging()
n = len([h for h in __import__("logging").getLogger().handlers])
warnings.simplefilter("always")
warnings.warn("probe-warning-once")
print(json.dumps({"event": "probe_done", "root_handlers": n, "fired": Stream.fired}))
"""


@pytest.mark.req("SR-18")
def test_hooks_with_hostile_inputs_reentrancy_and_repeat_configuration() -> None:
    done = subprocess.run(
        [sys.executable, "-c", _HOOK_PROBE],
        check=False,
        env=_env({}),
        capture_output=True,
        text=True,
        timeout=30,  # a deadlock between the hook and the print lock ends here
    )
    run = Run(done.returncode, done.stdout, done.stderr)
    assert run.rc == 0, run.text
    assert "SYNTHMARK" not in run.text, run.text
    assert run.err == "", run.err
    events = run.events()
    names = [e["event"] for e in events]
    assert names.count("unraisable_exception") == 3, names
    assert names.count("thread_exception") == 4, names
    assert names.count("asyncio_exception") == 3, names
    assert sum("probe-warning-once" in n for n in names) == 1, names
    assert events[-1] == {"event": "probe_done", "root_handlers": 1, "fired": True}


# ---- S1-T09-SEC-02 ------------------------------------------------------------------------


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-20")
@pytest.mark.parametrize("factory", ["served", "bare"])
@pytest.mark.parametrize("kind", ["chain", "context", "notes", "group", "base"])
@pytest.mark.parametrize("phase", ["startup", "shutdown"])
def test_lifespan_failure_never_prints_the_message_SEC_02(
    factory: str, kind: str, phase: str
) -> None:
    run = _run_lifespan(factory, f"{phase}:{kind}")
    assert "SYNTHMARK" not in run.text, run.text
    assert f"lifespan {phase} failed" in run.text
    assert "lifespan_failed" in run.text
    assert f"Application {phase} failed. Exiting." in run.text
    # process behaviour (uvicorn's): startup failure exits 3; a shutdown failure happens while
    # uvicorn handles the signal, which it re-raises.
    assert run.rc == (3 if phase == "startup" else -signal.SIGTERM), (run.rc, run.text)
    if factory == "served":
        events = run.events()
        failed = [e for e in events if e["event"] == "lifespan_failed"]
        assert len(failed) == 1 and failed[0]["phase"] == phase, failed
        assert failed[0]["level"] == "error"
        assert (
            failed[0]["error_type"]
            == {
                "chain": "RuntimeError",
                "context": "RuntimeError",
                "notes": "ValueError",
                "group": "ExceptionGroup",
                "base": "QaCustomBaseError",
            }[kind]
        )
        assert run.err == "", run.err


@pytest.mark.req("SR-18")
@pytest.mark.parametrize("factory", ["served", "bare"])
@pytest.mark.parametrize("phase", ["startup", "shutdown"])
def test_cancellation_in_lifespan_is_not_reported_as_a_failure_and_stays_silent(
    factory: str, phase: str
) -> None:
    run = _run_lifespan(factory, f"{phase}:cancel")
    assert "SYNTHMARK" not in run.text, run.text
    assert "lifespan_failed" not in run.text
    assert run.rc == (3 if phase == "startup" else -signal.SIGTERM), (run.rc, run.text)
