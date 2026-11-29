"""core.logging: structlog JSON output and the SR-18 redaction processor."""

import asyncio
import gc
import io
import json
import logging
import sys
import threading
import time
import warnings
from collections.abc import Callable
from types import SimpleNamespace
from typing import Any

import pytest
import structlog

from aegissoc.core import logging as core_logging
from aegissoc.core.logging import (
    configure_logging,
    get_logger,
    handle_asyncio_exception,
    redact_sensitive,
)


def _redact(event: dict[str, Any]) -> dict[str, Any]:
    return dict(redact_sensitive(None, "info", event))


@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    "key",
    [
        "password",
        "PASSWORD",
        "new_password",
        "db_password_file_value",
        "secret",
        "client_secret",
        "token",
        "csrf_token",
        "X-CSRF-Token",
        "session",
        "session_id",
        "Authorization",
        "authorization_header",
        "Cookie",
        "Set-Cookie",
        "x-api-key",
        "api_key",
        "apiKey",
    ],
)
def test_sensitive_keys_are_dropped(key: str) -> None:
    result = _redact({"event": "login", key: "value-that-must-not-be-logged"})
    assert key not in result
    assert "value-that-must-not-be-logged" not in json.dumps(result)
    assert result["event"] == "login"


@pytest.mark.req("SR-18")
def test_harmless_keys_and_values_are_kept() -> None:
    event = {"event": "request", "path": "/api/v1/alerts", "status": 200, "user_id": "u1"}
    assert _redact(event) == event


@pytest.mark.req("SR-18")
def test_nested_dicts_lists_and_tuples_are_cleaned() -> None:
    event = {
        "event": "request",
        "headers": {"Authorization": "Bearer x", "Accept": "json", "inner": {"cookie": "c"}},
        "items": [{"token": "t", "ok": 1}, ("a", {"password": "p"})],
    }
    result = _redact(event)
    dumped = json.dumps(result)
    for leaked in ("Bearer x", '"c"', '"t"', '"p"'):
        assert leaked not in dumped
    assert result["headers"]["Accept"] == "json"
    assert result["items"][0] == {"ok": 1}


@pytest.mark.req("SR-18")
def test_redaction_does_not_mutate_its_input() -> None:
    event = {"event": "x", "headers": {"Authorization": "a"}}
    _redact(event)
    assert event["headers"] == {"Authorization": "a"}


@pytest.mark.req("SR-18")
def test_very_deep_structures_do_not_crash_logging() -> None:
    deep: dict[str, Any] = {}
    cursor = deep
    for _ in range(5000):
        cursor["a"] = {}
        cursor = cursor["a"]
    cursor["password"] = "deep-secret"  # noqa: S105 - fake secret, must never be logged
    result = _redact({"event": "x", "payload": deep})
    assert "deep-secret" not in json.dumps(result, default=repr)[:100000]


def _logger_output(log: Any, stream: io.StringIO) -> list[dict[str, Any]]:
    del log
    return [json.loads(line) for line in stream.getvalue().splitlines()]


@pytest.mark.req("SR-18")
def test_output_is_one_json_object_per_line_with_standard_fields() -> None:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    get_logger("test").info("hello", answer=42)
    (record,) = _logger_output(None, stream)
    assert record["event"] == "hello"
    assert record["answer"] == 42
    assert record["level"] == "info"
    assert record["timestamp"].endswith("Z")


@pytest.mark.req("SR-18")
def test_newlines_in_untrusted_values_cannot_forge_log_lines() -> None:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    forged = 'ok"}\n{"event":"admin.login","level":"info"'
    get_logger("test").info("request", user_agent=forged)
    lines = stream.getvalue().splitlines()
    assert len(lines) == 1
    assert json.loads(lines[0])["user_agent"] == forged


@pytest.mark.req("SR-18")
def test_secrets_never_reach_the_output() -> None:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    get_logger("test").info(
        "login",
        username="ana",
        password="hunter2",  # noqa: S106 - fake value, must never be logged
        cookie="sid=abc",
    )
    output = stream.getvalue()
    assert "hunter2" not in output
    assert "sid=abc" not in output
    assert json.loads(output)["username"] == "ana"


@pytest.mark.req("AC-PLAT-10")
def test_bound_context_variables_are_included() -> None:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    structlog.contextvars.clear_contextvars()
    structlog.contextvars.bind_contextvars(request_id="req-12345678")
    try:
        get_logger("test").info("inside request")
    finally:
        structlog.contextvars.clear_contextvars()
    (record,) = _logger_output(None, stream)
    assert record["request_id"] == "req-12345678"


@pytest.mark.req("SR-18")
def test_level_filtering_applies() -> None:
    stream = io.StringIO()
    configure_logging(level="WARNING", stream=stream)
    get_logger("test").info("dropped")
    get_logger("test").warning("kept")
    assert [r["event"] for r in _logger_output(None, stream)] == ["kept"]


_IMPORT_TIME_LOGGER = get_logger("created.at.import.time")


@pytest.mark.req("SR-18")
def test_logger_created_before_configuration_still_uses_the_configured_json_output() -> None:
    """Module-level loggers (created at import) must honour a later configure_logging()."""
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    _IMPORT_TIME_LOGGER.info("late", password="must-not-appear")  # noqa: S106 - fake
    (record,) = _logger_output(None, stream)
    assert record["event"] == "late"
    assert record["logger_name"] == "created.at.import.time"
    assert "must-not-appear" not in stream.getvalue()


@pytest.mark.req("SR-18")
def test_deeply_nested_lists_are_truncated_not_recursed_forever() -> None:
    deep: Any = ["leaf-with-secret-context"]
    for _ in range(5000):
        deep = [deep]
    result = _redact({"event": "x", "payload": deep})
    assert "leaf-with-secret-context" not in json.dumps(result, default=repr)[:100000]


@pytest.mark.req("SR-18")
def test_unknown_log_level_is_a_configuration_error() -> None:
    with pytest.raises(ValueError, match="unknown log level"):
        configure_logging(level="LOUD")


@pytest.mark.req("SR-18")
def test_log_level_names_are_case_insensitive() -> None:
    stream = io.StringIO()
    configure_logging(level="warning", stream=stream)
    get_logger("test").info("dropped")
    get_logger("test").warning("kept")
    assert [r["event"] for r in _logger_output(None, stream)] == ["kept"]


@pytest.mark.req("SR-18")
def test_exception_is_logged_with_type_and_frames() -> None:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    try:
        raise RuntimeError("anything")
    except RuntimeError:
        get_logger("test").exception("failed")
    (record,) = _logger_output(None, stream)
    assert "Traceback (most recent call last)" in record["exception"]
    assert "RuntimeError" in record["exception"]
    assert "test_core_logging.py" in record["exception"]


@pytest.mark.req("SR-18")
def test_exception_message_does_not_reach_the_output_when_raised_by_a_helper() -> None:
    def fail() -> None:
        message = "S3CRET-" + "RUNTIME-VALUE"  # built at run time: not a source literal
        raise ValueError(message)

    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    try:
        fail()
    except ValueError:
        get_logger("test").exception("failed")
    output = stream.getvalue()
    assert "ValueError" in output
    assert "S3CRET-RUNTIME-VALUE" not in output


@pytest.mark.req("SR-18")
def test_exc_info_given_as_an_exception_instance_is_also_message_free() -> None:
    def fail() -> ValueError:
        return ValueError("S3CRET-" + "INSTANCE-VALUE")

    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    get_logger("test").error("failed", exc_info=fail())
    assert "S3CRET-INSTANCE-VALUE" not in stream.getvalue()
    assert "ValueError" in stream.getvalue()


@pytest.mark.req("SR-18")
def test_asgi_style_header_pairs_are_redacted() -> None:
    event = {
        "event": "request",
        "headers": [
            ("authorization", "Bearer asgi-secret"),
            ("cookie", "s=asgi-secret"),
            ("accept", "json"),
            (b"authorization", b"Bearer asgi-bytes-secret"),
            (b"x-api-key", b"asgi-bytes-secret"),
            (b"accept", b"json"),
        ],
    }
    result = _redact(event)
    dumped = json.dumps(result, default=repr)
    assert "asgi-secret" not in dumped
    assert "asgi-bytes-secret" not in dumped
    assert ["accept", "json"] in result["headers"]


@pytest.mark.req("SR-18")
def test_sets_and_frozensets_are_walked_not_logged_as_repr() -> None:
    result = _redact({"event": "x", "tags": {("token", "set-secret")}, "ids": frozenset({"a"})})
    assert "set-secret" not in json.dumps(result, default=repr)
    assert result["ids"] == ["a"]


@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    "key",
    [
        "pwd",
        "passwd",
        "user_passwd",
        "credential",
        "credentials",
        "private_key",
        "privateKey",
        "private-key",
        "dsn",
        "csrf",
        "X-CSRF",
        "client_secret_key",
    ],
)
def test_more_sensitive_key_names_are_dropped(key: str) -> None:
    assert key not in _redact({"event": "x", key: "must-not-appear"})


@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    "key",
    ["path", "status", "user_id", "monkey", "requirements", "cwd", "keyboard", "host"],
)
def test_ordinary_keys_are_not_over_redacted(key: str) -> None:
    assert _redact({"event": "x", key: "kept"})[key] == "kept"


@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    "key",
    [
        "\uff50\uff41\uff53\uff53\uff57\uff4f\uff52\uff44",  # fullwidth "password"
        "pass\u200bword",  # zero-width space
        "pass\u00adword",  # soft hyphen
        "to\u2060ken",  # word joiner
        "AUTHORIZATION\ufeff",  # BOM
        "\uff43ookie",  # fullwidth c
    ],
)
def test_unicode_disguised_keys_are_still_dropped(key: str) -> None:
    assert key not in _redact({"event": "x", key: "must-not-appear"})


@pytest.mark.req("SR-18")
def test_shared_references_cannot_blow_up_the_output() -> None:
    node: Any = ["leaf"]
    for _ in range(8):
        node = [node] * 10  # 10**8 leaves if fully expanded
    started = time.monotonic()
    result = _redact({"event": "x", "payload": node})
    assert time.monotonic() - started < 2
    assert len(json.dumps(result, default=repr)) < 200_000


@pytest.mark.req("SR-18")
def test_wide_structures_are_cut_off_by_the_node_budget() -> None:
    result = _redact({"event": "x", "payload": list(range(100_000))})
    assert len(json.dumps(result, default=repr)) < 200_000
    assert "[truncated]" in json.dumps(result)


@pytest.mark.req("SR-18")
def test_wide_mappings_are_cut_off_by_the_node_budget() -> None:
    result = _redact({"event": "x", "payload": {f"k{i}": i for i in range(100_000)}})
    assert len(json.dumps(result, default=repr)) < 200_000
    assert "[truncated]" in json.dumps(result)


@pytest.mark.req("SR-18")
def test_exc_info_outside_an_exception_handler_is_ignored_not_a_crash() -> None:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    get_logger("test").error("no active exception", exc_info=True)
    (record,) = _logger_output(None, stream)
    assert "exception" not in record
    assert record["event"] == "no active exception"


@pytest.mark.req("SR-18")
def test_malformed_exc_info_values_are_ignored_not_a_crash() -> None:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    get_logger("test").error("odd", exc_info="not-an-exc-info")
    assert [r["event"] for r in _logger_output(None, stream)] == ["odd"]


_UVICORN = ("uvicorn", "uvicorn.error", "uvicorn.access")


def _lines(buf: io.StringIO) -> list[str]:
    return [line for line in buf.getvalue().splitlines() if line]


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
def test_stdlib_records_become_json_lines() -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    logging.getLogger("uvicorn.error").error("boom %s", "x")
    lines = _lines(buf)
    assert len(lines) == 1
    data = json.loads(lines[0])
    assert data["event"] == "boom x"
    assert data["level"] == "error"
    assert data["logger"] == "uvicorn.error"
    assert "timestamp" in data


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
def test_stdlib_exception_keeps_type_not_message() -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    try:
        raise ValueError("".join(["SYNTH", "MARK-1"]))
    except ValueError as exc:
        logging.getLogger("uvicorn.error").error("Exception in ASGI application", exc_info=exc)
    out = buf.getvalue()
    assert "SYNTHMARK" not in out
    data = json.loads(_lines(buf)[0])
    assert "ValueError" in data["exception"]
    assert "Traceback" in data["exception"]


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
def test_chained_exception_messages_are_not_logged() -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    try:
        try:
            raise Exception("Failing row contains (" + "SYNTH" + "MARK-hash)")
        except Exception as cause:
            raise RuntimeError("outer") from cause
    except RuntimeError as exc:
        logging.getLogger("uvicorn.error").error("stdlib", exc_info=exc)
        get_logger("t").error("structlog", exc_info=True)
    out = buf.getvalue()
    assert len(_lines(buf)) == 2
    assert "SYNTHMARK" not in out


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
def test_stdlib_extra_fields_are_not_emitted() -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    logging.getLogger("uvicorn.error").warning("x", extra={"password": "SYNTHMARK-2"})
    assert "SYNTHMARK" not in buf.getvalue()
    assert json.loads(_lines(buf)[0])["event"] == "x"


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
def test_configure_logging_twice_emits_each_line_once() -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    configure_logging(stream=buf)
    logging.getLogger("uvicorn.access").info("once")
    assert len(_lines(buf)) == 1


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
def test_foreign_handlers_are_kept() -> None:
    class _Capture(logging.Handler):
        def __init__(self) -> None:
            super().__init__()
            self.records: list[logging.LogRecord] = []

        def emit(self, record: logging.LogRecord) -> None:
            self.records.append(record)

    foreign = _Capture()
    logging.getLogger().addHandler(foreign)
    configure_logging(stream=io.StringIO())
    configure_logging(stream=io.StringIO())
    logging.getLogger("uvicorn.error").error("kept")
    assert len(foreign.records) == 1


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
def test_uvicorn_loggers_are_taken_over() -> None:
    for name in _UVICORN:
        lg = logging.getLogger(name)
        lg.addHandler(logging.StreamHandler(io.StringIO()))
        lg.propagate = False
    configure_logging(stream=io.StringIO())
    for name in _UVICORN:
        lg = logging.getLogger(name)
        assert lg.handlers == []
        assert lg.propagate is True


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
def test_access_logger_disabled_by_uvicorn_stays_disabled() -> None:
    """``--no-access-log``: uvicorn sets no handlers and ``propagate=False`` before us."""
    access = logging.getLogger("uvicorn.access")
    access.handlers.clear()
    access.propagate = False
    buf = io.StringIO()
    configure_logging(stream=buf)
    configure_logging(stream=buf)
    access.info('"GET /?token=%s HTTP/1.1" 200', "SYNTHMARK-access")
    assert buf.getvalue() == ""
    assert access.handlers == []
    assert access.propagate is False


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
@pytest.mark.parametrize("name", ["uvicorn", "uvicorn.error"])
def test_other_uvicorn_loggers_are_taken_over_even_when_silenced(name: str) -> None:
    logger = logging.getLogger(name)
    logger.handlers.clear()
    logger.propagate = False
    configure_logging(stream=io.StringIO())
    assert logger.handlers == []
    assert logger.propagate is True


def _marked(suffix: str) -> str:
    """Built at run time: a logged frame prints source lines, never this value."""
    return "".join(["SYNTH", "MARK-", suffix])


class _FailingFinaliser:
    def __repr__(self) -> str:
        return _marked("repr")

    def __del__(self) -> None:
        message = _marked("unraisable")
        raise RuntimeError(message)


def _drop_failing_finaliser() -> None:
    _FailingFinaliser()


def _fail_in_a_thread() -> None:
    def work() -> None:
        message = _marked("thread")
        raise RuntimeError(message)

    thread = threading.Thread(target=work, name="synthetic-worker")
    thread.start()
    thread.join()


def _lose_a_task_exception() -> None:
    async def work() -> None:
        message = _marked("asyncio")
        raise RuntimeError(message)

    loop = asyncio.new_event_loop()
    try:
        loop.set_exception_handler(handle_asyncio_exception)
        task = loop.create_task(work())
        loop.run_until_complete(asyncio.wait([task]))  # wait() does not retrieve it
        del task
        gc.collect()
    finally:
        loop.close()


@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    ("trigger", "event"),
    [
        (_drop_failing_finaliser, "unraisable_exception"),
        (_fail_in_a_thread, "thread_exception"),
        (_lose_a_task_exception, "asyncio_exception"),
    ],
    ids=["unraisable", "thread", "asyncio"],
)
def test_foreign_exception_channels_log_the_type_only(
    trigger: Callable[[], None],
    event: str,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """TC-SEC-23. Start from the interpreter's hooks, which print the message to stderr."""
    monkeypatch.setattr(sys, "unraisablehook", sys.__unraisablehook__)
    monkeypatch.setattr(threading, "excepthook", threading.__excepthook__)
    buf = io.StringIO()
    configure_logging(stream=buf)
    trigger()
    captured = capsys.readouterr()
    assert "SYNTHMARK" not in buf.getvalue() + captured.out + captured.err
    assert captured.err == ""
    (line,) = _lines(buf)
    data = json.loads(line)
    assert data["event"] == event
    assert data["level"] == "error"
    assert data["error_type"] == "RuntimeError"
    assert "Traceback" in data["exception"]
    assert data["exception"].endswith("RuntimeError")
    assert data.get("thread_name") == ("synthetic-worker" if event == "thread_exception" else None)


@pytest.mark.req("SR-18")
def test_unraisable_message_and_object_are_never_logged() -> None:
    """TC-SEC-23: ``err_msg`` and ``object`` may carry reprs."""
    buf = io.StringIO()
    configure_logging(stream=buf)
    sys.unraisablehook(
        SimpleNamespace(
            exc_type=ValueError,
            exc_value=None,
            exc_traceback=None,
            err_msg=_marked("err-msg"),
            object=_marked("object"),
        )
    )
    assert "SYNTHMARK" not in buf.getvalue()
    (line,) = _lines(buf)
    assert json.loads(line)["error_type"] == "ValueError"


@pytest.mark.req("SR-18")
def test_asyncio_context_without_an_exception_logs_no_context_text() -> None:
    """TC-SEC-23: the message and the task, future and handle reprs are dropped."""
    buf = io.StringIO()
    configure_logging(stream=buf)
    loop = asyncio.new_event_loop()
    try:
        context = {key: _marked(key) for key in ("message", "task", "future", "handle")}
        handle_asyncio_exception(loop, context)
    finally:
        loop.close()
    assert "SYNTHMARK" not in buf.getvalue()
    (line,) = _lines(buf)
    data = json.loads(line)
    assert data["event"] == "asyncio_exception"
    assert data["error_type"] is None
    assert "exception" not in data


@pytest.mark.req("SR-18")
def test_warnings_become_json_lines(capsys: pytest.CaptureFixture[str]) -> None:
    """TC-SEC-23. The warning text is kept (documented in the module's limits)."""
    buf = io.StringIO()
    configure_logging(stream=buf)
    warnings.warn("synthetic warning text", UserWarning, stacklevel=1)
    assert capsys.readouterr().err == ""
    (line,) = _lines(buf)
    data = json.loads(line)
    assert data["logger"] == "py.warnings"
    assert data["level"] == "warning"
    assert "UserWarning: synthetic warning text" in data["event"]


@pytest.mark.req("SR-18")
def test_hooks_are_installed_once_and_do_not_chain(monkeypatch: pytest.MonkeyPatch) -> None:
    previous: list[object] = []
    monkeypatch.setattr(sys, "unraisablehook", previous.append)
    monkeypatch.setattr(threading, "excepthook", previous.append)
    buf = io.StringIO()
    configure_logging(stream=buf)
    configure_logging(stream=buf)
    assert sys.unraisablehook is core_logging._log_unraisable
    assert threading.excepthook is core_logging._log_thread_exception
    _drop_failing_finaliser()
    _fail_in_a_thread()
    warnings.warn("synthetic repeated setup", UserWarning, stacklevel=1)
    assert previous == []
    assert len(_lines(buf)) == 3


def _unraisable_now() -> None:
    sys.unraisablehook(
        SimpleNamespace(
            exc_type=RuntimeError,
            exc_value=None,
            exc_traceback=None,
            err_msg=None,
            object=None,
        )
    )


def _asyncio_error_now() -> None:
    handle_asyncio_exception(None, {"exception": RuntimeError()})  # type: ignore[arg-type]


@pytest.mark.req("SR-18")
@pytest.mark.parametrize("hook", [_unraisable_now, _asyncio_error_now])
def test_a_finaliser_hook_firing_during_a_log_write_does_not_deadlock(
    hook: Callable[[], None],
) -> None:
    """Garbage collection can run a finaliser while this thread is writing a log line."""

    class _Interrupted(io.StringIO):
        fired = False

        def write(self, text: str) -> int:
            if not self.fired:
                self.fired = True
                hook()
            return super().write(text)

    buf = _Interrupted()
    configure_logging(stream=buf)
    writer = threading.Thread(target=lambda: get_logger("test").info("outer"), daemon=True)
    writer.start()
    writer.join(timeout=5)
    assert not writer.is_alive(), "deadlock between the log write and the hook"
    events = [json.loads(line)["event"] for line in _lines(buf)]
    assert len(events) == 2
    assert "outer" in events
