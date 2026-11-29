"""Structured JSON logging with redaction of sensitive keys (SR-18).

One JSON object per line. Untrusted values are JSON-encoded by the renderer, so a newline
in a value cannot forge another log line. Keys that look sensitive are dropped, at any
nesting depth, before anything is rendered. Key names are normalised first (NFKC, format
characters removed) so full-width letters or zero-width characters do not hide a key.

Exceptions are logged as the stack frames plus the exception *type*, never its message:
messages routinely carry submitted values (a Pydantic ``input_value`` for instance).

``configure_logging`` also takes over the channels that would print an exception message as
plain text: ``sys.unraisablehook`` and ``threading.excepthook`` (type and frames only), and
``warnings`` (JSON lines on ``py.warnings``). ``handle_asyncio_exception`` does the same for
an event loop; the application lifespan installs it.

Limits, accepted and documented:
- redaction works on keys, not on text: never put a secret into the event message;
- the stdlib bridge renders ``record.getMessage()``, so the ``%s`` arguments of foreign
  loggers are not redacted (key-based redaction cannot reach text); there is no allow-list;
- the text of a warning is kept: it is written by code and is not redacted, so a library
  that puts a value into a warning would have it logged;
- look-alike characters from other scripts (a Cyrillic letter drawn like a Latin one) are not
  unified;
- the object walk is bounded (depth and number of nodes); the rest is replaced by
  ``[truncated]``;
- objects that are not dicts, sequences or sets are rendered with ``repr``.
"""

import asyncio
import logging
import re
import sys
import threading
import traceback
import unicodedata
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, TextIO

import structlog
from structlog.typing import EventDict, FilteringBoundLogger, WrappedLogger

if TYPE_CHECKING:
    from sys import UnraisableHookArgs

_SENSITIVE_KEY = re.compile(
    r"password|passwd|pwd|secret|token|session|authorization|cookie|api[-_]?key"
    r"|private[-_]?key|credential|dsn|csrf",
    re.IGNORECASE,
)
_MAX_DEPTH = 8
_MAX_NODES = 2000
_TRUNCATED = "[truncated]"
# uvicorn configures these with its own plain-text handlers; they are taken over (SR-18).
# Exception: an access logger that uvicorn disabled stays disabled (_install_stdlib_handler).
_UVICORN_ACCESS = "uvicorn.access"
_TAKEN_OVER = ("uvicorn", "uvicorn.error", _UVICORN_ACCESS)


class _AegisStdlibHandler(logging.StreamHandler):  # type: ignore[type-arg]
    """Marks the root handler installed by ``configure_logging`` so it can be replaced."""


def _is_sensitive(key: Any) -> bool:
    text = key.decode("latin-1") if isinstance(key, bytes) else str(key)
    text = unicodedata.normalize("NFKC", text)
    text = "".join(c for c in text if unicodedata.category(c) != "Cf")
    return _SENSITIVE_KEY.search(text) is not None


def _is_named_pair(item: Any) -> bool:
    """A ``(name, value)`` pair such as an ASGI header, with a text or bytes name."""
    return isinstance(item, tuple | list) and len(item) == 2 and isinstance(item[0], str | bytes)


class _Walk:
    """One bounded traversal: a shared node budget stops shared-reference blow-ups."""

    def __init__(self) -> None:
        self.nodes = 0

    def exhausted(self) -> bool:
        return self.nodes >= _MAX_NODES

    def clean(self, value: Any, depth: int) -> Any:
        self.nodes += 1
        if isinstance(value, Mapping):
            return self._mapping(value, depth)
        if isinstance(value, list | tuple | set | frozenset):
            return self._sequence(value, depth)
        return value

    def _mapping(self, value: Mapping[Any, Any], depth: int) -> Any:
        if depth >= _MAX_DEPTH:
            return _TRUNCATED
        cleaned: dict[Any, Any] = {}
        for key, item in value.items():
            if self.exhausted():
                cleaned[_TRUNCATED] = True
                break
            if _is_sensitive(key):
                continue
            cleaned[key] = self.clean(item, depth + 1)
        return cleaned

    def _sequence(self, value: Any, depth: int) -> Any:
        if depth >= _MAX_DEPTH:
            return _TRUNCATED
        cleaned: list[Any] = []
        for item in value:
            if self.exhausted():
                cleaned.append(_TRUNCATED)
                break
            if _is_named_pair(item) and _is_sensitive(item[0]):
                continue
            cleaned.append(self.clean(item, depth + 1))
        return cleaned


def redact_sensitive(_logger: WrappedLogger, _method_name: str, event_dict: EventDict) -> EventDict:
    """structlog processor: drop keys matching the sensitive-key pattern (SR-18)."""
    cleaned: EventDict = _Walk().clean(event_dict, 0)
    return cleaned


def render_exception(_logger: WrappedLogger, _method_name: str, event_dict: EventDict) -> EventDict:
    """structlog processor: replace ``exc_info`` by the frames and the exception type only."""
    exc_info = event_dict.pop("exc_info", None)
    if not exc_info:
        return event_dict
    if exc_info is True:
        exc_info = sys.exc_info()
    elif isinstance(exc_info, BaseException):
        exc_info = (type(exc_info), exc_info, exc_info.__traceback__)
    if not (isinstance(exc_info, tuple) and len(exc_info) == 3 and exc_info[0] is not None):
        return event_dict
    exc_type, _value, tb = exc_info
    lines: list[str] = []
    if tb is not None:
        lines.append("Traceback (most recent call last):\n")
        lines.extend(traceback.format_tb(tb))
    module = exc_type.__module__
    lines.append(
        exc_type.__qualname__ if module == "builtins" else f"{module}.{exc_type.__qualname__}"
    )
    event_dict["exception"] = "".join(lines)
    return event_dict


def _install_stdlib_handler(numeric: int, stream: TextIO) -> None:
    """Send stdlib and uvicorn records through the same JSON and redaction chain (SR-18).

    ``ProcessorFormatter`` copies ``record.exc_info`` into the event dict, so
    ``render_exception`` drops chained messages (a PostgreSQL ``DETAIL`` for instance).

    The uvicorn loggers lose their handlers and propagate to the root handler. One case is
    left exactly as found: ``uvicorn.access`` with no handlers and ``propagate`` false is how
    uvicorn implements ``--no-access-log`` (it does so before the app factory runs), so the
    access log stays off. ``uvicorn`` and ``uvicorn.error`` are always taken over.
    """
    formatter = structlog.stdlib.ProcessorFormatter(
        foreign_pre_chain=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.stdlib.add_logger_name,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
        ],
        processors=[
            structlog.stdlib.ProcessorFormatter.remove_processors_meta,
            render_exception,
            redact_sensitive,
            structlog.processors.JSONRenderer(),
        ],
    )
    handler = _AegisStdlibHandler(stream)
    handler.setFormatter(formatter)
    root = logging.getLogger()
    for old in [h for h in root.handlers if isinstance(h, _AegisStdlibHandler)]:
        root.removeHandler(old)
    root.addHandler(handler)
    root.setLevel(numeric)
    for name in _TAKEN_OVER:
        taken = logging.getLogger(name)
        if name == _UVICORN_ACCESS and not taken.handlers and not taken.propagate:
            continue
        taken.handlers.clear()
        taken.propagate = True


def _log_runtime_error(event: str, **fields: Any) -> None:
    """Log from an interpreter or event-loop hook, through the stdlib root handler.

    Not through ``get_logger``: its print logger holds a plain lock, and a finaliser can call
    a hook while the same thread is writing a line, which would deadlock. The stdlib
    handler's lock is re-entrant. The exception is rendered here, before the record exists,
    so no other handler ever receives the exception object.
    """
    log = structlog.wrap_logger(
        logging.getLogger("aegissoc.runtime"),
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.stdlib.add_logger_name,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            render_exception,
            redact_sensitive,
            structlog.stdlib.ProcessorFormatter.wrap_for_formatter,
        ],
        wrapper_class=structlog.stdlib.BoundLogger,
    )
    log.error(event, **fields)


def _log_unraisable(unraisable: "UnraisableHookArgs") -> None:
    """``sys.unraisablehook``. ``err_msg`` and ``object`` may carry reprs: not logged."""
    _log_runtime_error(
        "unraisable_exception",
        error_type=unraisable.exc_type.__name__,
        exc_info=(unraisable.exc_type, unraisable.exc_value, unraisable.exc_traceback),
    )


def _log_thread_exception(args: threading.ExceptHookArgs) -> None:
    """``threading.excepthook``."""
    _log_runtime_error(
        "thread_exception",
        error_type=args.exc_type.__name__,
        thread_name=args.thread.name if args.thread is not None else None,
        exc_info=(args.exc_type, args.exc_value, args.exc_traceback),
    )


def handle_asyncio_exception(_loop: asyncio.AbstractEventLoop, context: dict[str, Any]) -> None:
    """Event-loop exception handler: the exception type and frames only (SR-18).

    ``context["message"]`` and the task, future and handle reprs are never logged: asyncio
    puts the exception repr, message included, into them.
    """
    exc = context.get("exception")
    _log_runtime_error(
        "asyncio_exception",
        error_type=None if exc is None else type(exc).__name__,
        exc_info=exc,
    )


def configure_logging(level: str = "INFO", stream: TextIO | None = None) -> None:
    """Configure structlog and the stdlib root logger to emit JSON lines to ``stream``.

    Also replaces the interpreter's unraisable and thread exception hooks (the previous ones
    are not called) and captures warnings. Calling it again installs nothing twice.
    """
    numeric = logging.getLevelNamesMapping().get(level.upper())
    if numeric is None:
        raise ValueError(f"unknown log level: {level!r}")
    structlog.configure(
        processors=[
            structlog.contextvars.merge_contextvars,
            structlog.processors.add_log_level,
            structlog.processors.TimeStamper(fmt="iso", utc=True),
            render_exception,
            redact_sensitive,
            structlog.processors.JSONRenderer(),
        ],
        wrapper_class=structlog.make_filtering_bound_logger(numeric),
        logger_factory=structlog.PrintLoggerFactory(file=stream or sys.stdout),
        cache_logger_on_first_use=False,
    )
    _install_stdlib_handler(numeric, stream or sys.stdout)
    sys.unraisablehook = _log_unraisable
    threading.excepthook = _log_thread_exception
    logging.captureWarnings(True)


def get_logger(name: str | None = None) -> FilteringBoundLogger:
    """Return a lazy logger.

    The name is passed as an initial value, not via ``.bind()``: ``.bind()`` would resolve
    the logger immediately and freeze the configuration at import time, so a module-level
    logger would ignore a later ``configure_logging()`` (and skip redaction).
    """
    logger: FilteringBoundLogger = (
        structlog.get_logger(logger_name=name) if name else structlog.get_logger()
    )
    return logger
