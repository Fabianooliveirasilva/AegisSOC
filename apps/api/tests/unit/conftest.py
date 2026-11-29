"""Unit-test fixtures shared by every test."""

import logging
import sys
import threading
import warnings
from collections.abc import Iterator

import pytest
import structlog

_UVICORN = ("uvicorn", "uvicorn.error", "uvicorn.access")


@pytest.fixture(autouse=True)
def _restore_logging_state() -> Iterator[None]:
    """configure_logging() changes global state: put it back after every test."""
    root = logging.getLogger()
    saved_handlers, saved_level = list(root.handlers), root.level
    saved_uvicorn = {
        name: (list(logging.getLogger(name).handlers), logging.getLogger(name).propagate)
        for name in _UVICORN
    }
    saved_config = structlog.get_config().copy()
    saved_unraisablehook = sys.unraisablehook
    saved_excepthook = threading.excepthook
    saved_showwarning = warnings.showwarning
    try:
        yield
    finally:
        root.handlers[:] = saved_handlers
        root.setLevel(saved_level)
        for name, (handlers, propagate) in saved_uvicorn.items():
            logger = logging.getLogger(name)
            logger.handlers[:] = handlers
            logger.propagate = propagate
        structlog.configure(**saved_config)
        sys.unraisablehook = saved_unraisablehook
        threading.excepthook = saved_excepthook
        logging.captureWarnings(False)
        warnings.showwarning = saved_showwarning
