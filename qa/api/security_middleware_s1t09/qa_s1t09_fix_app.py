"""uvicorn --factory targets for the S1-T09 fix-round QA tests. Synthetic markers only.

``served``: ``create_served_app`` (logging configured). ``bare``: ``create_app()``, so
``configure_logging`` never runs. ``QA_LIFESPAN_FAIL=<phase>:<kind>`` makes the product lifespan
raise at ``resources.start`` (startup) or ``resources.aclose`` (shutdown).
"""

import asyncio
import gc
import os
import threading
import warnings

from aegissoc.main import create_app, create_served_app
from aegissoc.observability.health import ReadinessResources
from fastapi import FastAPI

# Built at run time so that no traceback source line contains the marker.
_M = "".join(["SYNTH", "MARK"])  # noqa: FLY002


class QaCustomBaseError(BaseException):
    pass


def _failure(kind: str) -> BaseException:
    cause = KeyError(f"{_M}-cause")
    if kind == "chain":
        exc: BaseException = RuntimeError(f"{_M}-startup postgres://u:{_M}-pw@h/db")
        exc.__cause__ = cause
    elif kind == "context":
        exc = RuntimeError(f"{_M}-outer")
        exc.__context__ = cause
    elif kind == "notes":
        exc = ValueError(f"{_M}-msg")
        exc.add_note(f"{_M}-note")
    elif kind == "group":
        exc = ExceptionGroup(f"{_M}-group", [ValueError(f"{_M}-inner"), cause])
    elif kind == "base":
        exc = QaCustomBaseError(f"{_M}-base")
    else:
        exc = asyncio.CancelledError(f"{_M}-cancel")
    return exc


def _inject() -> None:
    spec = os.environ.get("QA_LIFESPAN_FAIL", "")
    if not spec:
        return
    phase, kind = spec.split(":")
    if phase == "startup":

        def start(_self: ReadinessResources) -> None:
            raise _failure(kind)

        ReadinessResources.start = start  # type: ignore[method-assign]
    else:

        async def aclose(_self: ReadinessResources) -> None:
            raise _failure(kind)

        ReadinessResources.aclose = aclose  # type: ignore[method-assign]


class _BadFinaliser:
    def __del__(self) -> None:
        raise RuntimeError(f"{_M}-finaliser")


async def _fail(what: str) -> None:
    raise ValueError(f"{_M}-{what}")


def _raise(what: str) -> None:
    raise ValueError(f"{_M}-{what}")


def _routes(app: FastAPI) -> None:
    @app.get("/__qa/channels")
    async def channels() -> dict[str, bool]:
        loop = asyncio.get_running_loop()
        # 1. a task whose exception is never retrieved (QA-S1T09-003)
        task = loop.create_task(_fail("orphan-task"))
        await asyncio.sleep(0.05)
        del task
        # 2. a future that nobody awaits
        fut: asyncio.Future[None] = loop.create_future()
        fut.set_exception(KeyError(f"{_M}-orphan-future"))
        del fut
        # 3. a raising loop callback
        loop.call_soon(_raise, "call-soon")
        # 4. an unraisable exception
        _BadFinaliser()
        # 5. a thread that dies
        thread = threading.Thread(target=_raise, args=("thread",), name="qa-thread")
        thread.start()
        thread.join()
        gc.collect()
        await asyncio.sleep(0.05)
        return {"ok": True}

    @app.get("/__qa/warn")
    async def warn() -> dict[str, bool]:
        warnings.warn("qa visible warning text", UserWarning, stacklevel=1)
        return {"ok": True}


def served() -> FastAPI:
    _inject()
    app = create_served_app()
    _routes(app)
    return app


def bare() -> FastAPI:
    _inject()
    return create_app()
