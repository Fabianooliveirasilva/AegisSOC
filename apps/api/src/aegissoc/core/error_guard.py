"""Unhandled-error guard (SR-18, S1-T03-SEC-01).

Starlette's ``ServerErrorMiddleware`` sends the generic 500 and then re-raises the exception,
so the ASGI server logs the full traceback, message included. This pure ASGI middleware wraps
the whole Starlette stack and absorbs ``Exception`` after logging only the class name, the
path and the request id. If no response had started, it sends the generic problem+json 500
itself. ``BaseException`` (``CancelledError``, ``KeyboardInterrupt``, ``SystemExit``) is never
caught. Non-http scopes pass through untouched.
"""

from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from aegissoc.core.errors import problem_response
from aegissoc.core.logging import get_logger

_log = get_logger("aegissoc.error_guard")


class UnhandledErrorGuard:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        response_started = False

        async def tracking_send(message: Message) -> None:
            nonlocal response_started
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception as exc:
            # Class name only: the message may hold data that must not reach the log, and
            # no exc_info, so no traceback either.
            _log.error(
                "unhandled_exception_escaped",
                error_type=type(exc).__name__,
                path=scope.get("path"),
                request_id=scope.get("state", {}).get("request_id"),
                response_started=response_started,
            )
            if not response_started:
                response = problem_response(
                    Request(scope), status=500, detail="An internal error occurred."
                )
                await response(scope, receive, send)
