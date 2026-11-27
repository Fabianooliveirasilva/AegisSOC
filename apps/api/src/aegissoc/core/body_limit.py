"""Request body size limit (SR-22, TC-SEC-22).

Requests whose ``Content-Length`` is over the limit are refused with a 413 problem
document before the application runs. Without a usable ``Content-Length`` (chunked
bodies, or an unparseable or negative value) the bytes handed to the application are
counted and ``PayloadTooLarge`` is raised from ``receive`` once the total passes the
limit; the body is not read any further. ``PayloadTooLarge`` is an ``HTTPException``, so
FastAPI's body parsing re-raises it instead of answering 400 and the installed handler
renders the 413 problem. If it escapes routing, this middleware renders it itself, as
long as the response has not started.

Must sit inside ``RequestIdMiddleware`` (the problem document needs
``scope["state"]["request_id"]``). Pure ASGI, http scopes only.
"""

from starlette.exceptions import HTTPException
from starlette.requests import Request
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from aegissoc.core.errors import problem_response

DEFAULT_MAX_BODY_BYTES = 1_048_576


class PayloadTooLarge(HTTPException):
    def __init__(self, limit: int) -> None:
        super().__init__(
            status_code=413,
            detail=f"The request body exceeds the limit of {limit} bytes.",
        )


def _declared_length(scope: Scope) -> int | None:
    """The ``Content-Length`` value, or None if absent, unparseable or negative."""
    for name, raw in scope.get("headers", []):
        if name == b"content-length":
            try:
                value = int(raw.decode("latin-1").strip())
            except ValueError:
                return None
            return value if value >= 0 else None
    return None


class BodySizeLimitMiddleware:
    def __init__(self, app: ASGIApp, max_body_bytes: int = DEFAULT_MAX_BODY_BYTES) -> None:
        if isinstance(max_body_bytes, bool) or max_body_bytes < 0:
            raise ValueError("max_body_bytes must be a non-negative integer")
        self.app = app
        self.max_body_bytes = max_body_bytes

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        limit = self.max_body_bytes
        declared = _declared_length(scope)
        if declared is not None and declared > limit:
            await self._refuse(scope, receive, send, limit)
            return

        total = 0
        started = False

        async def limited_receive() -> Message:
            nonlocal total
            message = await receive()
            if message["type"] == "http.request":
                total += len(message.get("body", b""))
                if total > limit:
                    raise PayloadTooLarge(limit)
            return message

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, limited_receive, tracking_send)
        except PayloadTooLarge:
            if started:
                raise
            await self._refuse(scope, receive, send, limit)

    @staticmethod
    async def _refuse(scope: Scope, receive: Receive, send: Send, limit: int) -> None:
        response = problem_response(
            Request(scope),
            status=413,
            detail=PayloadTooLarge(limit).detail,
        )
        await response(scope, receive, send)
