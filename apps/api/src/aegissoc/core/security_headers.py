"""API security headers set by the app itself (SR-20, AC-PLAT-11).

Every HTTP response carries ``Cache-Control: no-store`` and
``X-Content-Type-Options: nosniff``. Any value a handler set for either header is
replaced, never duplicated. Mounted as the outermost layer so that even the generic 500
produced by Starlette's ``ServerErrorMiddleware`` carries them.

Pure ASGI, like ``core.request_id``. Only ``http`` scopes are touched.
"""

from starlette.types import ASGIApp, Message, Receive, Scope, Send

API_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"cache-control", b"no-store"),
    (b"x-content-type-options", b"nosniff"),
)
_OWNED_NAMES = frozenset(name for name, _ in API_SECURITY_HEADERS)


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = [
                    (k, v) for k, v in message.get("headers", []) if k.lower() not in _OWNED_NAMES
                ]
                headers.extend(API_SECURITY_HEADERS)
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)
