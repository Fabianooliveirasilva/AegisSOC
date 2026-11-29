"""Trusted proxy middleware (SR-41, TC-SEC-21).

Forwarding headers are honoured only when the TCP peer is inside a configured trusted
network. For a trusted peer the joined ``X-Forwarded-For`` elements are walked from the
right: trusted valid hops are skipped and the first untrusted valid hop is the client. The
walk stops at the first invalid element (empty, not a bare IP, or an IPv6 zone id) and at
``MAX_FORWARDED_HOPS`` elements; if no untrusted hop was found by then the peer is kept and
``proxy_header_ignored`` is logged with a fixed reason and the hop count, never header text.
If every element is valid and trusted the leftmost is the client. Elements left of the
chosen hop are never parsed or used, so a client cannot discard the edge's appended hop by
sending junk. ``X-Forwarded-Proto`` is honoured only as a single http/https line. The raw
forwarding headers are removed for every peer so no handler can read them.

Pure ASGI on purpose, like ``core.request_id``. When (and only when) a rewrite happens,
``client`` and ``scheme`` are also set on the caller's own scope, as uvicorn's
``ProxyHeadersMiddleware`` does, so uvicorn's access line shows the resolved client. Headers
on the caller's scope are never changed: the app below gets a copy with the forwarding
headers removed.
"""

import ipaddress
from collections.abc import Sequence

from starlette.types import ASGIApp, Receive, Scope, Send

from aegissoc.core.config import ProxyNetwork
from aegissoc.core.logging import get_logger

MAX_FORWARDED_HOPS = 32
STRIPPED_HEADERS = frozenset(
    {
        b"forwarded",
        b"x-forwarded-for",
        b"x-forwarded-proto",
        b"x-forwarded-host",
        b"x-real-ip",
    }
)

type _IP = ipaddress.IPv4Address | ipaddress.IPv6Address

_log = get_logger(__name__)


def _normalise(addr: _IP) -> _IP:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _parse_ip(text: str) -> _IP | None:
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        return None
    # A zone id ("%...") is attacker-controlled free text that str() would carry on.
    if isinstance(addr, ipaddress.IPv6Address) and addr.scope_id is not None:
        return None
    return _normalise(addr)


class TrustedProxyMiddleware:
    def __init__(self, app: ASGIApp, trusted: Sequence[ProxyNetwork]) -> None:
        self.app = app
        self.trusted = tuple(trusted)

    def _is_trusted(self, addr: _IP) -> bool:
        # The version filter is for clarity: ``in`` across IP versions is False, not an error.
        return any(addr in net for net in self.trusted if net.version == addr.version)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] not in ("http", "websocket"):
            await self.app(scope, receive, send)
            return

        headers: list[tuple[bytes, bytes]] = list(scope.get("headers", []))
        forwarded_for = [v for k, v in headers if k == b"x-forwarded-for"]
        forwarded_proto = [v for k, v in headers if k == b"x-forwarded-proto"]
        new_scope: Scope = {
            **scope,
            "headers": [(k, v) for k, v in headers if k not in STRIPPED_HEADERS],
        }

        client = scope.get("client")
        peer = _parse_ip(client[0]) if client else None
        if peer is not None and self._is_trusted(peer):
            if forwarded_for:
                resolved = self._resolve_client(forwarded_for)
                if resolved is not None:
                    scope["client"] = new_scope["client"] = (str(resolved), 0)
            scheme = self._scheme(forwarded_proto, websocket=scope["type"] == "websocket")
            if scheme is not None:
                scope["scheme"] = new_scope["scheme"] = scheme

        await self.app(new_scope, receive, send)

    def _resolve_client(self, lines: list[bytes]) -> _IP | None:
        joined = b",".join(lines).decode("latin-1")
        parts = [p.strip() for p in joined.split(",")]
        hop: _IP | None = None
        for examined, part in enumerate(reversed(parts)):
            if examined == MAX_FORWARDED_HOPS:
                _log.warning("proxy_header_ignored", reason="too_many_hops", hops=len(parts))
                return None
            hop = _parse_ip(part) if part else None
            if hop is None:
                _log.warning("proxy_header_ignored", reason="invalid_entry", hops=len(parts))
                return None
            if not self._is_trusted(hop):
                return hop
        return hop  # every element trusted: the leftmost

    @staticmethod
    def _scheme(lines: list[bytes], *, websocket: bool) -> str | None:
        if len(lines) != 1:
            return None
        value = lines[0].decode("latin-1").strip().lower()
        if value not in ("http", "https"):
            return None
        return ("wss" if value == "https" else "ws") if websocket else value
