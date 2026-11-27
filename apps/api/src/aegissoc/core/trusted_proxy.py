"""Trusted proxy middleware (SR-41, TC-SEC-21).

Forwarding headers are honoured only when the TCP peer is inside a configured trusted
network. For a trusted peer the client address is the rightmost ``X-Forwarded-For`` hop
that is not itself trusted (a spoofed leftmost hop is never believed) and the scheme comes
from a single ``X-Forwarded-Proto`` line. A malformed or oversized ``X-Forwarded-For`` is
ignored as a whole and logged without its value. The raw forwarding headers are removed
for every peer so no handler can read them.

Pure ASGI on purpose, like ``core.request_id``. The caller's scope is never mutated.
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
        return _normalise(ipaddress.ip_address(text))
    except ValueError:
        return None


class TrustedProxyMiddleware:
    def __init__(self, app: ASGIApp, trusted: Sequence[ProxyNetwork]) -> None:
        self.app = app
        self.trusted = tuple(trusted)

    def _is_trusted(self, addr: _IP) -> bool:
        # ``in`` across IP versions is False, never an error, for ip_network containers.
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
                    new_scope["client"] = (str(resolved), 0)
            scheme = self._scheme(forwarded_proto, websocket=scope["type"] == "websocket")
            if scheme is not None:
                new_scope["scheme"] = scheme

        await self.app(new_scope, receive, send)

    def _resolve_client(self, lines: list[bytes]) -> _IP | None:
        joined = b",".join(lines).decode("latin-1")
        parts = [p.strip() for p in joined.split(",")]
        if len(parts) > MAX_FORWARDED_HOPS:
            _log.warning("proxy_header_ignored", reason="too_many_hops", hops=len(parts))
            return None
        hops: list[_IP] = []
        for part in parts:
            hop = _parse_ip(part) if part else None
            if hop is None:
                _log.warning("proxy_header_ignored", reason="invalid_entry", hops=len(parts))
                return None
            hops.append(hop)
        for hop in reversed(hops):
            if not self._is_trusted(hop):
                return hop
        return hops[0]

    @staticmethod
    def _scheme(lines: list[bytes], *, websocket: bool) -> str | None:
        if len(lines) != 1:
            return None
        value = lines[0].decode("latin-1").strip().lower()
        if value not in ("http", "https"):
            return None
        return ("wss" if value == "https" else "ws") if websocket else value
