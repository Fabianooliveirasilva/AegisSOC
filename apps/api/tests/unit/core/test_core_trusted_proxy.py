"""core.trusted_proxy: forwarded-header trust, normalisation and stripping (SR-41, TC-SEC-21)."""

import ipaddress
from typing import Any

import pytest
from structlog.testing import capture_logs

from aegissoc.core.trusted_proxy import (
    STRIPPED_HEADERS,
    TrustedProxyMiddleware,
)

TRUSTED = [ipaddress.ip_network("172.20.0.0/16")]
ORIG_PORT = 4321


async def _run(
    peer: str | None,
    headers: list[tuple[str, str]],
    scope_type: str = "http",
) -> dict[str, Any]:
    seen: dict[str, Any] = {}

    async def app(scope: Any, receive: Any, send: Any) -> None:
        seen.update(scope)

    scope: dict[str, Any] = {
        "type": scope_type,
        "scheme": "ws" if scope_type == "websocket" else "http",
        "client": (peer, ORIG_PORT) if peer is not None else None,
        "headers": [(k.encode(), v.encode()) for k, v in headers],
    }
    await TrustedProxyMiddleware(app, TRUSTED)(scope, None, None)  # type: ignore[arg-type]
    return seen


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_untrusted_peer_ignores_forwarded_for_and_proto() -> None:
    seen = await _run(
        "203.0.113.9",
        [("x-forwarded-for", "198.51.100.7"), ("x-forwarded-proto", "https")],
    )
    assert seen["client"] == ("203.0.113.9", ORIG_PORT)
    assert seen["scheme"] == "http"


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_trusted_peer_uses_rightmost_untrusted_hop() -> None:
    seen = await _run("172.20.0.3", [("x-forwarded-for", "198.51.100.7, 172.20.0.9")])
    assert seen["client"] == ("198.51.100.7", 0)


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_spoofed_leftmost_hop_is_not_believed() -> None:
    seen = await _run("172.20.0.3", [("x-forwarded-for", "10.9.9.9, 198.51.100.7")])
    assert seen["client"][0] == "198.51.100.7"


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_repeated_forwarded_for_lines_are_joined_in_order() -> None:
    seen = await _run(
        "172.20.0.3",
        [("x-forwarded-for", "198.51.100.1"), ("x-forwarded-for", "198.51.100.7")],
    )
    assert seen["client"][0] == "198.51.100.7"


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_all_hops_trusted_uses_leftmost() -> None:
    seen = await _run("172.20.0.3", [("x-forwarded-for", "172.20.0.8, 172.20.0.9")])
    assert seen["client"][0] == "172.20.0.8"


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_trusted_peer_sets_scheme_from_single_proto() -> None:
    seen = await _run("172.20.0.3", [("x-forwarded-proto", "HTTPS ")])
    assert seen["scheme"] == "https"
    seen_ws = await _run("172.20.0.3", [("x-forwarded-proto", "https")], "websocket")
    assert seen_ws["scheme"] == "wss"


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
@pytest.mark.parametrize(
    "lines",
    [
        ["https, http"],
        ["https", "https"],
        ["ftp"],
        [""],
    ],
)
async def test_invalid_proto_leaves_scheme_unchanged(lines: list[str]) -> None:
    seen = await _run("172.20.0.3", [("x-forwarded-proto", v) for v in lines])
    assert seen["scheme"] == "http"


_TRUSTED_HOPS_33 = ",".join(f"172.20.1.{i}" for i in range(33))
_UNTRUSTED_HOPS_33 = ",".join(f"198.51.100.{i}" for i in range(33))
_PEER = ("172.20.0.3", ORIG_PORT)


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
@pytest.mark.parametrize(
    ("value", "expected", "reason"),
    [
        ("x", _PEER, "invalid_entry"),
        ("1.2.3.4,,5.6.7.8", ("5.6.7.8", 0), None),
        ("garbage, 198.51.100.7", ("198.51.100.7", 0), None),
        ("198.51.100.7, garbage", _PEER, "invalid_entry"),
        ("198.51.100.7, 1.2.3.4:5678", _PEER, "invalid_entry"),
        ("198.51.100.7, [::1]", _PEER, "invalid_entry"),
        ("198.51.100.7, ", _PEER, "invalid_entry"),
        (_UNTRUSTED_HOPS_33, ("198.51.100.32", 0), None),
        (_TRUSTED_HOPS_33, _PEER, "too_many_hops"),
    ],
)
async def test_forwarded_for_walk_stops_at_first_invalid_hop(
    value: str, expected: tuple[str, int], reason: str | None
) -> None:
    with capture_logs() as logs:
        seen = await _run("172.20.0.3", [("x-forwarded-for", value)])
    assert seen["client"] == expected
    ignored = [e for e in logs if e["event"] == "proxy_header_ignored"]
    if reason is None:
        assert ignored == []
    else:
        assert len(ignored) == 1
        # Strict: only fixed keys, so no header text can leak into the log entry.
        assert set(ignored[0]) == {"event", "log_level", "logger_name", "reason", "hops"}
        assert ignored[0]["reason"] == reason


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_ipv6_zone_id_hop_is_invalid() -> None:
    seen = await _run("172.20.0.3", [("x-forwarded-for", '198.51.100.7, ::1%a b;"x')])
    assert seen["client"] == _PEER
    seen = await _run("172.20.0.3", [("x-forwarded-for", '::1%a b;"x, 172.20.0.9')])
    assert seen["client"] == _PEER


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_ipv6_zone_id_peer_is_untrusted() -> None:
    mw_trusted = [ipaddress.ip_network("fe80::/10")]
    seen: dict[str, Any] = {}

    async def app(scope: Any, receive: Any, send: Any) -> None:
        seen.update(scope)

    scope: dict[str, Any] = {
        "type": "http",
        "scheme": "http",
        "client": ("fe80::1%eth0", ORIG_PORT),
        "headers": [(b"x-forwarded-for", b"198.51.100.7")],
    }
    await TrustedProxyMiddleware(app, mw_trusted)(scope, None, None)  # type: ignore[arg-type]
    assert seen["client"] == ("fe80::1%eth0", ORIG_PORT)


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
def test_stripped_headers_literal() -> None:
    expected = frozenset(
        {b"forwarded", b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host", b"x-real-ip"}
    )
    assert expected == STRIPPED_HEADERS


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_ipv4_mapped_peer_and_hops_are_normalised() -> None:
    seen = await _run("::ffff:172.20.0.3", [("x-forwarded-for", "::ffff:198.51.100.7")])
    assert seen["client"] == ("198.51.100.7", 0)


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
@pytest.mark.parametrize("peer", ["172.20.0.3", "203.0.113.9"])
async def test_forwarding_headers_are_stripped_for_every_peer(peer: str) -> None:
    forwarding = [(h.decode(), "198.51.100.7") for h in sorted(STRIPPED_HEADERS)]
    headers = [
        ("host", "example.test"),
        *forwarding,
        ("accept", "*/*"),
        ("x-request-id", "abcdefgh"),
    ]
    seen = await _run(peer, headers)
    assert seen["headers"] == [
        (b"host", b"example.test"),
        (b"accept", b"*/*"),
        (b"x-request-id", b"abcdefgh"),
    ]


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_no_client_and_lifespan_scope_pass_through() -> None:
    seen = await _run(None, [("x-forwarded-for", "198.51.100.7")])
    assert seen["client"] is None
    lifespan: dict[str, Any] = {"type": "lifespan"}
    got: dict[str, Any] = {}

    async def app(scope: Any, receive: Any, send: Any) -> None:
        got["scope"] = scope

    await TrustedProxyMiddleware(app, TRUSTED)(lifespan, None, None)  # type: ignore[arg-type]
    assert got["scope"] is lifespan


async def _run_caller_scope(
    peer: str, headers: list[tuple[str, str]], scope_type: str = "http"
) -> tuple[dict[str, Any], dict[str, Any], list[tuple[bytes, bytes]]]:
    """Return (caller scope after the call, scope seen downstream, original headers)."""
    seen: dict[str, Any] = {}

    async def app(scope: Any, receive: Any, send: Any) -> None:
        seen.update(scope)

    original = [(k.encode(), v.encode()) for k, v in headers]
    scope: dict[str, Any] = {
        "type": scope_type,
        "scheme": "ws" if scope_type == "websocket" else "http",
        "client": (peer, ORIG_PORT),
        "headers": list(original),
    }
    await TrustedProxyMiddleware(app, TRUSTED)(scope, None, None)  # type: ignore[arg-type]
    return scope, seen, original


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_trusted_peer_rewrites_client_and_scheme_on_the_callers_scope() -> None:
    # uvicorn logs its access line from its own scope, so the resolved client must land there.
    caller, seen, original = await _run_caller_scope(
        "172.20.0.3", [("x-forwarded-for", "198.51.100.7"), ("x-forwarded-proto", "https")]
    )
    assert caller["client"] == ("198.51.100.7", 0)
    assert caller["scheme"] == "https"
    assert seen["client"] == ("198.51.100.7", 0)
    assert caller["headers"] == original  # headers on the caller's scope are never changed
    assert seen["headers"] == []


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_websocket_trusted_peer_rewrites_callers_scheme() -> None:
    caller, _, _ = await _run_caller_scope(
        "172.20.0.3", [("x-forwarded-proto", "https")], "websocket"
    )
    assert caller["scheme"] == "wss"


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_untrusted_peer_leaves_the_callers_scope_unchanged() -> None:
    caller, _, original = await _run_caller_scope(
        "203.0.113.9", [("x-forwarded-for", "198.51.100.7"), ("x-forwarded-proto", "https")]
    )
    assert caller["client"] == ("203.0.113.9", ORIG_PORT)
    assert caller["scheme"] == "http"
    assert caller["headers"] == original


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
async def test_trusted_peer_without_usable_headers_leaves_the_callers_scope_unchanged() -> None:
    caller, _, original = await _run_caller_scope("172.20.0.3", [("x-forwarded-for", "garbage")])
    assert caller["client"] == ("172.20.0.3", ORIG_PORT)
    assert caller["scheme"] == "http"
    assert caller["headers"] == original
