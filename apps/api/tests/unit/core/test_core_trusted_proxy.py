"""core.trusted_proxy: forwarded-header trust, normalisation and stripping (SR-41, TC-SEC-21)."""

import ipaddress
from typing import Any

import pytest
from structlog.testing import capture_logs

from aegissoc.core.trusted_proxy import (
    MAX_FORWARDED_HOPS,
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


@pytest.mark.req("SR-41")
@pytest.mark.req("TC-SEC-21")
@pytest.mark.parametrize(
    "value",
    [
        "SYNTHMARK-garbage",
        "1.2.3.4:5678",
        "[::1]",
        "1.2.3.4,,5.6.7.8",
        ",".join(f"198.51.100.{i}" for i in range(MAX_FORWARDED_HOPS + 1)),
    ],
)
async def test_malformed_forwarded_for_keeps_peer(value: str) -> None:
    with capture_logs() as logs:
        seen = await _run("172.20.0.3", [("x-forwarded-for", value)])
    assert seen["client"] == ("172.20.0.3", ORIG_PORT)
    ignored = [e for e in logs if e["event"] == "proxy_header_ignored"]
    assert len(ignored) == 1
    assert not any(value in str(v) for v in ignored[0].values())
    assert "SYNTHMARK" not in str(ignored[0])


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
