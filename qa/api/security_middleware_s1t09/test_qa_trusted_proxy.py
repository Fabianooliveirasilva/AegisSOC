"""Adversarial tests of TrustedProxyMiddleware (SR-41, TC-SEC-21), driven at the ASGI level."""

import ipaddress
from typing import Any

import pytest
from aegissoc.core.trusted_proxy import MAX_FORWARDED_HOPS, TrustedProxyMiddleware
from conftest import Headers, call, nets

EDGE = "10.20.0.0/24"
PEER = "10.20.0.2"


class Probe:
    """Inner ASGI app that records the scope it is given."""

    def __init__(self) -> None:
        self.scope: dict[str, Any] = {}

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        self.scope = scope
        await send({"type": "http.response.start", "status": 204, "headers": []})
        await send({"type": "http.response.body", "body": b""})

    @property
    def client(self) -> str:
        return str(self.scope["client"][0])

    @property
    def names(self) -> set[bytes]:
        return {k for k, _ in self.scope["headers"]}


async def run(
    headers: Headers,
    *,
    peer: str | None = PEER,
    cidrs: str = EDGE,
    scope_extra: Any = None,
) -> Probe:
    probe = Probe()
    app = TrustedProxyMiddleware(probe, trusted=nets(cidrs))
    await call(
        app,
        headers=headers,
        client=(peer, 1111) if peer else None,
        scope_extra=scope_extra,
    )
    return probe


def xff(*values: str) -> Headers:
    return [(b"x-forwarded-for", v.encode("utf-8")) for v in values]


@pytest.mark.req("TC-SEC-21")
@pytest.mark.req("SR-41")
@pytest.mark.parametrize(
    "peer", ["203.0.113.9", "10.20.1.1", "10.19.255.255", "2001:db8::1", "::1"]
)
async def test_untrusted_peer_cannot_set_client_or_scheme(peer: str) -> None:
    p = await run(xff("198.51.100.7") + [(b"x-forwarded-proto", b"https")], peer=peer)
    assert p.client == peer
    assert p.scope["scheme"] == "http"


@pytest.mark.req("SR-41")
@pytest.mark.parametrize("cidrs", ["", "  ", "   \t "])
async def test_no_trusted_networks_means_no_trust_even_from_loopback(
    cidrs: str,
) -> None:
    p = await run(xff("198.51.100.7"), peer="127.0.0.1", cidrs=cidrs)
    assert p.client == "127.0.0.1"


@pytest.mark.req("SR-41")
async def test_raw_forwarding_headers_are_removed_for_every_peer() -> None:
    hdrs = [
        (b"x-forwarded-for", b"198.51.100.7"),
        (b"x-forwarded-proto", b"https"),
        (b"x-forwarded-host", b"evil.example"),
        (b"x-real-ip", b"198.51.100.7"),
        (b"forwarded", b"for=198.51.100.7"),
        (b"x-keep", b"1"),
    ]
    for peer in ("203.0.113.9", PEER):
        p = await run(hdrs, peer=peer)
        assert p.names == {b"x-keep"}


@pytest.mark.req("SR-41")
async def test_spoofed_leftmost_hop_is_never_used() -> None:
    # The client prepends junk and a fake address; the edge appends the real peer on the right.
    p = await run(xff("1.1.1.1, 2.2.2.2, 198.51.100.7"))
    assert p.client == "198.51.100.7"


@pytest.mark.req("SR-41")
async def test_walk_skips_trusted_hops_from_the_right() -> None:
    p = await run(xff("1.1.1.1, 198.51.100.7, 10.20.0.9, 10.20.0.10"))
    assert p.client == "198.51.100.7"


@pytest.mark.req("SR-41")
async def test_junk_on_the_left_of_the_chosen_hop_is_not_parsed() -> None:
    p = await run(xff("not-an-ip, \x00, 198.51.100.7"))
    assert p.client == "198.51.100.7"


@pytest.mark.req("SR-41")
@pytest.mark.parametrize(
    "value",
    [
        "198.51.100.7,",  # trailing empty element
        "198.51.100.7, ",
        "198.51.100.7, garbage",
        "198.51.100.7, fe80::1%eth0",  # zone id
        "198.51.100.7, 198.51.100.8:4000",  # port
        "198.51.100.7, [2001:db8::1]",  # bracketed
        "198.51.100.7, 0x7f.1",  # non-canonical form
        "198.51.100.7, 010.0.0.1",  # leading zero
        "198.51.100.7, 1.2.3",  # short
        "198.51.100.7, ١.٢.٣.٤",  # non-ASCII digits
        "198.51.100.7, 1.2.3.4\x00",  # NUL
        "198.51.100.7, 1.2.3.4/32",  # CIDR
        "",
        ",",
    ],
)
async def test_invalid_rightmost_element_keeps_the_peer(value: str) -> None:
    p = await run(xff(value))
    assert p.client == PEER


@pytest.mark.req("SR-41")
async def test_ipv6_zone_id_is_invalid_even_when_it_is_the_only_hop() -> None:
    p = await run(xff("fe80::1%eth0"))
    assert p.client == PEER
    p = await run(xff("fe80::1%25"))
    assert p.client == PEER


@pytest.mark.req("SR-41")
async def test_hop_limit_boundary() -> None:
    trusted = ", ".join(
        f"10.20.0.{i}" for i in range(1, MAX_FORWARDED_HOPS)
    )  # 31 trusted
    # 32 elements examined: client is the leftmost, an untrusted address -> accepted.
    p = await run(xff(f"198.51.100.7, {trusted}"))
    assert p.client == "198.51.100.7"
    # 33 elements: the client sits at element 33 -> never reached, the peer is kept.
    p = await run(xff(f"198.51.100.7, 10.20.0.99, {trusted}"))
    assert p.client == PEER


@pytest.mark.req("SR-41")
async def test_huge_header_does_not_hang_or_resolve() -> None:
    p = await run(xff(", ".join(["10.20.0.5"] * 50_000)))
    assert p.client == PEER  # 32 trusted hops then the cap


@pytest.mark.req("SR-41")
async def test_all_hops_trusted_uses_the_leftmost() -> None:
    p = await run(xff("10.20.0.7, 10.20.0.8"))
    assert p.client == "10.20.0.7"


@pytest.mark.req("SR-41")
async def test_multiple_header_lines_are_joined_in_order() -> None:
    p = await run(xff("1.1.1.1", "198.51.100.7"))
    assert p.client == "198.51.100.7"
    # A second line that the client adds AFTER the edge's line would be to the right; the walk
    # then examines it first. With an invalid second line the peer is kept (fail closed).
    p = await run(xff("198.51.100.7", "garbage"))
    assert p.client == PEER


@pytest.mark.req("SR-41")
async def test_ipv4_mapped_peer_and_hops_are_normalised() -> None:
    p = await run(xff("198.51.100.7"), peer="::ffff:10.20.0.2")
    assert p.client == "198.51.100.7"
    p = await run(xff("::ffff:198.51.100.7"))
    assert p.client == "198.51.100.7"
    # A mapped form of a trusted address is still trusted (skipped), not accepted as client.
    p = await run(xff("198.51.100.7, ::ffff:10.20.0.9"))
    assert p.client == "198.51.100.7"


@pytest.mark.req("SR-41")
async def test_ipv6_trusted_network() -> None:
    p = await run(xff("2001:db8:ffff::5"), peer="fd00:1::2", cidrs="fd00:1::/64")
    assert p.client == "2001:db8:ffff::5"
    p = await run(xff("2001:db8:ffff::5"), peer="fd00:2::2", cidrs="fd00:1::/64")
    assert p.client == "fd00:2::2"
    # IPv4 header from an IPv6 trusted peer works, an IPv4 network never matches IPv6 peers.
    p = await run(xff("198.51.100.7"), peer="::1", cidrs="127.0.0.0/8")
    assert p.client == "::1"


@pytest.mark.req("SR-41")
@pytest.mark.parametrize(
    "peer", [None, "", "unix", "not-an-ip", "10.20.0.2%eth0", "10.20.0.256"]
)
async def test_missing_or_non_ip_peer_is_never_trusted(peer: str | None) -> None:
    probe = Probe()
    app = TrustedProxyMiddleware(probe, trusted=nets(EDGE))
    await call(
        app, headers=xff("198.51.100.7"), client=(peer, 1) if peer is not None else None
    )
    got = probe.scope.get("client")
    assert got is None or got[0] == peer


@pytest.mark.req("SR-41")
@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (b"https", "https"),
        (b"HTTPS", "https"),
        (b" http ", "http"),
        (b"https, http", "http"),
        (b"ftp", "http"),
        (b"", "http"),
        (b"javascript", "http"),
        (b"https\x00", "http"),
    ],
)
async def test_forwarded_proto_single_valid_value_only(
    value: bytes, expected: str
) -> None:
    p = await run([(b"x-forwarded-proto", value)])
    assert p.scope["scheme"] == expected


@pytest.mark.req("SR-41")
async def test_forwarded_proto_twice_is_ignored_and_websocket_maps_to_wss() -> None:
    p = await run([(b"x-forwarded-proto", b"https"), (b"x-forwarded-proto", b"https")])
    assert p.scope["scheme"] == "http"
    probe = Probe()
    app = TrustedProxyMiddleware(probe, trusted=nets(EDGE))
    sent: list[Any] = []

    async def send(m: Any) -> None:
        sent.append(m)

    async def receive() -> Any:
        return {"type": "websocket.disconnect"}

    await app(
        {
            "type": "websocket",
            "scheme": "ws",
            "headers": [
                (b"x-forwarded-proto", b"https"),
                (b"x-forwarded-for", b"198.51.100.7"),
            ],
            "client": (PEER, 1),
        },
        receive,
        send,
    )
    assert probe.scope["scheme"] == "wss"
    assert probe.client == "198.51.100.7"


@pytest.mark.req("SR-41")
async def test_lifespan_scope_passes_through_untouched() -> None:
    probe = Probe()
    app = TrustedProxyMiddleware(probe, trusted=nets(EDGE))
    scope = {"type": "lifespan", "headers": [(b"x-forwarded-for", b"1.1.1.1")]}

    async def noop(*_a: Any) -> None:
        return None

    class Inner:
        seen: Any = None

        async def __call__(self, s: Any, r: Any, snd: Any) -> None:
            self.seen = s

    inner = Inner()
    await TrustedProxyMiddleware(inner, trusted=nets(EDGE))(scope, noop, noop)  # type: ignore[arg-type]
    assert inner.seen is scope
    del app


@pytest.mark.req("SR-41")
async def test_caller_scope_headers_are_not_mutated_but_client_is_when_trusted() -> (
    None
):
    probe = Probe()
    app = TrustedProxyMiddleware(probe, trusted=nets(EDGE))
    original = xff("198.51.100.7")
    caller: dict[str, Any] = {}
    await call(app, headers=original, client=(PEER, 9), scope_extra=None)
    # Re-run capturing the caller's scope object itself.
    scope: dict[str, Any] = {
        "type": "http",
        "scheme": "http",
        "headers": list(original),
        "client": (PEER, 9),
    }

    async def receive() -> Any:
        return {"type": "http.disconnect"}

    async def send(_m: Any) -> None:
        return None

    await app(scope, receive, send)
    caller = scope
    assert caller["headers"] == original  # headers on the server's scope are intact
    assert caller["client"] == ("198.51.100.7", 0)
    assert b"x-forwarded-for" not in probe.names


@pytest.mark.req("SR-41")
async def test_untrusted_peer_leaves_the_callers_scope_alone() -> None:
    probe = Probe()
    app = TrustedProxyMiddleware(probe, trusted=nets(EDGE))
    scope: dict[str, Any] = {
        "type": "http",
        "scheme": "http",
        "headers": xff("198.51.100.7"),
        "client": ("203.0.113.9", 9),
    }

    async def receive() -> Any:
        return {"type": "http.disconnect"}

    async def send(_m: Any) -> None:
        return None

    await app(scope, receive, send)
    assert scope["client"] == ("203.0.113.9", 9)
    assert scope["scheme"] == "http"


@pytest.mark.req("SR-41")
async def test_resolved_client_is_a_canonical_ip_string() -> None:
    p = await run(xff("2001:0db8:0000:0000:0000:0000:0000:0005"))
    assert p.client == "2001:db8::5"
    ipaddress.ip_address(p.client)


@pytest.mark.req("SR-41")
async def test_log_never_contains_header_text(
    capsys: pytest.CaptureFixture[str],
) -> None:
    from aegissoc.core.logging import configure_logging

    configure_logging("DEBUG")
    await run(xff("SYNTHMARK-evil-header"))
    await run(xff(", ".join(["10.20.0.5"] * 40)))
    out = capsys.readouterr().out
    assert "proxy_header_ignored" in out
    assert "SYNTHMARK" not in out


@pytest.mark.req("SR-41")
async def test_scheme_is_independent_of_the_walk_QA_S1T09_002() -> None:
    """QA-S1T09-002 (S4, characterisation): a trusted peer's single valid X-Forwarded-Proto sets
    the scheme even when X-Forwarded-For is invalid (peer kept). The plan (Task 2, rule 3) says
    so; the orchestrator's wording "client/scheme only with a valid walk" says otherwise.
    """
    p = await run(xff("garbage") + [(b"x-forwarded-proto", b"https")])
    assert p.client == PEER
    assert p.scope["scheme"] == "https"
