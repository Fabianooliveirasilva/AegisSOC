"""Sprint 1 S1-T03 request-id rules, observed through the wired app (AC-PLAT-10)."""

import httpx
import pytest
from aegissoc.main import create_app
from conftest import LIVE, READY, boom, checks, client_for, is_uuid7, raw_get

VALID = [
    "abcdefgh",
    "A" * 64,
    "a1-b2-c3-d4",
    "12345678",
    "--------",
    "0190b9a6-5c3e-7a2b-8f10-0123456789ab",
]
INVALID = [
    "short",  # 5
    "abcdefg",  # 7
    "A" * 65,
    "abc_defgh",
    "abc defgh",
    "abcdefgh\n",
    "abcdefgh ",
    " abcdefgh",
    "abcdéfgh",
    "abc.defgh",
    "abc/defgh",
    "abcdefgh,abcdefgh",
    "",
]


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("path", [LIVE, READY])
@pytest.mark.parametrize("rid", VALID)
async def test_valid_client_id_is_echoed(
    client: httpx.AsyncClient, path: str, rid: str
) -> None:
    r = await client.get(path, headers={"X-Request-ID": rid})
    assert r.headers["x-request-id"] == rid


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("rid", INVALID)
async def test_invalid_client_id_is_replaced_by_uuid7_and_never_echoed(
    client: httpx.AsyncClient, rid: str
) -> None:
    # Raw ASGI call: httpx refuses some of these values, a real client or proxy may not.
    headers = await raw_get(
        create_app(health_checks=checks()), LIVE, rid.encode("utf-8")
    )
    got = [v.decode() for v in headers[b"x-request-id"]]
    assert len(got) == 1
    assert got[0] != rid
    assert is_uuid7(got[0]), got[0]


@pytest.mark.req("AC-PLAT-10")
async def test_missing_id_is_generated_uuid7_and_unique(
    client: httpx.AsyncClient,
) -> None:
    ids = {(await client.get(LIVE)).headers["x-request-id"] for _ in range(25)}
    assert len(ids) == 25
    assert all(is_uuid7(i) for i in ids)


@pytest.mark.req("AC-PLAT-10")
async def test_503_body_id_equals_header_for_generated_and_supplied() -> None:
    async with client_for(create_app(health_checks=checks(boom, boom))) as c:
        a = await c.get(READY)
        b = await c.get(READY, headers={"X-Request-ID": "supplied-id-0001"})
    assert a.json()["request_id"] == a.headers["x-request-id"]
    assert is_uuid7(a.headers["x-request-id"])
    assert b.json()["request_id"] == b.headers["x-request-id"] == "supplied-id-0001"


@pytest.mark.req("AC-PLAT-10")
async def test_header_name_is_case_insensitive_and_only_one_header_in_response(
    client,
) -> None:  # type: ignore[no-untyped-def]
    r = await client.get(LIVE, headers={"x-request-id": "lower-case-id-1"})
    assert r.headers.get_list("x-request-id") == ["lower-case-id-1"]


@pytest.mark.req("AC-PLAT-10")
async def test_two_request_id_headers_yield_one_valid_response_header(client) -> None:  # type: ignore[no-untyped-def]
    r = await client.get(
        LIVE,
        headers=[
            ("X-Request-ID", "first-id-00001"),
            ("X-Request-ID", "second-id-0002"),
        ],
    )
    values = r.headers.get_list("x-request-id")
    assert len(values) == 1
    assert values[0] in ("first-id-00001", "second-id-0002") or is_uuid7(values[0])


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize(
    "rid",
    ["abcdefgh\r\nSet-Cookie: x=1", "<script>alert(1)</script>", "../../etc/passwd1"],
)
async def test_unprintable_and_injection_ids_are_not_reflected(rid: str) -> None:
    headers = await raw_get(create_app(health_checks=checks()), LIVE, rid.encode())
    assert b"set-cookie" not in headers
    value = headers[b"x-request-id"][0].decode()
    assert is_uuid7(value)
