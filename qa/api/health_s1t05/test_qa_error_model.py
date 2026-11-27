"""AC-PLAT-10 / TC-PLAT-08 on routes other than health, now that handlers are wired."""

import json

import httpx
import pytest
from aegissoc.core.errors import Conflict, DomainError, NotFound, problem_response
from aegissoc.main import create_app
from conftest import LEAK_NEEDLES, LIVE, checks, client_for, is_uuid7, wire_text
from fastapi import HTTPException
from pydantic import BaseModel
from starlette.requests import Request


class Body(BaseModel):
    n: int


def _app():  # type: ignore[no-untyped-def]
    app = create_app(health_checks=checks())

    @app.get("/qa/boom")
    async def boom() -> None:
        raise RuntimeError("secret=hunter2 host=10.9.8.7 /run/secrets/pw Traceback")

    @app.get("/qa/http")
    async def http_exc() -> None:
        raise HTTPException(status_code=418, detail="I am a teapot (with detail)")

    @app.get("/qa/hdrs")
    async def hdrs() -> None:
        raise HTTPException(
            status_code=403,
            detail="no",
            headers={
                "Content-Type": "text/html",
                "content-length": "1",
                "X-REQUEST-ID": "evil-override-9",
                "X-Qa-Other": "kept",
            },
        )

    @app.get("/qa/hdrs204")
    async def hdrs204() -> None:
        raise HTTPException(
            status_code=204,
            headers={"X-Request-ID": "evil-override-9", "X-Qa-Other": "kept"},
        )

    @app.get("/qa/http403")
    async def http403() -> None:
        raise HTTPException(status_code=403)

    @app.get("/qa/nf")
    async def nf() -> None:
        raise NotFound("thing 42 not found")

    @app.get("/qa/conflict")
    async def conflict() -> None:
        raise Conflict()

    @app.get("/qa/q")
    async def q(n: int) -> dict[str, int]:
        return {"n": n}

    @app.post("/qa/b")
    async def b(body: Body) -> dict[str, int]:
        return {"n": body.n}

    @app.get("/qa/valerr")
    async def valerr() -> None:
        raise ValueError("kaboom 10.9.8.7")

    @app.get("/qa/collide")
    async def collide(request: Request):  # type: ignore[no-untyped-def]
        return problem_response(request, status=503, extensions={"status": 200})

    return app


@pytest.fixture
async def c():  # type: ignore[no-untyped-def]
    async with client_for(_app()) as cl:
        yield cl


def _assert_problem(r: httpx.Response, status: int) -> dict:  # type: ignore[type-arg]
    assert r.status_code == status
    assert r.headers["content-type"] == "application/problem+json"
    body = r.json()
    assert body["status"] == status
    assert body["request_id"] == r.headers["x-request-id"]
    assert {"type", "title", "detail", "instance", "request_id"} <= set(body)
    return body  # type: ignore[no-any-return]


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.req("TC-PLAT-08")
async def test_404_on_unknown_route_is_problem_json(c) -> None:  # type: ignore[no-untyped-def]
    r = await c.get("/api/v1/nope", headers={"X-Request-ID": "qa-404-request"})
    body = _assert_problem(r, 404)
    assert body["request_id"] == "qa-404-request"
    assert body["instance"] == "/api/v1/nope"


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.req("TC-PLAT-08")
async def test_405_is_problem_json(c) -> None:  # type: ignore[no-untyped-def]
    r = await c.post(LIVE)
    _assert_problem(r, 405)


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.req("TC-PLAT-08")
async def test_422_query_and_body_are_problem_json_without_input_echo(c) -> None:  # type: ignore[no-untyped-def]
    r = await c.get("/qa/q", params={"n": "hunter2-not-int"})
    body = _assert_problem(r, 422)
    assert body.get("errors")
    assert "hunter2-not-int" not in wire_text(r)
    r2 = await c.post(
        "/qa/b",
        content=b'{"n": "pass-word-123"}',
        headers={"content-type": "application/json"},
    )
    _assert_problem(r2, 422)
    assert "pass-word-123" not in wire_text(r2)
    r3 = await c.post(
        "/qa/b", content=b"{not json", headers={"content-type": "application/json"}
    )
    _assert_problem(r3, 400)  # API_SPECIFICATION 1.3: malformed JSON -> 400 bad-request
    assert "not json" not in wire_text(r3)


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.req("TC-PLAT-08")
@pytest.mark.parametrize("path", ["/qa/boom", "/qa/valerr"])
async def test_500_is_problem_json_without_traceback_or_exception_text(c, path) -> None:  # type: ignore[no-untyped-def]
    r = await c.get(path, headers={"X-Request-ID": "qa-500-request"})
    body = _assert_problem(r, 500)
    assert body["request_id"] == "qa-500-request"
    blob = wire_text(r)
    for needle in (
        "hunter2",
        "10.9.8.7",
        "/run/secrets",
        "Traceback",
        "RuntimeError",
        "ValueError",
        "kaboom",
        'File "',
    ):
        assert needle not in blob, needle


@pytest.mark.req("AC-PLAT-10")
async def test_500_log_has_request_id_and_no_stack_in_response(c, logbuf) -> None:  # type: ignore[no-untyped-def]
    r = await c.get("/qa/boom", headers={"X-Request-ID": "qa-500-logline"})
    assert r.status_code == 500
    assert "qa-500-logline" in logbuf.getvalue()
    assert "hunter2" not in logbuf.getvalue()


@pytest.mark.req("AC-PLAT-10")
async def test_http_exception_and_domain_errors_are_problem_json(c) -> None:  # type: ignore[no-untyped-def]
    _assert_problem(await c.get("/qa/http"), 418)
    _assert_problem(await c.get("/qa/http403"), 403)
    _assert_problem(await c.get("/qa/nf"), 404)
    _assert_problem(await c.get("/qa/conflict"), 409)


@pytest.mark.req("AC-PLAT-10")
async def test_every_error_response_has_exactly_one_request_id_header(c) -> None:  # type: ignore[no-untyped-def]
    for method, path in (
        ("GET", "/nope"),
        ("POST", LIVE),
        ("GET", "/qa/boom"),
        ("GET", "/qa/q"),
    ):
        r = await c.request(method, path)
        assert len(r.headers.get_list("x-request-id")) == 1
        assert is_uuid7(r.headers["x-request-id"])


@pytest.mark.req("AC-PLAT-10")
async def test_extension_collision_raises_inside_a_route_and_surfaces_as_clean_500(
    c,
) -> None:  # type: ignore[no-untyped-def]
    r = await c.get("/qa/collide")
    body = _assert_problem(r, 500)
    assert "extension members" not in wire_text(r)
    assert body["title"]


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize(
    "key", ["type", "title", "status", "detail", "instance", "request_id", "errors"]
)
async def test_problem_response_rejects_each_reserved_key(key) -> None:  # type: ignore[no-untyped-def]
    from starlette.requests import Request

    req = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "headers": [],
            "state": {"request_id": "qa-direct-0001"},
        }
    )
    with pytest.raises(ValueError):
        problem_response(req, status=503, extensions={key: "x", "checks": {}})
    ok = problem_response(req, status=503, extensions={"checks": {"a": "ok"}})
    assert json.loads(ok.body)["checks"] == {"a": "ok"}
    assert ok.headers["x-request-id"] == "qa-direct-0001"
    assert ok.media_type == "application/problem+json"


@pytest.mark.req("AC-PLAT-10")
async def test_problem_response_extension_key_case_variants_do_not_overwrite() -> None:
    from starlette.requests import Request

    req = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "headers": [],
            "state": {"request_id": "qa-direct-0002"},
        }
    )
    resp = problem_response(req, status=503, extensions={"Status": "evil", "STATUS": 1})
    body = json.loads(resp.body)
    assert (
        body["status"] == 503
    )  # standard member intact; case variants are separate members


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("bad", [100, 199, 200, 204, 205, 304, 399, 600, 0, -1])
async def test_problem_response_refuses_non_error_statuses(bad: int) -> None:
    """QA-S1T05-001 (fixed in the fix round): the helper accepts 400-599 only.

    Re-validation 1: the old test characterised 200/204 being accepted; it now asserts the refusal."""
    from starlette.requests import Request

    req = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "headers": [],
            "state": {"request_id": "qa-direct-0003"},
        }
    )
    with pytest.raises(ValueError):
        problem_response(req, status=bad)


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("ok", [400, 499, 500, 503, 599])
async def test_problem_response_accepts_the_error_range_boundaries(ok: int) -> None:
    from starlette.requests import Request

    req = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "headers": [],
            "state": {"request_id": "qa-direct-0004"},
        }
    )
    r = problem_response(req, status=ok)
    assert r.status_code == ok and r.media_type == "application/problem+json"


@pytest.mark.req("AC-PLAT-10")
async def test_problem_response_unknown_status_and_detail_default() -> None:
    from starlette.requests import Request

    req = Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "headers": [],
            "state": {"request_id": "qa-direct-0004"},
        }
    )
    body = json.loads(problem_response(req, status=418).body)
    assert body["status"] == 418
    assert body["detail"] == body["title"]
    body = json.loads(problem_response(req, status=503, detail="custom").body)
    assert body["detail"] == "custom"


@pytest.mark.req("AC-PLAT-10")
async def test_domain_error_subclass_unmapped_is_still_clean(c) -> None:  # type: ignore[no-untyped-def]
    assert DomainError  # imported for the contract: base class exists
    r = await c.get("/qa/nf")
    assert (
        r.json()["detail"] == "thing 42 not found"
    )  # a domain error's detail is the caller's text
    assert not any(n in wire_text(r) for n in ("Traceback", "hunter2"))
    assert LEAK_NEEDLES


def _bare_request(rid: str = "qa-direct-0009"):  # type: ignore[no-untyped-def]
    return Request(
        {
            "type": "http",
            "method": "GET",
            "path": "/x",
            "headers": [],
            "state": {"request_id": rid},
        }
    )


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize(
    "status", [400, 401, 403, 404, 405, 409, 413, 422, 429, 500, 503]
)
async def test_problem_response_type_and_title_match_the_handlers_for_the_same_status(
    status,
) -> None:  # type: ignore[no-untyped-def]
    """The helper must produce the same type/title a handler produces for that status."""
    app = create_app(health_checks=checks())

    @app.get("/qa/h")
    async def h() -> None:
        raise HTTPException(status_code=status)

    async with client_for(app) as c:
        via_handler = (await c.get("/qa/h")).json()
    via_helper = json.loads(problem_response(_bare_request(), status=status).body)
    assert via_helper["type"] == via_handler["type"]
    assert via_helper["title"] == via_handler["title"]
    assert via_helper["status"] == status


@pytest.mark.req("AC-PLAT-10")
async def test_problem_response_caller_headers_pass_through() -> None:
    resp = problem_response(
        _bare_request(), status=503, headers={"Cache-Control": "no-store"}
    )
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["x-request-id"] == "qa-direct-0009"


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize(
    "name",
    [
        "X-Request-ID",
        "x-request-id",
        "Content-Type",
        "content-type",
        "CONTENT-LENGTH",
        "Content-length",
    ],
)
async def test_problem_response_refuses_owned_headers_in_any_case(name: str) -> None:
    """SEC-04 fix. Re-validation 1: the old test passed X-Request-ID and expected it ignored;
    the public helper now raises instead (the handlers drop such headers)."""
    with pytest.raises(ValueError):
        problem_response(_bare_request(), status=503, headers={name: "text/html"})


@pytest.mark.req("AC-PLAT-09")
async def test_503_detail_is_a_fixed_sentence_not_a_dump_of_the_results() -> None:
    from conftest import READY, boom

    async with client_for(create_app(health_checks=checks(boom, boom))) as c:
        body = (await c.get(READY)).json()
    for key in ("detail", "title"):
        assert (
            "{" not in body[key]
            and "postgres" not in body[key]
            and "redis" not in body[key]
        )
        assert "fail" not in body[key].lower()


@pytest.mark.req("AC-PLAT-10")
async def test_handlers_drop_owned_headers_from_http_exception_in_any_case(c) -> None:  # type: ignore[no-untyped-def]
    """S1-T05-SEC-04: HTTPException(headers=...) cannot change Content-Type, Content-Length or
    X-Request-ID; other headers pass through; exactly one X-Request-ID."""
    r = await c.get("/qa/hdrs", headers={"X-Request-ID": "qa-hdrs-id-1"})
    assert r.status_code == 403
    assert r.headers["content-type"] == "application/problem+json"
    assert r.headers["x-qa-other"] == "kept"
    assert r.headers.get_list("x-request-id") == ["qa-hdrs-id-1"]
    assert r.json()["request_id"] == "qa-hdrs-id-1"
    assert int(r.headers["content-length"]) == len(r.content)
    assert "evil-override-9" not in str(r.headers) + r.text


@pytest.mark.req("AC-PLAT-10")
async def test_bodyless_http_exception_cannot_override_request_id(c) -> None:  # type: ignore[no-untyped-def]
    r = await c.get("/qa/hdrs204", headers={"X-Request-ID": "qa-hdrs-id-2"})
    assert r.status_code == 204 and r.content == b""
    assert r.headers.get_list("x-request-id") == ["qa-hdrs-id-2"]
    assert r.headers["x-qa-other"] == "kept"
