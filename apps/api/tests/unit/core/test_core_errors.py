"""core.errors: RFC 9457 problem details for every error (AC-PLAT-10, TC-PLAT-08, SR-18)."""

import io
import json
import uuid
from typing import Literal

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient
from pydantic import BaseModel, ConfigDict

from aegissoc.core.errors import (
    BadRequest,
    Conflict,
    DomainError,
    Forbidden,
    InvalidTransition,
    NotFound,
    ProblemDetail,
    VersionMismatch,
    install_error_handlers,
)
from aegissoc.core.logging import configure_logging
from aegissoc.core.request_id import RequestIdMiddleware

PROBLEM = "application/problem+json"
BASE = "https://aegissoc.local/problems/"


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid")
    severity: Literal["low", "high"]
    count: int


class WrongShape(BaseModel):
    must_be_int: int


def _app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(RequestIdMiddleware)
    install_error_handlers(app)

    @app.get("/http/{status}")
    async def raise_http(status: int) -> None:
        raise HTTPException(status_code=status, detail="because", headers={"Retry-After": "7"})

    @app.post("/validate")
    async def validate(payload: Payload) -> Payload:
        return payload

    @app.get("/domain/{kind}")
    async def domain(kind: str) -> None:
        errors: dict[str, DomainError] = {
            "bad": BadRequest("bad cursor"),
            "forbidden": Forbidden("nope"),
            "missing": NotFound("incident not found"),
            "conflict": Conflict("duplicate name"),
            "transition": InvalidTransition("closed -> new"),
            "version": VersionMismatch("stale"),
            "default": NotFound(),
        }
        raise errors[kind]

    @app.get("/boom")
    async def boom() -> None:
        raise RuntimeError("internal-detail-xyz: /etc/passwd password=hunter2")

    @app.get("/bad-response", response_model=WrongShape)
    async def bad_response() -> dict[str, str]:
        return {"must_be_int": "not an int"}

    return app


def _client() -> TestClient:
    return TestClient(_app(), raise_server_exceptions=False)


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize(
    ("status", "slug"),
    [
        (400, "bad-request"),
        (401, "unauthenticated"),
        (403, "forbidden"),
        (404, "not-found"),
        (409, "conflict"),
        (413, "payload-too-large"),
        (415, "unsupported-media-type"),
        (422, "validation-error"),
        (429, "rate-limited"),
        (503, "unavailable"),
        (500, "internal-error"),
    ],
)
def test_http_exceptions_become_problem_details(status: int, slug: str) -> None:
    response = _client().get(f"/http/{status}")
    body = response.json()
    assert response.status_code == status
    assert response.headers["content-type"].startswith(PROBLEM)
    assert body["type"] == BASE + slug
    assert body["status"] == status
    assert body["detail"] == "because"
    assert body["instance"] == f"/http/{status}"
    assert body["title"]


@pytest.mark.req("AC-PLAT-10")
def test_http_exception_headers_are_preserved() -> None:
    assert _client().get("/http/429").headers["retry-after"] == "7"


@pytest.mark.req("AC-PLAT-10")
def test_unknown_route_is_a_problem_detail_404() -> None:
    response = _client().get("/nope")
    assert response.status_code == 404
    assert response.headers["content-type"].startswith(PROBLEM)
    assert response.json()["type"] == BASE + "not-found"


@pytest.mark.req("AC-PLAT-10")
def test_other_client_errors_fall_back_to_bad_request() -> None:
    response = _client().post("/http/418")  # 405: GET-only route
    assert response.status_code == 405
    assert response.json()["type"] == BASE + "bad-request"


@pytest.mark.req("AC-PLAT-10")
def test_every_problem_carries_request_id_matching_the_header() -> None:
    response = _client().get("/nope", headers={"X-Request-ID": "client-id-12345"})
    assert response.json()["request_id"] == "client-id-12345"
    assert response.headers["x-request-id"] == "client-id-12345"


@pytest.mark.req("AC-PLAT-10")
def test_problem_has_no_null_errors_key_when_there_are_no_field_errors() -> None:
    assert "errors" not in _client().get("/nope").json()


@pytest.mark.req("AC-PLAT-10")
def test_instance_is_the_path_without_the_query_string() -> None:
    response = _client().get("/nope?token=abc123&x=1")
    assert response.json()["instance"] == "/nope"
    assert "abc123" not in response.text


@pytest.mark.req("AC-PLAT-10")
def test_validation_errors_are_422_with_field_errors() -> None:
    response = _client().post("/validate", json={"severity": "urgent", "count": "x"})
    body = response.json()
    assert response.status_code == 422
    assert response.headers["content-type"].startswith(PROBLEM)
    assert body["type"] == BASE + "validation-error"
    assert body["detail"] == "2 fields are invalid"
    assert {tuple(e["loc"]) for e in body["errors"]} == {("body", "severity"), ("body", "count")}
    assert all(set(e) == {"loc", "msg", "type"} for e in body["errors"])


@pytest.mark.req("SR-18")
def test_validation_errors_never_echo_submitted_values() -> None:
    response = _client().post(
        "/validate", json={"severity": "hunter2-secret-value", "count": 1, "password": "p4ss"}
    )
    assert response.status_code == 422
    assert "hunter2-secret-value" not in response.text
    assert "p4ss" not in response.text


@pytest.mark.req("AC-PLAT-10")
def test_single_invalid_field_uses_singular_detail() -> None:
    response = _client().post("/validate", json={"severity": "low", "count": "x"})
    assert response.json()["detail"] == "1 field is invalid"


@pytest.mark.req("AC-PLAT-10")
def test_malformed_json_is_400_bad_request() -> None:
    response = _client().post(
        "/validate", content='{"severity": ', headers={"Content-Type": "application/json"}
    )
    body = response.json()
    assert response.status_code == 400
    assert body["type"] == BASE + "bad-request"
    assert "errors" not in body


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize(
    ("kind", "status", "slug", "detail"),
    [
        ("bad", 400, "bad-request", "bad cursor"),
        ("forbidden", 403, "forbidden", "nope"),
        ("missing", 404, "not-found", "incident not found"),
        ("conflict", 409, "conflict", "duplicate name"),
        ("transition", 409, "invalid-transition", "closed -> new"),
        ("version", 409, "version-mismatch", "stale"),
    ],
)
def test_domain_errors_map_to_their_problem_types(
    kind: str, status: int, slug: str, detail: str
) -> None:
    response = _client().get(f"/domain/{kind}")
    body = response.json()
    assert response.status_code == status
    assert body["type"] == BASE + slug
    assert body["detail"] == detail


@pytest.mark.req("AC-PLAT-10")
def test_domain_error_without_detail_uses_its_title() -> None:
    body = _client().get("/domain/default").json()
    assert body["detail"] == body["title"]


@pytest.mark.req("AC-PLAT-10")
def test_domain_errors_are_exceptions_with_a_message() -> None:
    assert str(NotFound("x")) == "x"
    assert isinstance(NotFound(), DomainError)


@pytest.mark.req("AC-PLAT-10")
def test_unhandled_exception_is_a_500_problem_without_internals() -> None:
    response = _client().get("/boom", headers={"X-Request-ID": "client-id-12345"})
    body = response.json()
    assert response.status_code == 500
    assert response.headers["content-type"].startswith(PROBLEM)
    assert body["type"] == BASE + "internal-error"
    assert body["request_id"] == "client-id-12345"
    assert response.headers["x-request-id"] == "client-id-12345"
    for forbidden in ("Traceback", "RuntimeError", "/etc/passwd", "hunter2", "internal-detail-xyz"):
        assert forbidden not in response.text


@pytest.mark.req("AC-PLAT-10")
def test_response_validation_failure_is_also_a_clean_500() -> None:
    response = _client().get("/bad-response")
    assert response.status_code == 500
    assert response.json()["type"] == BASE + "internal-error"
    assert "must_be_int" not in response.text


@pytest.mark.req("SR-18")
def test_500_is_logged_with_request_id_and_type_but_not_message_or_traceback() -> None:
    stream = io.StringIO()
    configure_logging(level="INFO", stream=stream)
    _client().get("/boom", headers={"X-Request-ID": "client-id-12345"})
    # Stdlib records (httpx) now share the stream as JSON lines: select the app's record.
    records = [json.loads(line) for line in stream.getvalue().splitlines()]
    (record,) = [r for r in records if r["event"] == "unhandled_exception"]
    assert record["request_id"] == "client-id-12345"
    assert record["error_type"] == "RuntimeError"
    assert record["level"] == "error"
    text = stream.getvalue()
    assert "hunter2" not in text
    assert "internal-detail-xyz" not in text
    assert "Traceback" not in text
    assert "exc_info" not in text


@pytest.mark.req("AC-PLAT-10")
def test_problem_detail_model_forbids_unknown_fields() -> None:
    fields = {
        "type": BASE + "x",
        "title": "t",
        "status": 400,
        "detail": "d",
        "instance": "/",
        "request_id": str(uuid.uuid4()),
    }
    ProblemDetail(**fields)
    with pytest.raises(ValueError, match="extra"):
        ProblemDetail(**fields, stack_trace="no")  # type: ignore[call-arg]


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("status", [204, 304])
def test_bodyless_statuses_never_carry_a_body(status: int) -> None:
    response = _client().get(f"/http/{status}")
    assert response.status_code == status
    assert response.content == b""
    assert "application/problem+json" not in response.headers.get("content-type", "")


# --- problem_response: extension members (S1-T05, D-12) -----------------------------------


def _ext_app() -> FastAPI:
    from fastapi import Request

    from aegissoc.core.errors import problem_response

    app = FastAPI()
    app.add_middleware(RequestIdMiddleware)
    install_error_handlers(app)

    @app.get("/ext")
    async def ext(request: Request) -> object:
        return problem_response(
            request, status=503, detail="down", extensions={"checks": {"a": "ok"}, "n": 1}
        )

    @app.get("/ext-default")
    async def ext_default(request: Request) -> object:
        return problem_response(request, status=404)

    @app.get("/ext-status/{status}")
    async def ext_status(request: Request, status: int) -> object:
        return problem_response(request, status=status)

    @app.get("/ext-headers")
    async def ext_headers(request: Request, name: str) -> object:
        return problem_response(request, status=400, headers={name: "x"})

    @app.get("/http-headers")
    async def http_headers() -> None:
        raise HTTPException(
            status_code=400,
            detail="<script>alert(1)</script>",
            headers={"content-type": "text/html", "X-Request-ID": "forged", "Retry-After": "3"},
        )

    @app.get("/ext-collide/{key}")
    async def collide(request: Request, key: str) -> object:
        return problem_response(request, status=503, extensions={key: "x"})

    return app


@pytest.mark.req("AC-PLAT-10")
def test_problem_response_merges_extension_members_with_standard_ones() -> None:
    response = TestClient(_ext_app()).get("/ext")
    body = response.json()
    assert response.status_code == 503
    assert response.headers["content-type"] == PROBLEM
    assert body["type"] == BASE + "unavailable"
    assert body["title"] == "Service unavailable"
    assert body["detail"] == "down"
    assert body["instance"] == "/ext"
    assert body["checks"] == {"a": "ok"}
    assert body["n"] == 1
    assert body["request_id"] == response.headers["x-request-id"]


@pytest.mark.req("AC-PLAT-10")
def test_problem_response_defaults_detail_to_the_title() -> None:
    response = TestClient(_ext_app()).get("/ext-default")
    assert response.json()["detail"] == "Not found"
    assert "checks" not in response.json()


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize(
    "key", ["type", "title", "status", "detail", "instance", "request_id", "errors"]
)
def test_problem_response_rejects_extension_keys_that_collide_with_standard_members(
    key: str,
) -> None:
    client = TestClient(_ext_app(), raise_server_exceptions=False)
    response = client.get(f"/ext-collide/{key}")
    # The programming error surfaces as the generic 500 problem, with no detail leaked.
    assert response.status_code == 500
    assert "standard members" not in response.text


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("status", [200, 204, 301, 399, 600])
def test_problem_response_refuses_non_error_statuses(status: int) -> None:
    response = TestClient(_ext_app(), raise_server_exceptions=False).get(f"/ext-status/{status}")
    assert response.status_code == 500  # ValueError -> generic problem, nothing leaked
    assert "4xx/5xx" not in response.text


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("status", [400, 404, 503, 599])
def test_problem_response_accepts_every_4xx_and_5xx(status: int) -> None:
    response = TestClient(_ext_app()).get(f"/ext-status/{status}")
    assert response.status_code == status
    assert response.headers["content-type"] == PROBLEM


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize(
    "name",
    [
        "Content-Type",
        "content-type",
        "CONTENT-TYPE",
        "X-Request-ID",
        "x-request-id",
        "Content-Length",
    ],
)
def test_problem_response_refuses_to_override_framing_headers(name: str) -> None:
    response = TestClient(_ext_app(), raise_server_exceptions=False).get(
        "/ext-headers", params={"name": name}
    )
    assert response.status_code == 500
    assert "cannot be overridden" not in response.text


@pytest.mark.req("AC-PLAT-10")
def test_handler_drops_content_type_and_request_id_headers_from_http_exceptions() -> None:
    response = TestClient(_ext_app()).get(
        "/http-headers", headers={"X-Request-ID": "client-id-12345"}
    )
    assert response.status_code == 400
    assert response.headers["content-type"] == PROBLEM
    assert response.headers["x-request-id"] == "client-id-12345"
    assert response.headers.get_list("x-request-id") == ["client-id-12345"]
    assert response.headers["retry-after"] == "3"


# --- S1-T05-SEC-08: bodyless branch filter, name normalisation, 1xx ------------------------


def _hdr_app() -> FastAPI:
    app = FastAPI()
    app.add_middleware(RequestIdMiddleware)
    install_error_handlers(app)

    @app.get("/bodyless-headers/{status}")
    async def bodyless(status: int) -> None:
        raise HTTPException(
            status_code=status,
            headers={
                "Content-Type": "text/html",
                "Content-Length": "999",
                "X-Request-ID": "forged",
                "Cache-Control": "no-store",
            },
        )

    @app.get("/ws-headers")
    async def ws_headers() -> None:
        raise HTTPException(
            status_code=400,
            detail="x",
            headers={" Content-Type": "text/html", "X-Request-ID ": "forged", "Retry-After": "3"},
        )

    @app.get("/ws-headers-204")
    async def ws_headers_204() -> None:
        raise HTTPException(status_code=204, headers={"\tX-Request-ID": "forged", "X-A": "1"})

    @app.get("/interim/{status}")
    async def interim(status: int) -> None:
        raise HTTPException(status_code=status, detail="secret detail")

    @app.get("/ws-problem-response")
    async def ws_problem(request: Request) -> object:
        from aegissoc.core.errors import problem_response

        return problem_response(request, status=400, headers={" content-type ": "x"})

    return app


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("status", [204, 205, 304])
def test_bodyless_branch_drops_owned_headers(status: int) -> None:
    response = TestClient(_hdr_app()).get(f"/bodyless-headers/{status}")
    assert response.status_code == status
    assert response.content == b""
    assert "content-type" not in response.headers
    assert response.headers.get_list("x-request-id") != ["forged"]
    assert len(response.headers.get_list("x-request-id")) == 1
    assert response.headers["cache-control"] == "no-store"
    assert response.headers.get("content-length") in (None, "0")


@pytest.mark.req("AC-PLAT-10")
def test_header_names_with_surrounding_whitespace_are_refused() -> None:
    response = TestClient(_hdr_app()).get("/ws-headers")
    assert response.status_code == 400
    assert response.headers["content-type"] == PROBLEM
    assert response.headers.get_list("x-request-id") != ["forged"]
    assert len(response.headers.get_list("x-request-id")) == 1
    assert response.headers["retry-after"] == "3"
    bodyless = TestClient(_hdr_app()).get("/ws-headers-204")
    assert bodyless.status_code == 204
    assert len(bodyless.headers.get_list("x-request-id")) == 1
    assert bodyless.headers.get_list("x-request-id") != ["forged"]
    assert bodyless.headers["x-a"] == "1"


@pytest.mark.req("AC-PLAT-10")
def test_problem_response_refuses_whitespace_padded_framing_names() -> None:
    response = TestClient(_hdr_app(), raise_server_exceptions=False).get("/ws-problem-response")
    assert response.status_code == 500
    assert "cannot be overridden" not in response.text


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.parametrize("status", [100, 101, 102, 199])
def test_an_http_exception_below_200_becomes_a_500_problem(status: int) -> None:
    response = TestClient(_hdr_app(), raise_server_exceptions=False).get(f"/interim/{status}")
    assert response.status_code == 500
    assert response.headers["content-type"] == PROBLEM
    body = response.json()
    assert body["status"] == 500
    assert body["type"] == BASE + "internal-error"
    assert "secret detail" not in response.text
