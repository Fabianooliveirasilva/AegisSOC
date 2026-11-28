"""Over-the-wire tests against a real uvicorn running the production command shape.

``uvicorn qa_s1t09_app:build --factory --no-proxy-headers --lifespan on`` where ``build`` wraps
``create_served_app``. No database is needed. Covers TC-SEC-20 (disclosure), TC-SEC-21 (spoofed
XFF), TC-SEC-22 (body limit over the wire), TC-SEC-23 (log hygiene), SR-18, SR-20, SR-22, SR-41.
"""

import http.client
import json
import os
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any

import pytest
from conftest import HERE, ServeFactory, _env, free_port, raw_http

LIMIT = 1048576
FORBID = ("SYNTHMARK", "Traceback (most recent", "Exception in ASGI application")


def get(
    port: int, path: str, headers: dict[str, str] | None = None, method: str = "GET"
) -> tuple[int, dict[str, str], bytes]:
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    try:
        c.request(method, path, headers=headers or {})
        r = c.getresponse()
        return r.status, {k.lower(): v for k, v in r.getheaders()}, r.read()
    finally:
        c.close()


def whoami(port: int, headers: dict[str, str]) -> dict[str, Any]:
    st, _h, body = get(port, "/__qa/client", headers)
    assert st == 200
    out: dict[str, Any] = json.loads(body)
    return out


# ---- TC-SEC-21 ---------------------------------------------------------------------------


@pytest.mark.req("TC-SEC-21")
@pytest.mark.req("SR-41")
def test_spoofed_forwarding_headers_from_an_untrusted_peer_are_ignored_and_stripped(
    serve: ServeFactory,
) -> None:
    with serve("") as s:
        w = whoami(
            s.port,
            {
                "X-Forwarded-For": "198.51.100.7",
                "X-Forwarded-Proto": "https",
                "X-Real-IP": "198.51.100.8",
                "Forwarded": "for=198.51.100.9;proto=https",
            },
        )
        assert w == {
            "host": "127.0.0.1",
            "scheme": "http",
            "xff": None,
            "xrealip": None,
            "fwd": None,
        }
        events = s.events()
    access = [e for e in events if e.get("logger") == "uvicorn.access"]
    assert access and all("198.51.100" not in json.dumps(e) for e in events)


@pytest.mark.req("TC-SEC-21")
@pytest.mark.req("SR-41")
def test_trusted_peer_resolves_client_and_the_access_line_shows_it(
    serve: ServeFactory,
) -> None:
    with serve("127.0.0.0/8") as s:
        w = whoami(
            s.port,
            {"X-Forwarded-For": "spoof, 198.51.100.7", "X-Forwarded-Proto": "https"},
        )
        assert (
            w["host"] == "198.51.100.7" and w["scheme"] == "https" and w["xff"] is None
        )
        events = s.events()
    lines = [
        e["event"]
        for e in events
        if e.get("logger") == "uvicorn.access" and "/__qa/client" in str(e.get("event"))
    ]
    assert lines and lines[0].startswith("198.51.100.7:0 - "), lines
    assert "spoof" not in json.dumps(events)


@pytest.mark.req("TC-SEC-21")
@pytest.mark.req("SR-41")
def test_keepalive_connection_does_not_inherit_the_previous_requests_client(
    serve: ServeFactory,
) -> None:
    with serve("127.0.0.0/8") as s:
        c = http.client.HTTPConnection("127.0.0.1", s.port, timeout=10)
        try:
            c.request(
                "GET",
                "/__qa/client",
                headers={
                    "X-Forwarded-For": "198.51.100.7",
                    "X-Forwarded-Proto": "https",
                },
            )
            r1 = json.loads(c.getresponse().read())
            c.request("GET", "/__qa/client")
            r2 = json.loads(c.getresponse().read())
            c.request("GET", "/__qa/client", headers={"X-Forwarded-For": "garbage"})
            r3 = json.loads(c.getresponse().read())
        finally:
            c.close()
    assert r1["host"] == "198.51.100.7" and r1["scheme"] == "https"
    assert r2["host"] == "127.0.0.1" and r2["scheme"] == "http"
    assert r3["host"] == "127.0.0.1"


@pytest.mark.req("SR-41")
def test_concurrent_requests_resolve_independent_clients(serve: ServeFactory) -> None:
    with serve("127.0.0.0/8") as s:

        def one(i: int) -> tuple[str, str]:
            ip = f"198.51.{i % 200}.{i % 250 + 1}"
            return ip, whoami(s.port, {"X-Forwarded-For": ip})["host"]

        with ThreadPoolExecutor(24) as ex:
            results = list(ex.map(one, range(240)))
    assert all(a == b for a, b in results)


@pytest.mark.req("SR-41")
def test_two_xff_header_lines_over_the_wire_are_joined(serve: ServeFactory) -> None:
    with serve("127.0.0.0/8") as s:
        data = raw_http(
            s.port,
            b"GET /__qa/client HTTP/1.1\r\nHost: x\r\nX-Forwarded-For: 1.1.1.1\r\n"
            b"X-Forwarded-For: 198.51.100.7\r\nConnection: close\r\n\r\n",
        )
    assert b'"host":"198.51.100.7"' in data


@pytest.mark.req("SR-41")
def test_why_no_proxy_headers_is_mandatory_D13_documented_bypass() -> None:
    """Informational control: WITHOUT --no-proxy-headers uvicorn rewrites the client itself for
    127.0.0.1, so the app sees the spoofed value although no CIDR is trusted (D-13)."""
    port = free_port()
    env = _env({"AEGIS_TRUSTED_PROXY_CIDRS": ""})
    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "qa_s1t09_app:build",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--lifespan",
            "on",
        ],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    try:
        for _ in range(100):
            try:
                get(port, "/api/v1/health/live")
                break
            except OSError:
                time.sleep(0.1)
        host = whoami(port, {"X-Forwarded-For": "198.51.100.7"})["host"]
    finally:
        proc.terminate()
        proc.communicate(timeout=10)
    assert (
        host == "198.51.100.7"
    )  # the bypass that --no-proxy-headers (checked by check-compose) removes


# ---- TC-SEC-22 ---------------------------------------------------------------------------


def post_chunked(port: int, path: str, total: int, headers: str = "") -> bytes:
    body = b""
    sent = 0
    while sent < total:
        n = min(65536, total - sent)
        body += f"{n:x}\r\n".encode() + b"a" * n + b"\r\n"
        sent += n
    body += b"0\r\n\r\n"
    return raw_http(
        port,
        f"POST {path} HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n{headers}Connection: close\r\n\r\n".encode()
        + body,
    )


@pytest.mark.req("TC-SEC-22")
@pytest.mark.req("SR-22")
def test_body_limit_over_the_wire_boundaries(serve: ServeFactory) -> None:
    with serve("") as s:
        for size, want in ((LIMIT, 200), (LIMIT + 1, 413)):
            data = raw_http(
                s.port,
                f"POST /__qa/echo HTTP/1.1\r\nHost: x\r\nContent-Length: {size}\r\nConnection: close\r\n\r\n".encode()
                + b"a" * size,
            )
            assert data.startswith(f"HTTP/1.1 {want}".encode()), (size, data[:80])
        for size, want in ((LIMIT, 200), (LIMIT + 1, 413)):
            data = post_chunked(s.port, "/__qa/echo", size)
            assert data.startswith(f"HTTP/1.1 {want}".encode()), (size, data[:80])
        data = post_chunked(
            s.port, "/__qa/item", LIMIT + 1, "Content-Type: application/json\r\n"
        )
        assert data.startswith(b"HTTP/1.1 413"), data[:80]
        # the server is still healthy after all of that
        assert get(s.port, "/api/v1/health/live")[0] == 200


@pytest.mark.req("TC-SEC-22")
def test_413_over_the_wire_is_problem_json_with_every_header(
    serve: ServeFactory,
) -> None:
    with serve("") as s:
        data = raw_http(
            s.port,
            b"POST /__qa/echo HTTP/1.1\r\nHost: x\r\nX-Request-ID: qa-wire-413\r\nContent-Length: 5000000\r\nConnection: close\r\n\r\n",
        )
    head, _, body = data.partition(b"\r\n\r\n")
    low = head.lower()
    assert head.startswith(b"HTTP/1.1 413")
    assert b"content-type: application/problem+json" in low
    assert b"x-request-id: qa-wire-413" in low
    assert (
        b"cache-control: no-store" in low and b"x-content-type-options: nosniff" in low
    )
    assert json.loads(body)["request_id"] == "qa-wire-413"


@pytest.mark.req("TC-SEC-22")
def test_slow_oversize_upload_is_refused_without_waiting_for_the_body(
    serve: ServeFactory,
) -> None:
    with (
        serve("") as s,
        socket.create_connection(("127.0.0.1", s.port), timeout=5) as c,
    ):
        c.sendall(
            b"POST /__qa/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 104857600\r\n\r\nabc"
        )
        t0 = time.monotonic()
        data = c.recv(4096)
        assert data.startswith(b"HTTP/1.1 413"), data[:60]
        assert time.monotonic() - t0 < 2


@pytest.mark.req("TC-SEC-22")
def test_content_length_smuggling_shapes_do_not_bypass_the_limit(
    serve: ServeFactory,
) -> None:
    with serve("") as s:
        # CL and TE together: the server's own parser decides; whatever it does, an oversize body
        # must never reach the handler as a 200 with a length above the limit.
        body = b"a" * (LIMIT + 10)
        chunked = f"{len(body):x}\r\n".encode() + body + b"\r\n0\r\n\r\n"
        data = raw_http(
            s.port,
            b"POST /__qa/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 4\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n"
            + chunked,
        )
        assert (
            b" 200 " not in data.split(b"\r\n", 1)[0]
            or b'"length":' in data
            and int(data.split(b'"length":')[1].split(b"}")[0]) <= LIMIT
        )
        data = raw_http(
            s.port,
            b"POST /__qa/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\nContent-Length: 9999999\r\nConnection: close\r\n\r\nhello",
        )
        assert not data.startswith(b"HTTP/1.1 200") or b'"length":5' in data
        assert get(s.port, "/api/v1/health/live")[0] == 200


# ---- TC-SEC-20 / SR-18 -------------------------------------------------------------------


@pytest.mark.req("TC-SEC-20")
@pytest.mark.req("SR-18")
@pytest.mark.req("AC-PLAT-10")
def test_s1_t03_sec_01_unhandled_exception_leaves_no_message_or_traceback_in_the_server_log(
    serve: ServeFactory,
) -> None:
    with serve("") as s:
        st, h, body = get(s.port, "/__qa/boom/QAPATH-%0Aforged")
        assert st == 500
        assert h["content-type"] == "application/problem+json"
        assert (
            h["cache-control"] == "no-store"
            and h["x-content-type-options"] == "nosniff"
        )
        assert h["x-request-id"] == json.loads(body)["request_id"]
        assert b"SYNTHMARK" not in body and b"RuntimeError" not in body
        for p in ("/__qa/chained", "/__qa/midstream"):
            try:
                get(s.port, p)
            except (
                http.client.IncompleteRead,
                http.client.RemoteDisconnected,
                ConnectionError,
            ):
                pass
        assert get(s.port, "/api/v1/health/live")[0] == 200
        text = s.text()
        events = s.events()
    # the path is attacker data; it may appear (JSON-encoded) but the exception text may not
    clean = text
    for needle in (
        "SYNTHMARK-boom",
        "SYNTHMARK",
        "SYNTHMARK-outer",
        "SYNTHMARK-DETAIL",
        "SYNTHMARK-midstream",
        "a@b.example",
        "Traceback",
        "Exception in ASGI",
    ):
        assert needle not in clean, needle
    guard = [
        e
        for e in events
        if e.get("event") in ("unhandled_exception_escaped", "unhandled_exception")
    ]
    assert {e["error_type"] for e in guard} >= {"RuntimeError"}
    forged = [e for e in events if e.get("event") == "forged"]
    assert not forged, "log forging through a %0A in the path"


@pytest.mark.req("SR-18")
def test_s1_t04_sec_12_chained_exception_detail_not_in_stdlib_logged_traceback(
    serve: ServeFactory,
) -> None:
    with serve("") as s:
        assert get(s.port, "/__qa/stdlog-chained")[0] == 200
        text = s.text()
        events = s.events()
    assert (
        "SYNTHMARK-DETAIL" not in text
        and "a@b.example" not in text
        and "SYNTHMARK-outer" not in text
    )
    rec = [e for e in events if e.get("logger") == "qa_s1t09.std"]
    assert (
        rec
        and "RuntimeError" in rec[0]["exception"]
        and "ValueError" not in rec[0]["exception"]
    )
    assert (
        "Traceback (most recent call last)" in rec[0]["exception"]
    )  # frames kept for diagnosis


@pytest.mark.req("TC-SEC-23")
@pytest.mark.req("SR-18")
def test_every_output_line_is_json_and_secrets_in_keys_are_redacted(
    serve: ServeFactory,
) -> None:
    with serve("") as s:
        hdrs = {
            "Authorization": "Bearer SYNTHMARK-bearer",
            "Cookie": "session=SYNTHMARK-session; csrf=SYNTHMARK-csrf",
            "X-CSRF-Token": "SYNTHMARK-csrf2",
        }
        assert get(s.port, "/__qa/log", hdrs)[0] == 200
        assert get(s.port, "/nope", hdrs)[0] == 404
        assert get(s.port, "/api/v1/health/live", hdrs, method="POST")[0] == 405
        # uvicorn-level 400 (before the app): still JSON and no header echo
        raw_http(s.port, b"GARBAGE\r\n\r\n")
        text = s.text()
        events = s.events()  # raises if any physical line is not a JSON object
    assert "SYNTHMARK" not in text
    assert any(e.get("event") == "qa event" for e in events)
    assert {"uvicorn.error", "uvicorn.access"} <= {e.get("logger") for e in events}
    for e in events:
        assert {"event", "level", "timestamp"} <= set(e), e


@pytest.mark.req("TC-SEC-23")
@pytest.mark.req("SR-18")
@pytest.mark.xfail(
    strict=True,
    reason="S1-T03-SEC-02 (open, maintainer decides before S1-T12): uvicorn's access line "
    "includes the query string, so a secret passed in a URL is logged. Remove the marker when fixed.",
)
def test_KNOWN_GAP_S1_T03_SEC_02_query_string_is_not_in_the_access_line(
    serve: ServeFactory,
) -> None:
    with serve("") as s:
        get(s.port, "/__qa/client?token=SYNTHMARK-query")
        text = s.text()
    assert "SYNTHMARK-query" not in text


@pytest.mark.req("SR-18")
def test_clean_shutdown_is_json_and_exit_zero(serve: ServeFactory) -> None:
    with serve("") as s:
        get(s.port, "/api/v1/health/live")
    s.proc.wait(timeout=5)
    events = s.events()
    assert s.proc.returncode in (0, -15)  # uvicorn re-raises the signal it handled
    assert any("shutdown complete" in str(e.get("event")).lower() for e in events)


@pytest.mark.req("SR-20")
def test_handler_set_security_headers_are_replaced_over_the_wire(
    serve: ServeFactory,
) -> None:
    with serve("") as s:
        data = raw_http(
            s.port, b"GET /__qa/sethdr HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
        )
    head = data.split(b"\r\n\r\n")[0].lower()
    assert head.count(b"cache-control:") == 1 and b"cache-control: no-store" in head
    assert head.count(b"x-content-type-options:") == 1 and b"nosniff" in head


@pytest.mark.req("SR-20")
@pytest.mark.req("AC-PLAT-11")
def test_api_headers_on_all_app_level_statuses_over_the_wire(
    serve: ServeFactory,
) -> None:
    with serve("") as s:
        for method, path, status in (
            ("GET", "/api/v1/health/live", 200),
            ("GET", "/nope", 404),
            ("POST", "/api/v1/health/live", 405),
            ("POST", "/__qa/item", 422),
            ("GET", "/__qa/boom/x", 500),
        ):
            st, h, _b = get(s.port, path, method=method)
            assert st == status, (path, st)
            assert (
                h["cache-control"] == "no-store"
                and h["x-content-type-options"] == "nosniff"
            ), path


# ---- startup failures (deviation 2) -----------------------------------------------------


def _start_expect_exit(extra_env: dict[str, str]) -> tuple[int | None, str, str]:
    port = free_port()
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "qa_s1t09_app:build",
            "--factory",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--no-proxy-headers",
            "--lifespan",
            "on",
        ],
        check=False,
        env=_env(extra_env),
        capture_output=True,
        text=True,
        timeout=30,
        cwd=HERE,
    )
    return proc.returncode, proc.stdout, proc.stderr


@pytest.mark.req("SR-41")
@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    "env",
    [
        {"AEGIS_TRUSTED_PROXY_CIDRS": "0.0.0.0/0"},
        {"AEGIS_TRUSTED_PROXY_CIDRS": "SYNTHMARK-cidr"},
        {"AEGIS_TRUSTED_PROXY_CIDRS": "10.0.0.0/8,,"},
        {"AEGIS_TRUSTED_PROXY_CIDRS": "::ffff:10.0.0.0/104"},
        {"AEGIS_DATABASE_URL": "postgresql+asyncpg://u:SYNTHMARK-pw@h/db"},
        {"AEGIS_ENV": "SYNTHMARK-env"},
        {
            "AEGIS_ENV": "local",
            "AEGIS_DATABASE_PASSWORD_FILE": "/nonexistent/SYNTHMARK-file",
            "AEGIS_REDIS_PASSWORD_FILE": "/nonexistent/SYNTHMARK-file2",
        },
    ],
)
def test_bad_settings_exit_3_with_one_type_only_json_line(env: dict[str, str]) -> None:
    rc, out, err = _start_expect_exit(env)
    assert rc == 3, (rc, out, err)
    assert "SYNTHMARK" not in out + err and "Traceback" not in out + err
    lines = [json.loads(ln) for ln in (out + err).splitlines() if ln.strip()]
    assert len(lines) == 1 and lines[0]["event"] == "settings_invalid", lines
    assert set(lines[0]) <= {
        "event",
        "level",
        "timestamp",
        "logger_name",
        "logger",
        "error_type",
        "errors",
    }


@pytest.mark.req("SR-18")
def test_startup_without_any_aegis_env_does_not_crash_traceback() -> None:
    # Production-shaped env without secrets and not "ci": must fail closed, JSON only.
    port = free_port()
    env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
    env["PYTHONPATH"] = str(HERE)
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "uvicorn",
            "qa_s1t09_app:build",
            "--factory",
            "--port",
            str(port),
            "--no-proxy-headers",
            "--lifespan",
            "on",
        ],
        check=False,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert proc.returncode == 3
    assert "Traceback" not in proc.stdout + proc.stderr
    assert (
        json.loads((proc.stdout + proc.stderr).strip())["event"] == "settings_invalid"
    )


@pytest.mark.req("TC-SEC-22")
@pytest.mark.req("SR-22")
def test_refused_oversize_body_cannot_smuggle_a_second_request(
    serve: ServeFactory,
) -> None:
    with serve("") as s:
        smuggled = b"GET /__qa/client HTTP/1.1\r\nHost: x\r\n\r\n"
        data = raw_http(
            s.port,
            b"POST /__qa/echo HTTP/1.1\r\nHost: x\r\nContent-Length: 5000000\r\n\r\n"
            + smuggled,
            send_more=smuggled * 3,
        )
    assert data.count(b"HTTP/1.1 ") == 1, data[:400]
    assert b"HTTP/1.1 413" in data
