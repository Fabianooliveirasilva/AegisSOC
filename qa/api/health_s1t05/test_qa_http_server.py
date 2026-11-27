"""AC-PLAT-09 / AC-PLAT-10 over real HTTP: uvicorn serving the app factory, real Postgres/Redis.

Same environment as test_qa_real_stack. The server process is a child of the test; its
combined stdout/stderr is scanned for leaks."""

import os
import socket
import subprocess
import sys
import time
from collections.abc import Iterator
from pathlib import Path

import httpx
import pytest
from conftest import env_or_skip, is_uuid7, scrub
from test_qa_real_stack import Stack, _docker

HERE = Path(__file__).parent


class Server:
    def __init__(self, stack: Stack) -> None:
        s = socket.socket()
        s.bind(("127.0.0.1", 0))
        self.port = s.getsockname()[1]
        s.close()
        env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
        env.update(
            AEGIS_ENV="ci",
            AEGIS_DATABASE_URL=f"postgresql+asyncpg://aegis_app@{stack.ip(stack.pg)}:5432/aegissoc",
            AEGIS_DATABASE_PASSWORD_FILE=str(stack.pw_file),
            AEGIS_REDIS_URL=f"redis://{stack.ip(stack.redis)}:6379/0",
            AEGIS_REDIS_PASSWORD_FILE=str(stack.secrets / "redis_password"),
            PYTHONPATH=str(HERE),
        )
        self.proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "uvicorn",
                "qa_app:create_app",
                "--factory",
                "--host",
                "127.0.0.1",
                "--port",
                str(self.port),
            ],
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
        )
        self.base = f"http://127.0.0.1:{self.port}"
        end = time.monotonic() + 20
        while time.monotonic() < end:
            try:
                httpx.get(self.base + "/api/v1/health/live", timeout=1)
                return
            except httpx.HTTPError:
                time.sleep(0.2)
        self.proc.kill()
        pytest.fail("server did not start")

    def stop(self) -> str:
        self.proc.terminate()
        try:
            out, _ = self.proc.communicate(timeout=15)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            out, _ = self.proc.communicate()
        return out


@pytest.fixture
def stack() -> Iterator[Stack]:
    s = Stack()
    try:
        yield s
    finally:
        s.restore()


@pytest.mark.req("AC-PLAT-09")
@pytest.mark.req("AC-PLAT-10")
@pytest.mark.req("TC-PLAT-07")
@pytest.mark.req("TC-PLAT-08")
def test_over_real_http_health_errors_outage_and_logs(stack: Stack) -> None:
    env_or_skip("AEGIS_TEST_PG_HOST")
    srv = Server(stack)
    findings: dict[str, object] = {}
    try:
        with httpx.Client(base_url=srv.base, timeout=5) as c:
            live = c.get("/api/v1/health/live")
            ready = c.get("/api/v1/health/ready")
            assert live.json() == {"status": "ok"}
            assert ready.json() == {
                "status": "ok",
                "checks": {"postgres": "ok", "redis": "ok"},
            }
            findings["server_header"] = ready.headers.get("server")
            findings["live_headers"] = dict(live.headers)

            # error model over a real server (ServerErrorMiddleware path for 500)
            # Starlette re-raises after sending the 500, so uvicorn closes that connection (observed:
            # reusing it gives ECONNRESET). A fresh client per 500 avoids the keep-alive race.
            with httpx.Client(base_url=srv.base, timeout=5) as c500:
                e500 = c500.get("/qa/boom", headers={"X-Request-ID": "qa-http-500-id"})
            assert e500.status_code == 500
            assert e500.headers["content-type"] == "application/problem+json"
            assert (
                e500.headers["x-request-id"]
                == "qa-http-500-id"
                == e500.json()["request_id"]
            )
            for n in ("hunter2", "10.9.8.7", "Traceback", "RuntimeError"):
                assert n not in e500.text + str(e500.headers)
            e404 = c.get("/api/v1/zzz")
            assert (
                e404.status_code == 404
                and e404.headers["content-type"] == "application/problem+json"
            )
            e405 = c.post("/api/v1/health/ready")
            assert (
                e405.status_code == 405
                and e405.headers["content-type"] == "application/problem+json"
            )
            weird = c.request("FOO", "/api/v1/health/ready")
            # uvicorn/h11 rejects non-standard methods before the app: plain-text 400, not problem+json.
            # Server-layer parse errors are outside the application (OBSERVATION QA-S1T05-002, S4).
            assert weird.status_code in (400, 404, 405)
            findings["unknown_method"] = (
                weird.status_code,
                weird.headers.get("content-type"),
            )
            c.close()
            c = httpx.Client(
                base_url=srv.base, timeout=5
            )  # the server may have closed the connection
            nul = c.get("/api/v1/health/ready%00")
            assert nul.status_code == 404 and is_uuid7(nul.headers["x-request-id"])
            longu = c.get("/api/v1/" + "a" * 5000)
            assert longu.status_code == 404
            h10 = c.get("/api/v1/health/live", headers={"X-Request-ID": "x" * 65})
            assert is_uuid7(h10.headers["x-request-id"])

            # real outage over HTTP
            # Re-validation 1: /ready is single-flight with a 0.5 s result window, so the first
            # request after the outage can still be the cached "ok". The AC is "503 within 2 s of
            # the dependency becoming unavailable", so poll and measure from BEFORE the pause.
            t0 = time.monotonic()
            _docker("pause", stack.pg)
            try:
                while True:
                    r = c.get(
                        "/api/v1/health/ready",
                        headers={"X-Request-ID": "qa-http-down-01"},
                    )
                    el = time.monotonic() - t0
                    if r.status_code == 503:
                        break
                    assert el < 2.0, f"still {r.status_code} after {el:.2f}s"
                    time.sleep(0.05)
                findings["http_503_s"] = round(el, 2)
                assert r.status_code == 503 and el < 2.0
                assert r.headers["content-type"] == "application/problem+json"
                assert r.json()["checks"] == {"postgres": "fail", "redis": "ok"}
                assert (
                    r.json()["request_id"]
                    == "qa-http-down-01"
                    == r.headers["x-request-id"]
                )
                assert c.get("/api/v1/health/live").status_code == 200
            finally:
                _docker("unpause", stack.pg)
            t1 = time.monotonic()
            while c.get("/api/v1/health/ready").status_code != 200:
                assert time.monotonic() - t1 < 5.0
                time.sleep(0.1)
            findings["http_recover_s"] = round(time.monotonic() - t1, 2)
    finally:
        log = srv.stop()
    for needle in (
        stack.ip(stack.pg),
        stack.ip(stack.redis),
        "aegis_app",
        "5432",
        "6379",
        "asyncpg",
    ):
        assert needle not in scrub(log), f"server log leaks {needle!r}"
    print("FINDINGS", findings)


@pytest.mark.req("AC-PLAT-10")
@pytest.mark.req("SR-18")
@pytest.mark.xfail(
    strict=True,
    reason="QA-S1T05-003 (S3): Starlette re-raises after the 500 problem is sent, so uvicorn logs "
    "the full traceback including the exception MESSAGE, contradicting errors.py ('class and request "
    "id, not the message'). Remove the marker when fixed.",
)
def test_FINDING_QA_S1T05_003_unhandled_exception_message_is_not_in_the_server_log(
    stack: Stack,
) -> None:
    env_or_skip("AEGIS_TEST_PG_HOST")
    srv = Server(stack)
    try:
        with httpx.Client(base_url=srv.base, timeout=5) as c:
            assert c.get("/qa/boom").status_code == 500
    finally:
        log = srv.stop()
    assert "hunter2" not in log
    assert "10.9.8.7" not in log
