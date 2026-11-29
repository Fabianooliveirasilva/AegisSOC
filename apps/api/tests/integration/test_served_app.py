"""Over-the-wire tests against a real uvicorn process (S1-T09).

Requirements: TC-SEC-20, TC-SEC-21, TC-SEC-22, SR-18, SR-22, SR-41. The server runs the
production command shape with uvicorn's default log config, so the tests prove that
``configure_logging`` takes over. No database is needed (only ``/health/live`` is called).
"""

import contextlib
import http.client
import json
import os
import signal
import socket
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import AbstractContextManager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol

import pytest

API_DIR = Path(__file__).resolve().parents[2]
LIMIT = 1048576
FORBIDDEN = ("SYNTHMARK", "Traceback", "Exception in ASGI application")


@dataclass
class Served:
    port: int
    out: list[str] = field(default_factory=list)
    err: list[str] = field(default_factory=list)

    def request(
        self, method: str, path: str, headers: dict[str, str] | None = None
    ) -> tuple[int, dict[str, str], bytes]:
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, {k.lower(): v for k, v in resp.getheaders()}, resp.read()
        finally:
            conn.close()

    def live_status(self) -> int:
        return self.request("GET", "/api/v1/health/live")[0]


def _free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _pump(stream: object, sink: list[str]) -> None:
    for line in stream:  # type: ignore[attr-defined]
        sink.append(line)


class ServerFactory(Protocol):
    def __call__(self, trusted_cidrs: str, *extra_args: str) -> AbstractContextManager[Served]: ...


@pytest.fixture
def serve() -> ServerFactory:
    @contextlib.contextmanager
    def _serve(trusted_cidrs: str, *extra_args: str) -> Iterator[Served]:
        port = _free_port()
        env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
        env["AEGIS_ENV"] = "ci"
        env["AEGIS_TRUSTED_PROXY_CIDRS"] = trusted_cidrs
        proc = subprocess.Popen(  # noqa: S603
            [  # noqa: S607
                "uv",
                "run",
                "--frozen",
                "--no-sync",
                "uvicorn",
                "served_app_factory:build",
                "--factory",
                "--app-dir",
                "tests/integration",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--no-proxy-headers",
                "--lifespan",
                "on",
                *extra_args,
            ],
            cwd=API_DIR,
            env=env,
            start_new_session=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        served = Served(port)
        assert proc.stdout is not None
        assert proc.stderr is not None
        threads = [
            threading.Thread(target=_pump, args=(proc.stdout, served.out), daemon=True),
            threading.Thread(target=_pump, args=(proc.stderr, served.err), daemon=True),
        ]
        for t in threads:
            t.start()
        try:
            deadline = time.monotonic() + 15
            while True:
                if proc.poll() is not None:
                    raise AssertionError(
                        f"server exited early rc={proc.returncode} "
                        f"out={served.out!r} err={served.err!r}"
                    )
                try:
                    if served.live_status() == 200:
                        break
                except OSError:
                    pass
                if time.monotonic() > deadline:
                    raise AssertionError("server not live within 15 s")
                time.sleep(0.1)
            yield served
        finally:
            _signal_group(proc, signal.SIGTERM)
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                _signal_group(proc, signal.SIGKILL)
                proc.wait()
            for t in threads:
                t.join(timeout=5)

    return _serve


def _signal_group(proc: "subprocess.Popen[str]", sig: int) -> None:
    with contextlib.suppress(ProcessLookupError):
        os.killpg(proc.pid, sig)


def _json_lines(s: Served) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    for ln in s.out + s.err:
        if ln.strip():
            parsed = json.loads(ln)
            assert isinstance(parsed, dict), ln
            out.append(parsed)
    return out


def _all_output(s: Served) -> str:
    return "".join(s.out) + "".join(s.err)


@pytest.mark.req("TC-SEC-20")
@pytest.mark.req("SR-18")
def test_unhandled_error_leaves_no_trace_on_stdout_or_stderr(serve: ServerFactory) -> None:
    with serve("") as s:
        conn = http.client.HTTPConnection("127.0.0.1", s.port, timeout=10)
        try:
            conn.request("GET", "/__test/boom")
            r1 = conn.getresponse()
            body = r1.read()
            assert r1.status == 500
            assert r1.getheader("content-type", "").startswith("application/problem+json")
            assert b"SYNTHMARK" not in body
            conn.request("GET", "/api/v1/health/live")
            r2 = conn.getresponse()
            r2.read()
            assert r2.status == 200
        finally:
            conn.close()
        time.sleep(0.5)
        text = _all_output(s)
        events = _json_lines(s)
    for needle in FORBIDDEN:
        assert needle not in text
    # Positive control: the failure was captured, as its type only (SR-18).
    assert any(
        e.get("event") in ("unhandled_exception", "unhandled_exception_escaped")
        and e.get("error_type") == "RuntimeError"
        for e in events
    ), events


@pytest.mark.req("TC-SEC-20")
@pytest.mark.req("SR-18")
def test_app_log_lines_are_json_and_redacted(serve: ServerFactory) -> None:
    with serve("") as s:
        assert s.request("GET", "/__test/log")[0] == 200
        time.sleep(0.5)
        events = _json_lines(s)
        text = _all_output(s)
    assert events, "server produced no output"
    loggers = {e.get("logger") for e in events}
    assert {"uvicorn.error", "uvicorn.access"} <= loggers, loggers
    assert any(e.get("event") == "Application startup complete." for e in events)
    app_lines = [e for e in events if e.get("event") == "synthetic login attempt"]
    assert len(app_lines) == 1, events
    assert "password" not in app_lines[0]
    assert "SYNTHMARK" not in text


@pytest.mark.req("TC-SEC-23")
@pytest.mark.req("SR-18")
def test_no_access_log_flag_silences_the_access_log(serve: ServerFactory) -> None:
    """S1-T09-SEC-01. The line without the flag is asserted by
    ``test_app_log_lines_are_json_and_redacted``."""
    with serve("", "--no-access-log") as s:
        assert s.request("GET", "/__test/client?token=SYNTHMARK-query")[0] == 200
        time.sleep(0.5)
    events = _json_lines(s)
    # Positive control: the server's output was captured.
    assert any(e.get("event") == "Application startup complete." for e in events), events
    assert [e for e in events if e.get("logger") == "uvicorn.access"] == []
    assert "SYNTHMARK" not in _all_output(s)


def _client(s: Served, xff: str, xfp: str | None = None) -> dict[str, str]:
    headers = {"X-Forwarded-For": xff}
    if xfp:
        headers["X-Forwarded-Proto"] = xfp
    status, _, body = s.request("GET", "/__test/client", headers)
    assert status == 200
    return json.loads(body)  # type: ignore[no-any-return]


@pytest.mark.req("TC-SEC-21")
@pytest.mark.req("SR-41")
def test_forwarded_for_from_untrusted_peer_is_ignored(serve: ServerFactory) -> None:
    with serve("192.0.2.0/24") as s:
        got = _client(s, "198.51.100.7", "https")
        access = _access_lines(s, "/__test/client")
    assert got["host"] == "127.0.0.1"
    assert got["scheme"] == "http"
    assert len(access) == 1, access
    assert "127.0.0.1" in access[0]
    assert "198.51.100.7" not in access[0]


@pytest.mark.req("TC-SEC-21")
@pytest.mark.req("SR-41")
def test_forwarded_for_from_trusted_peer_is_used(serve: ServerFactory) -> None:
    with serve("127.0.0.1/32") as s:
        got = _client(s, "198.51.100.7", "https")
        access = _access_lines(s, "/__test/client")
    assert got["host"] == "198.51.100.7"
    assert got["scheme"] == "https"
    assert len(access) == 1, access
    assert "198.51.100.7" in access[0]
    assert "127.0.0.1" not in access[0]


def _access_lines(s: Served, path: str) -> list[str]:
    deadline = time.monotonic() + 5
    while True:
        hits = [
            str(e.get("event"))
            for e in _json_lines(s)
            if e.get("logger") == "uvicorn.access" and path in str(e.get("event"))
        ]
        if hits or time.monotonic() > deadline:
            return hits
        time.sleep(0.1)


def _raw(port: int, head: str, chunks: list[bytes]) -> bytes:
    """Send headers then body chunks; tolerate an early close; return what was read back."""
    sock = socket.create_connection(("127.0.0.1", port), timeout=10)
    try:
        sock.sendall(head.encode("ascii"))
        try:
            for chunk in chunks:
                sock.sendall(chunk)
        except (BrokenPipeError, ConnectionResetError):
            pass
        data = b""
        try:
            while True:
                part = sock.recv(65536)
                if not part:
                    break
                data += part
                if b"\r\n\r\n" in data and _complete(data):
                    break
        except (ConnectionResetError, TimeoutError):
            pass
        return data
    finally:
        sock.close()


def _complete(data: bytes) -> bool:
    head, _, body = data.partition(b"\r\n\r\n")
    for line in head.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            return len(body) >= int(line.split(b":", 1)[1])
    return False


def _pieces(total: int, size: int = 65536) -> list[bytes]:
    return [b"a" * min(size, total - i) for i in range(0, total, size)]


def _chunked(total: int) -> list[bytes]:
    out = [f"{len(p):x}\r\n".encode() + p + b"\r\n" for p in _pieces(total)]
    out.append(b"0\r\n\r\n")
    return out


def _parse(data: bytes) -> tuple[int, dict[str, str], bytes]:
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    status = int(lines[0].split()[1])
    headers = {k.lower(): v.strip() for k, _, v in (ln.partition(":") for ln in lines[1:])}
    return status, headers, body


@pytest.mark.req("TC-SEC-22")
@pytest.mark.req("SR-22")
def test_body_over_limit_on_the_wire(serve: ServerFactory) -> None:
    host = "Host: 127.0.0.1\r\n"
    with serve("") as s:
        over = f"POST /__test/echo HTTP/1.1\r\n{host}Content-Length: {LIMIT + 1}\r\n\r\n"
        status, headers, body = _parse(_raw(s.port, over, _pieces(LIMIT + 1)))
        assert status == 413
        assert headers["content-type"].startswith("application/problem+json")
        assert headers.get("x-request-id")
        assert json.loads(body)["status"] == 413
        assert s.live_status() == 200

        chunked = f"POST /__test/echo HTTP/1.1\r\n{host}Transfer-Encoding: chunked\r\n\r\n"
        status, headers, _ = _parse(_raw(s.port, chunked, _chunked(LIMIT + 1)))
        assert status == 413
        assert headers["content-type"].startswith("application/problem+json")
        assert headers.get("x-request-id")
        assert s.live_status() == 200

        exact = f"POST /__test/echo HTTP/1.1\r\n{host}Content-Length: {LIMIT}\r\n\r\n"
        status, _, body = _parse(_raw(s.port, exact, _pieces(LIMIT)))
        assert status == 200
        assert json.loads(body) == {"length": LIMIT}
        assert s.live_status() == 200


def _run_until_exit(factory: str, trusted_cidrs: str) -> tuple[int, Served]:
    """Run the production command for a ``factory`` that is expected to stop at startup."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
    env["AEGIS_ENV"] = "ci"
    env["AEGIS_TRUSTED_PROXY_CIDRS"] = trusted_cidrs
    proc = subprocess.Popen(  # noqa: S603
        [  # noqa: S607
            "uv",
            "run",
            "--frozen",
            "--no-sync",
            "uvicorn",
            f"served_app_factory:{factory}",
            "--factory",
            "--app-dir",
            "tests/integration",
            "--host",
            "127.0.0.1",
            "--port",
            str(_free_port()),
            "--no-proxy-headers",
            "--lifespan",
            "on",
        ],
        cwd=API_DIR,
        env=env,
        start_new_session=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        out, err = proc.communicate(timeout=15)
    except subprocess.TimeoutExpired:
        _signal_group(proc, signal.SIGKILL)
        proc.communicate()
        raise
    finally:
        _signal_group(proc, signal.SIGKILL)
    return proc.returncode, Served(0, out=out.splitlines(True), err=err.splitlines(True))


@pytest.mark.req("SR-18")
@pytest.mark.req("SR-41")
def test_bad_proxy_config_exits_3_with_type_only_json_logs() -> None:
    bad = "not-a-cidr"
    returncode, served = _run_until_exit("build", bad)
    text = _all_output(served)
    assert returncode == 3, text
    events = _json_lines(served)
    for needle in (bad, "Traceback"):
        assert needle not in text
    (invalid,) = [e for e in events if e.get("event") == "settings_invalid"]
    assert invalid["errors"] == [{"loc": [], "type": "aegis_trusted_proxy_cidrs_invalid"}]


@pytest.mark.req("SR-18")
@pytest.mark.req("TC-SEC-23")
def test_failed_startup_exits_non_zero_with_type_only_json_logs() -> None:
    """S1-T09-SEC-02: Starlette puts the formatted traceback in the failure message."""
    returncode, served = _run_until_exit("build_failing_startup", "")
    text = _all_output(served)
    assert returncode != 0, text
    assert "SYNTHMARK" not in text
    events = _json_lines(served)
    for event in events:
        rest = {k: v for k, v in event.items() if k != "exception"}
        assert "Traceback (most recent call last)" not in json.dumps(rest), event
    failed = [e for e in events if e.get("event") == "lifespan_failed"]
    assert len(failed) == 1, events
    assert failed[0]["phase"] == "startup"
    assert failed[0]["error_type"] == "RuntimeError"
    assert {"lifespan startup failed", "Application startup failed. Exiting."} <= {
        e.get("event") for e in events
    }, events
