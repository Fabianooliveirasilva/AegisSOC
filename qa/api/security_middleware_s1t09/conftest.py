"""Independent QA harness for S1-T09 (security middleware).

Offline tests drive the ASGI callables directly (no network). ``test_qa_served.py`` starts a real
uvicorn process with the production command shape; it needs no database. Synthetic markers only.
"""

import asyncio
import json
import logging
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager, suppress
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import structlog
from aegissoc.core.config import ProxyNetwork, Settings

HERE = Path(__file__).parent
Headers = list[tuple[bytes, bytes]]


@pytest.fixture(autouse=True)
def _restore_logging_state() -> Iterator[None]:
    root = logging.getLogger()
    saved = (list(root.handlers), root.level)
    names = ("uvicorn", "uvicorn.error", "uvicorn.access")
    saved_u = {
        n: (list(logging.getLogger(n).handlers), logging.getLogger(n).propagate)
        for n in names
    }
    cfg = structlog.get_config().copy()
    try:
        yield
    finally:
        root.handlers[:] = saved[0]
        root.setLevel(saved[1])
        for n, (h, p) in saved_u.items():
            logging.getLogger(n).handlers[:] = h
            logging.getLogger(n).propagate = p
        structlog.configure(**cfg)


def settings_with(cidrs: str) -> Settings:
    return Settings(env="ci", trusted_proxy_cidrs=cidrs)  # type: ignore[call-arg]


def nets(cidrs: str) -> tuple[ProxyNetwork, ...]:
    return settings_with(cidrs).trusted_proxy_networks


@dataclass
class Result:
    status: int | None = None
    headers: Headers = field(default_factory=list)
    body: bytes = b""
    messages: list[dict[str, Any]] = field(default_factory=list)
    raised: BaseException | None = None

    def header_values(self, name: str) -> list[str]:
        return [
            v.decode("latin-1") for k, v in self.headers if k.lower() == name.encode()
        ]

    def json(self) -> Any:
        return json.loads(self.body)


async def call(
    app: Any,
    *,
    method: str = "GET",
    path: str = "/",
    headers: Headers | None = None,
    chunks: list[bytes] | None = None,
    client: tuple[str, int] | None = ("203.0.113.9", 4000),
    scope_extra: dict[str, Any] | None = None,
) -> Result:
    """Run one HTTP request through an ASGI app; exceptions are captured, never raised."""
    chunks = chunks if chunks is not None else [b""]
    queue = list(chunks)
    res = Result()

    async def receive() -> dict[str, Any]:
        if queue:
            body = queue.pop(0)
            return {"type": "http.request", "body": body, "more_body": bool(queue)}
        await asyncio.sleep(0)
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        res.messages.append(message)
        if message["type"] == "http.response.start":
            res.status = message["status"]
            res.headers = list(message["headers"])
        elif message["type"] == "http.response.body":
            res.body += message.get("body", b"")

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "root_path": "",
        "headers": headers or [],
        "client": client,
        "server": ("qa", 80),
        "state": {},
    }
    scope.update(scope_extra or {})
    try:
        await app(scope, receive, send)
    except BaseException as exc:  # noqa: BLE001 - captured on purpose
        res.raised = exc
    return res


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@dataclass
class Served:
    port: int
    proc: "subprocess.Popen[str]"
    out: list[str] = field(default_factory=list)
    err: list[str] = field(default_factory=list)

    def text(self) -> str:
        time.sleep(0.4)
        return "".join(self.out) + "".join(self.err)

    def events(self) -> list[dict[str, Any]]:
        out = []
        for ln in (self.text()).splitlines():
            if ln.strip():
                out.append(json.loads(ln))  # every physical line must be a JSON object
        return out


def _pump(stream: Any, sink: list[str]) -> None:
    sink.extend(stream)


def _env(extra: dict[str, str]) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
    env.update(AEGIS_ENV="ci", PYTHONPATH=str(HERE))
    env.update(extra)
    return env


def _spawn(env: dict[str, str], port: int, extra_args: list[str]) -> Served:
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
            *extra_args,
        ],
        env=env,
        start_new_session=True,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    s = Served(port, proc)
    assert proc.stdout is not None and proc.stderr is not None
    for stream, sink in ((proc.stdout, s.out), (proc.stderr, s.err)):
        threading.Thread(target=_pump, args=(stream, sink), daemon=True).start()
    return s


def _stop(s: Served) -> None:
    with suppress(ProcessLookupError):
        os.killpg(s.proc.pid, signal.SIGTERM)
    try:
        s.proc.wait(timeout=8)
    except subprocess.TimeoutExpired:
        with suppress(ProcessLookupError):
            os.killpg(s.proc.pid, signal.SIGKILL)
        s.proc.wait()


@contextmanager
def serve_ctx(
    cidrs: str = "",
    *,
    extra_env: dict[str, str] | None = None,
    extra_args: list[str] | None = None,
) -> Iterator[Served]:
    port = free_port()
    env = _env({"AEGIS_TRUSTED_PROXY_CIDRS": cidrs, **(extra_env or {})})
    s = _spawn(
        env, port, ["--no-proxy-headers", "--lifespan", "on", *(extra_args or [])]
    )
    try:
        deadline = time.monotonic() + 20
        while True:
            if s.proc.poll() is not None:
                raise AssertionError(
                    f"server exited rc={s.proc.returncode} {s.out} {s.err}"
                )
            try:
                with socket.create_connection(("127.0.0.1", port), timeout=1) as c:
                    c.sendall(
                        b"GET /api/v1/health/live HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n"
                    )
                    if c.recv(64).startswith(b"HTTP/1.1 200"):
                        break
            except OSError:
                pass
            assert time.monotonic() < deadline, "server not live in 20 s"
            time.sleep(0.1)
        yield s
    finally:
        _stop(s)


ServeFactory = Callable[..., Any]


@pytest.fixture
def serve() -> ServeFactory:
    return serve_ctx


def raw_http(
    port: int, payload: bytes, *, read_timeout: float = 5.0, send_more: bytes = b""
) -> bytes:
    """Send raw bytes, return everything the server answers until it closes or times out."""
    with socket.create_connection(("127.0.0.1", port), timeout=read_timeout) as c:
        c.sendall(payload)
        if send_more:
            with suppress(OSError):
                c.sendall(send_more)
        data = b""
        try:
            while True:
                chunk = c.recv(65536)
                if not chunk:
                    break
                data += chunk
                if b"\r\n\r\n" in data and b"Connection: close" in data:
                    pass
        except (TimeoutError, OSError):
            pass
        return data
