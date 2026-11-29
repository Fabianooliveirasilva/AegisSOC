"""Independent QA harness for S1-T05 (health, error model on every route).

Offline tests use fake probes (no Docker). Real-stack tests need the disposable stack and
skip without AEGIS_TEST_PG_HOST (set from ``make test-db-env``) and AEGIS_QA_PROJECT (the
compose project name that owns the containers; only that project is ever addressed).
Passwords are read from files and never printed.
"""

import asyncio
import io
import json
import os
import re
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable, Iterator
from typing import Any

import httpx
import pytest
from aegissoc.core.logging import configure_logging
from aegissoc.main import create_app
from aegissoc.observability.health import HealthChecks

LIVE = "/api/v1/health/live"
READY = "/api/v1/health/ready"

LEAKY = (
    "connection to db.internal.example (10.9.8.7):5432 failed: PostgreSQL 17.2 "
    "role aegis_app password=hunter2 redis 7.4.1 /run/secrets/x"
)
LEAK_NEEDLES = (
    "db.internal",
    "example",
    "10.9.8.7",
    "5432",
    "6379",
    "PostgreSQL",
    "17.2",
    "aegis_app",
    "hunter2",
    "7.4.1",
    "/run/secrets",
    "Traceback",
    "ConnectionError",
    "RuntimeError",
)


async def ok() -> None:
    return None


async def boom() -> None:
    raise ConnectionError(LEAKY)


async def hang() -> None:
    await asyncio.sleep(60)


def checks(
    pg: Callable[[], Awaitable[None]] = ok, rd: Callable[[], Awaitable[None]] = ok
):
    return HealthChecks({"postgres": pg, "redis": rd})


def client_for(app: Any, *, raise_app_exceptions: bool = False) -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, raise_app_exceptions=raise_app_exceptions)
    return httpx.AsyncClient(transport=transport, base_url="http://qa")


@pytest.fixture
async def client() -> AsyncIterator[httpx.AsyncClient]:
    async with client_for(create_app(health_checks=checks())) as c:
        yield c


@pytest.fixture
def logbuf() -> Iterator[io.StringIO]:
    buf = io.StringIO()
    configure_logging("DEBUG", stream=buf)
    yield buf
    configure_logging("INFO")


def log_lines(buf: io.StringIO) -> list[dict[str, Any]]:
    out = []
    for line in buf.getvalue().splitlines():
        try:
            out.append(json.loads(line))
        except ValueError:
            out.append({"_raw": line})
    return out


_NOISE = re.compile(
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"|\d{4}-\d\d-\d\d[ T][\d:.]+Z?"
)


def scrub(text: str) -> str:
    """Remove generated ids (UUIDs) and timestamps before a leak scan.

    Re-validation 1: random hex ids and microsecond timestamps can contain the digit strings
    "5432" or "6379", which made the port needles flaky (about 1 run in several hundred). Only
    machine-generated noise is removed; hosts, ports, roles and exception text stay scanned.
    """
    return _NOISE.sub("<id-or-time>", text)


def wire_text(r: httpx.Response) -> str:
    return r.text + "\n" + "\n".join(f"{k}: {v}" for k, v in r.headers.items())


def is_uuid7(value: str) -> bool:
    try:
        return uuid.UUID(value).version == 7
    except ValueError:
        return False


def env_or_skip(*names: str) -> dict[str, str]:
    missing = [n for n in names if not os.environ.get(n)]
    if missing:
        pytest.skip("real stack not configured: " + ",".join(missing))
    return {n: os.environ[n] for n in names}


async def raw_get(app: Any, path: str, request_id: bytes) -> dict[bytes, list[bytes]]:
    """Call the ASGI app directly with arbitrary X-Request-ID bytes; return response headers."""
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "GET",
        "scheme": "http",
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(b"x-request-id", request_id)],
        "client": ("1.2.3.4", 1),
        "server": ("qa", 80),
    }
    await app(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    out: dict[bytes, list[bytes]] = {}
    for k, v in start["headers"]:
        out.setdefault(k, []).append(v)
    return out
