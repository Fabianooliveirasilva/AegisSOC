"""Wiring of the S1-T09 security middleware in ``create_app`` (AC-PLAT-10, SR-20/22/41)."""

import asyncio
import io
import json
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from typing import Any

import httpx
import pytest
import structlog
from fastapi import FastAPI, Request
from starlette.types import Message

from aegissoc import main as main_module
from aegissoc.core.body_limit import DEFAULT_MAX_BODY_BYTES, BodySizeLimitMiddleware
from aegissoc.core.config import Settings
from aegissoc.core.error_guard import UnhandledErrorGuard
from aegissoc.core.logging import configure_logging, handle_asyncio_exception
from aegissoc.core.request_id import RequestIdMiddleware
from aegissoc.core.security_headers import SecurityHeadersMiddleware
from aegissoc.core.trusted_proxy import TrustedProxyMiddleware
from aegissoc.main import AegisApp, create_app
from aegissoc.observability.health import HealthChecks, ReadinessResources


async def _ok() -> None:
    return None


def _stub() -> HealthChecks:
    return HealthChecks({"postgres": _ok, "redis": _ok})


def _client(app: FastAPI, peer: str = "203.0.113.9") -> httpx.AsyncClient:
    transport = httpx.ASGITransport(app=app, client=(peer, 5000), raise_app_exceptions=False)
    return httpx.AsyncClient(transport=transport, base_url="http://testserver")


def _add_test_routes(app: FastAPI) -> None:
    async def boom() -> None:
        raise RuntimeError("SYNTHMARK-wiring-boom")

    async def whoami(request: Request) -> dict[str, str | None]:
        return {"host": request.client.host if request.client else None}

    app.add_api_route("/__test/boom", boom)
    app.add_api_route("/__test/whoami", whoami)


@pytest.mark.req("AC-PLAT-10", "SR-20", "SR-22", "SR-41")
def test_middleware_order_is_as_specified() -> None:
    app = create_app(settings=Settings(env="ci"), health_checks=_stub())
    owned = (
        SecurityHeadersMiddleware,
        UnhandledErrorGuard,
        RequestIdMiddleware,
        TrustedProxyMiddleware,
        BodySizeLimitMiddleware,
    )
    seen: list[type] = []
    layer: object = app.build_middleware_stack()
    while layer is not None:
        seen.append(type(layer))
        layer = getattr(layer, "app", None)
    names = [c.__name__ for c in seen]
    assert [c for c in seen if c in owned] == list(owned)
    guard = seen.index(UnhandledErrorGuard)
    request_id = seen.index(RequestIdMiddleware)
    assert "ServerErrorMiddleware" in names[guard:request_id]


@pytest.mark.req("AC-PLAT-10", "SR-20")
async def test_generic_500_carries_security_headers_and_request_id() -> None:
    app = create_app(settings=Settings(env="ci"), health_checks=_stub())
    _add_test_routes(app)
    async with _client(app) as client:
        response = await client.get("/__test/boom")
    assert response.status_code == 500
    assert response.headers["content-type"].startswith("application/problem+json")
    assert len(response.headers.get_list("x-request-id")) == 1
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert "SYNTHMARK-wiring-boom" not in response.text


@pytest.mark.req("AC-PLAT-10", "SR-22")
async def test_413_from_the_app_carries_request_id_and_security_headers() -> None:
    app = create_app(settings=Settings(env="ci"), health_checks=_stub())
    body = b"x" * (DEFAULT_MAX_BODY_BYTES + 1)
    async with _client(app) as client:
        response = await client.post("/api/v1/health/live", content=body)
    assert response.status_code == 413
    assert response.headers["content-type"].startswith("application/problem+json")
    assert len(response.headers.get_list("x-request-id")) == 1
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.req("AC-PLAT-10", "SR-20")
async def test_health_routes_still_answer() -> None:
    app = create_app(settings=Settings(env="ci"), health_checks=_stub())
    async with _client(app) as client:
        response = await client.get("/api/v1/health/live")
    assert response.status_code == 200
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"


@pytest.mark.req("SR-41")
async def test_injected_checks_without_settings_trust_no_proxy() -> None:
    app = create_app(health_checks=_stub())
    _add_test_routes(app)
    async with _client(app, peer="172.20.0.3") as client:
        response = await client.get("/__test/whoami", headers={"x-forwarded-for": "198.51.100.7"})
    assert response.json() == {"host": "172.20.0.3"}


@pytest.mark.req("SR-41")
async def test_settings_proxy_list_is_honoured() -> None:
    settings = Settings(env="ci", trusted_proxy_cidrs="172.20.0.0/16")
    app = create_app(settings=settings, health_checks=_stub())
    _add_test_routes(app)
    async with _client(app, peer="172.20.0.3") as client:
        response = await client.get("/__test/whoami", headers={"x-forwarded-for": "198.51.100.7"})
    assert response.json() == {"host": "198.51.100.7"}


@pytest.mark.req("SR-41")
async def test_create_app_without_settings_trusts_no_proxy_and_reads_no_config(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def forbidden() -> Settings:
        raise AssertionError("create_app() must not read configuration")

    monkeypatch.setattr(main_module, "Settings", forbidden)
    app = create_app()
    _add_test_routes(app)
    for peer in ("172.20.0.3", "203.0.113.9"):
        async with _client(app, peer=peer) as client:
            response = await client.get(
                "/__test/whoami", headers={"x-forwarded-for": "198.51.100.7"}
            )
        assert response.json() == {"host": peer}


@pytest.mark.req("AC-PLAT-10", "SR-18", "SR-41")
async def test_create_served_app_configures_logging_first(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []
    built = Settings(env="ci", trusted_proxy_cidrs="172.20.0.0/16")

    def fake_configure_logging() -> None:
        calls.append("configure_logging")

    def fake_settings() -> Settings:
        calls.append("Settings")
        return built

    real_create_app = main_module.create_app
    received: list[Settings | None] = []

    def spy_create_app(
        settings: Settings | None = None, health_checks: HealthChecks | None = None
    ) -> FastAPI:
        received.append(settings)
        return real_create_app(settings=settings, health_checks=_stub())

    monkeypatch.setattr(main_module, "configure_logging", fake_configure_logging)
    monkeypatch.setattr(main_module, "Settings", fake_settings)
    monkeypatch.setattr(main_module, "create_app", spy_create_app)
    app = main_module.create_served_app()
    assert calls == ["configure_logging", "Settings"]
    assert received == [built]
    assert received[0] is built
    assert isinstance(app, AegisApp)
    _add_test_routes(app)
    async with _client(app, peer="172.20.0.3") as client:
        response = await client.get("/__test/whoami", headers={"x-forwarded-for": "198.51.100.7"})
    assert response.json() == {"host": "198.51.100.7"}


@pytest.mark.req("SR-18", "SR-41")
def test_create_served_app_with_bad_settings_logs_type_only_and_exits_3(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from structlog.testing import capture_logs

    bad = "SYNTHMARK-not-a-cidr"
    monkeypatch.setenv("AEGIS_ENV", "ci")
    monkeypatch.setenv("AEGIS_TRUSTED_PROXY_CIDRS", bad)
    monkeypatch.setattr(main_module, "configure_logging", lambda: None)
    with capture_logs() as logs, pytest.raises(SystemExit) as info:
        main_module.create_served_app()
    assert info.value.code == 3
    invalid = [e for e in logs if e["event"] == "settings_invalid"]
    assert len(invalid) == 1
    entry = invalid[0]
    assert entry["log_level"] == "error"
    assert entry["error_type"] == "ValidationError"
    assert entry["errors"]
    assert all(set(item) == {"loc", "type"} for item in entry["errors"])
    assert bad not in repr(logs)
    assert "SYNTHMARK" not in repr(logs)


def _marked(suffix: str) -> str:
    """Built at run time: a logged frame prints source lines, never this value."""
    return "".join(["SYNTH", "MARK-", suffix])


def _chained_error() -> RuntimeError:
    error = RuntimeError(_marked("life"))
    error.__cause__ = KeyError(_marked("chain"))
    return error


def _app_failing_in(phase: str, make_error: Callable[[], BaseException]) -> FastAPI:
    app = create_app(health_checks=_stub())

    def fail_in(step: str) -> None:
        if step == phase:
            raise make_error()

    @asynccontextmanager
    async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
        fail_in("startup")
        yield
        fail_in("shutdown")

    app.router.lifespan_context = lifespan
    return app


async def _run_lifespan(app: FastAPI, sent: list[Message]) -> None:
    """Raw ASGI: one startup and one shutdown event; what the app sends goes to ``sent``."""
    events: list[Message] = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]

    async def receive() -> Message:
        return events.pop(0)

    async def send(message: Message) -> None:
        sent.append(message)

    await app({"type": "lifespan", "asgi": {"version": "3.0"}, "state": {}}, receive, send)


def _logged(buf: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in buf.getvalue().splitlines() if line]


@pytest.mark.req("SR-18", "TC-SEC-23")
@pytest.mark.parametrize("phase", ["startup", "shutdown"])
async def test_lifespan_failure_is_sent_and_logged_without_exception_text(
    phase: str, capsys: pytest.CaptureFixture[str]
) -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    error = _chained_error()
    sent: list[Message] = []
    with pytest.raises(RuntimeError) as info:
        await _run_lifespan(_app_failing_in(phase, lambda: error), sent)
    assert info.value is error
    assert sent[-1] == {"type": f"lifespan.{phase}.failed", "message": f"lifespan {phase} failed"}
    (line,) = _logged(buf)
    assert line["event"] == "lifespan_failed"
    assert line["level"] == "error"
    assert line["phase"] == phase
    assert line["error_type"] == "RuntimeError"
    assert line["exception"].endswith("RuntimeError")
    captured = capsys.readouterr()
    assert "SYNTHMARK" not in buf.getvalue() + captured.out + captured.err + repr(sent)


@pytest.mark.req("SR-18", "TC-SEC-23")
@pytest.mark.parametrize("phase", ["startup", "shutdown"])
async def test_lifespan_failure_is_type_only_without_configure_logging(
    phase: str, capsys: pytest.CaptureFixture[str]
) -> None:
    """In-process callers of ``create_app`` have structlog's default renderer."""
    structlog.reset_defaults()
    with pytest.raises(RuntimeError):
        await _run_lifespan(_app_failing_in(phase, _chained_error), [])
    captured = capsys.readouterr()
    output = captured.out + captured.err
    assert "SYNTHMARK" not in output
    for expected in ("lifespan_failed", "error_type", "RuntimeError"):
        assert expected in output


@pytest.mark.req("SR-18", "TC-SEC-23")
@pytest.mark.parametrize(
    "make_error",
    [
        lambda: asyncio.CancelledError(_marked("cancel")),
        lambda: KeyboardInterrupt(_marked("interrupt")),
        lambda: SystemExit(_marked("exit")),
        lambda: BaseExceptionGroup(
            "g", [BaseExceptionGroup("n", [asyncio.CancelledError()]), KeyboardInterrupt()]
        ),
    ],
    ids=["cancelled", "keyboard-interrupt", "system-exit", "group-of-those"],
)
async def test_lifespan_control_flow_exceptions_are_reraised_and_not_logged(
    make_error: Callable[[], BaseException],
) -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    error = make_error()
    sent: list[Message] = []
    with pytest.raises(type(error)) as info:
        await _run_lifespan(_app_failing_in("startup", lambda: error), sent)
    assert info.value is error
    assert sent == [{"type": "lifespan.startup.failed", "message": "lifespan startup failed"}]
    assert buf.getvalue() == ""


@pytest.mark.req("SR-18")
async def test_lifespan_task_cancellation_is_propagated_and_not_logged() -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    entered = asyncio.Event()
    app = create_app(health_checks=_stub())

    @asynccontextmanager
    async def hanging(_app: FastAPI) -> AsyncIterator[None]:
        entered.set()
        await asyncio.Event().wait()
        yield

    app.router.lifespan_context = hanging
    task = asyncio.create_task(_run_lifespan(app, []))
    await entered.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert buf.getvalue() == ""


@pytest.mark.req("SR-18")
async def test_lifespan_group_holding_an_ordinary_error_is_logged() -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    error = BaseExceptionGroup("g", [asyncio.CancelledError(), RuntimeError(_marked("mixed"))])
    with pytest.raises(BaseExceptionGroup):
        await _run_lifespan(_app_failing_in("startup", lambda: error), [])
    (line,) = _logged(buf)
    assert line["event"] == "lifespan_failed"
    assert line["error_type"] == "BaseExceptionGroup"
    assert "SYNTHMARK" not in buf.getvalue()


@pytest.mark.req("SR-18")
async def test_successful_lifespan_messages_pass_unchanged() -> None:
    buf = io.StringIO()
    configure_logging(stream=buf)
    sent: list[Message] = []
    await _run_lifespan(create_app(health_checks=_stub()), sent)
    assert sent == [{"type": "lifespan.startup.complete"}, {"type": "lifespan.shutdown.complete"}]
    assert buf.getvalue() == ""


@pytest.mark.req("SR-18")
@pytest.mark.parametrize("injected", [True, False], ids=["injected-checks", "owned-resources"])
async def test_lifespan_installs_the_asyncio_handler_before_resources_start(
    injected: bool, monkeypatch: pytest.MonkeyPatch
) -> None:
    seen: list[object] = []

    def record_handler(_self: object = None) -> None:
        seen.append(asyncio.get_running_loop().get_exception_handler())

    async def close(_self: object) -> None:
        record_handler()

    monkeypatch.setattr(ReadinessResources, "start", record_handler)
    monkeypatch.setattr(ReadinessResources, "aclose", close)
    app = create_app(health_checks=_stub() if injected else None)
    sent: list[Message] = []
    await _run_lifespan(app, sent)
    assert sent[0] == {"type": "lifespan.startup.complete"}
    assert asyncio.get_running_loop().get_exception_handler() is handle_asyncio_exception
    assert seen == ([] if injected else [handle_asyncio_exception] * 2)


@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    ("variable", "value"),
    [
        ("AEGIS_TRUSTED_PROXY_CIDRS", "SYNTHMARK-not-a-cidr"),
        ("AEGIS_DATABASE_PASSWORD_FILE", "/nonexistent/SYNTHMARK-secret-file"),
    ],
)
def test_settings_invalid_names_the_failing_variable_and_no_value(
    variable: str, value: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AEGIS_ENV", "ci")
    monkeypatch.setenv(variable, value)
    buf = io.StringIO()
    monkeypatch.setattr(main_module, "configure_logging", lambda: configure_logging(stream=buf))
    with pytest.raises(SystemExit):
        main_module.create_served_app()
    (line,) = _logged(buf)
    assert line["event"] == "settings_invalid"
    assert line["errors"] == [{"loc": [], "type": f"{variable.lower()}_invalid"}]
    assert "SYNTHMARK" not in buf.getvalue()
    assert "/nonexistent" not in buf.getvalue()


@pytest.mark.req("SR-18")
async def test_lifespan_error_without_a_failure_message_keeps_its_phase() -> None:
    """Starlette sends no ``failed`` message when sending ``shutdown.complete`` raises."""
    buf = io.StringIO()
    configure_logging(stream=buf)
    events: list[Message] = [{"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}]

    async def receive() -> Message:
        return events.pop(0)

    async def send(message: Message) -> None:
        if message["type"] == "lifespan.shutdown.complete":
            raise OSError(_marked("send"))

    app = create_app(health_checks=_stub())
    with pytest.raises(OSError, match="send"):
        await app({"type": "lifespan", "asgi": {"version": "3.0"}, "state": {}}, receive, send)
    (line,) = _logged(buf)
    assert line["event"] == "lifespan_failed"
    assert line["phase"] == "shutdown"
    assert line["error_type"] == "OSError"
    assert "SYNTHMARK" not in buf.getvalue()
