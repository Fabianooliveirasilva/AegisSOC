# S1-T09 Security Middleware Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** Approved by the maintainer 2026-11-27, with D-13 (recorded in docs/DECISIONS.md).

**Goal:** Add the application-side security middleware (body size limit, trusted proxy, API security headers), and close the two logging findings the maintainer assigned to S1-T09 (S1-T05-SEC-02, S1-T03-SEC-01, plus the S1-T04-SEC-12 residual that rides on the same fix).

**Architecture:** Each control is a small pure-ASGI middleware in its own `core/` module, in the style of `core/request_id.py`. `create_app` returns an `AegisApp` (a `FastAPI` subclass) whose `build_middleware_stack()` wraps Starlette's stack in two layers outside `ServerErrorMiddleware`: security headers (so even the generic 500 carries them), then an error guard that stops the re-raised exception reaching uvicorn. `configure_logging` also routes stdlib and uvicorn logging through the same JSON and redaction chain, and a new `create_served_app()` factory calls it before building the app.

**Tech Stack:** Python 3.12, FastAPI 0.165.0, Starlette 1.10.0, uvicorn 0.54.0, structlog 26.1.0 (`structlog.stdlib.ProcessorFormatter`), stdlib `ipaddress`. No new dependency.

**Spec:** [docs/sprints/SPRINT_01.md §S1-T09](../../sprints/SPRINT_01.md) (including the carried findings), [SECURITY.md](../../../SECURITY.md) SR-18, SR-20, SR-22, SR-41, [docs/TEST_PLAN.md](../../TEST_PLAN.md) TC-SEC-20, TC-SEC-21, TC-SEC-22, [docs/security/reviews/open-findings.md](../../security/reviews/open-findings.md) rows S1-T03-SEC-01, S1-T04-SEC-12, S1-T05-SEC-02, protocol row S1-T09 in [docs/SPRINT_01_EXECUTION_PROTOCOL.md](../../SPRINT_01_EXECUTION_PROTOCOL.md).

## Decisions for the maintainer (before any code)

**D-13 (proposed): S1-T09 scope.** The protocol lists `core/security_headers.py`, the `core/` middleware modules, `main.py` wiring and tests. The carried findings and SR-41 also need:
1. `core/config.py`: a new setting `AEGIS_TRUSTED_PROXY_CIDRS`.
2. `core/logging.py`: route stdlib/uvicorn logging through the JSON and redaction chain (option (a) of S1-T03-SEC-01).
3. `core/errors.py`: docstring only (the "false docstring" named in S1-T03-SEC-01).
4. `docs/DEPLOYMENT.md`: the default of `AEGIS_TRUSTED_PROXY_CIDRS` (empty = trust no proxy).
5. `main.py`: an `AegisApp(FastAPI)` subclass that overrides `build_middleware_stack()`. This is the only way to place a layer outside Starlette's `ServerErrorMiddleware`, which is where the traceback re-raise starts. It is not a component or boundary change, so I propose no ADR.

**Carried into S1-T12** (I add these to SPRINT_01 §S1-T12 once you approve):
- The api command is `uvicorn aegissoc.main:create_served_app --factory --no-proxy-headers --lifespan on`. With uvicorn's default `--proxy-headers`, uvicorn rewrites the client address from `X-Forwarded-For` before the app sees it, for peers in `FORWARDED_ALLOW_IPS` (default `127.0.0.1`). That would bypass SR-41.
- Compose sets `AEGIS_TRUSTED_PROXY_CIDRS` to the edge network's CIDR.

**Not in this plan:**
- S1-T03-SEC-02 (query string in the access log): S1-T12 `--no-access-log`.
- S1-T03-SEC-03/07/17 (denylist gaps): still waiting for your decision, due before Sprint 1 closes.
- QA-S1T03-008 already has a test (`test_core_errors.py`: one `x-request-id` on the bodyless 204). QA can close it at validation.

## Global Constraints

- Body limit: **1 MiB default (1048576 bytes)**, enforced at the app (SR-22). Route overrides come later (S2 ingest, S4 uploads 10 MiB, IOC import 5 MiB) and are not built now.
- Proxy headers (`X-Forwarded-For`, `X-Forwarded-Proto`) are honoured **only** when the TCP peer is in `AEGIS_TRUSTED_PROXY_CIDRS` (SR-41).
- App-set API headers: `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` on every HTTP response. The full SR-20 set is the edge's (S1-T12).
- Every 4xx/5xx is `application/problem+json` with `request_id` and an `X-Request-ID` header (AC-PLAT-10). The 413 slug is `payload-too-large` (API_SPECIFICATION §1.3).
- Logs: JSON lines through `redact_sensitive`. Exceptions keep frames and type, never the message (SR-18).
- Middleware order, outer to inner: `SecurityHeadersMiddleware` → `UnhandledErrorGuard` → [Starlette: `ServerErrorMiddleware`, telemetry, FastAPI body limit (unset)] → `RequestIdMiddleware` → `TrustedProxyMiddleware` → `BodySizeLimitMiddleware` → `ExceptionMiddleware` → routes. This follows the comment in `main.py`: S1-T09 middleware sits inside the request-id layer.
- Pure ASGI only (no `BaseHTTPMiddleware`). No new dependency. Every test carries `@pytest.mark.req(...)`.
- The implementer never edits `qa/`. The strict xfail for QA-S1T05-003 in `qa/api/health_s1t05/` will start to XPASS (and fail) after Task 5. QA flips it during validation.

## Review Focus

1. **IPv4-mapped IPv6 addresses** (`::ffff:10.0.0.2`) as peer or `X-Forwarded-For` entry: compared as IPv4, so a trusted edge on a dual-stack socket is recognised. Test in Task 2.
2. **Malformed `X-Forwarded-For` from a trusted peer** (`garbage`, `1.2.3.4:5678`, `[::1]`, empty element `1.2.3.4,,5.6.7.8`, more than 32 hops): the client stays the peer, the request is served normally (no 500), and the raw value is never logged. Test in Task 2.
3. **Body exactly at the limit vs one byte over**, with `Content-Length` and chunked: 1048576 bytes → served; 1048577 → 413 problem+json with `X-Request-ID`. Test in Task 3, over the wire in Task 8.
4. **Cancellation and late failures**: `asyncio.CancelledError` (client disconnect, shutdown) is never swallowed by the guard. An exception raised after the response started (a streaming body) is swallowed, logged with its type only, and leaves no traceback. Test in Task 5.
5. **Settings plumbing**: `create_app(health_checks=...)` without `settings` (tests) trusts no proxy. `create_served_app()` with `AEGIS_TRUSTED_PROXY_CIDRS` set honours it. Calling `configure_logging()` twice produces each line once. Test in Tasks 6 and 7.

---

### Task 1: `AEGIS_TRUSTED_PROXY_CIDRS` setting

**Files:**
- Modify: `apps/api/src/aegissoc/core/config.py`
- Modify: `docs/DEPLOYMENT.md` (default column of `AEGIS_TRUSTED_PROXY_CIDRS`: `""` (no proxy trusted); compose sets the edge CIDR in S1-T12)
- Test: `apps/api/tests/unit/core/test_core_config.py`

**Interfaces:**
- Produces: `Settings.trusted_proxy_cidrs: str = ""` (comma-separated, read from `AEGIS_TRUSTED_PROXY_CIDRS`) and the property `Settings.trusted_proxy_networks -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]`, parsed once by a validator into a private attribute.

- [ ] **Step 1: Write the failing tests** (`@pytest.mark.req("SR-41")`)
  - `test_trusted_proxy_cidrs_default_trusts_nobody`: `Settings(env="ci").trusted_proxy_networks == ()`.
  - `test_trusted_proxy_cidrs_parses_comma_separated_v4_and_v6`: `"172.20.0.0/16, 10.0.0.5 ,fd00::/8"` → `(IPv4Network("172.20.0.0/16"), IPv4Network("10.0.0.5/32"), IPv6Network("fd00::/8"))`.
  - `test_trusted_proxy_cidrs_refuses_invalid_entries`, parametrised over `"not-an-ip"`, `"10.0.0.1/33"`, `"10.0.0.1/24"` (host bits set, `strict=True`), `"10.0.0.0/8,"` (empty element), `"0.0.0.0/0"`, `"::/0"`: `pytest.raises(ValidationError)`, and the message names `AEGIS_TRUSTED_PROXY_CIDRS`.
- [ ] **Step 2: Run, expect FAIL**: `cd apps/api && uv run pytest tests/unit/core/test_core_config.py -k trusted_proxy -v` → `AttributeError`/`ValidationError` (extra field forbidden).
- [ ] **Step 3: Implement** the field, a `field_validator` that splits on `,`, strips, uses `ipaddress.ip_network(entry, strict=True)` and refuses prefix length 0 (a catch-all would trust every peer), plus the property. Keep `extra="forbid"`.
- [ ] **Step 4: Run, expect PASS**, plus the whole of `tests/unit/core/test_core_config.py`.
- [ ] **Step 5: Commit** `feat(core): AEGIS_TRUSTED_PROXY_CIDRS setting (S1-T09, SR-41)`.

### Task 2: Trusted proxy middleware

**Files:**
- Create: `apps/api/src/aegissoc/core/trusted_proxy.py`
- Test: `apps/api/tests/unit/core/test_core_trusted_proxy.py`

**Interfaces:**
- Consumes: the networks from Task 1 (passed in, no `Settings` import here).
- Produces: `class TrustedProxyMiddleware` with `__init__(self, app: ASGIApp, trusted: Sequence[IPv4Network | IPv6Network]) -> None`; constants `MAX_FORWARDED_HOPS = 32` and `STRIPPED_HEADERS = frozenset({b"forwarded", b"x-forwarded-for", b"x-forwarded-proto", b"x-forwarded-host", b"x-real-ip"})`.

Behaviour, for `http` and `websocket` scopes (anything else passes through):
1. Peer = `scope["client"][0]`, normalised (an IPv4-mapped IPv6 address becomes its IPv4 address). If there is no client, the peer is not an IP, or it is not in `trusted`, the peer is untrusted.
2. If the peer is trusted, join every `x-forwarded-for` header line in order with `,`, split on `,` and strip each element. If any element is empty or not a bare IP address (`ipaddress.ip_address`, so ports and brackets fail), or there are more than `MAX_FORWARDED_HOPS` elements, ignore the header and log `proxy_header_ignored` with `reason` and `hops` only, never the value. Otherwise walk from the right and skip trusted addresses. The first untrusted address is the client; if all are trusted, the leftmost is. Set `scope["client"] = (client, 0)`.
3. If the peer is trusted and there is exactly one `x-forwarded-proto` line whose stripped, lower-cased value is `http` or `https`, set `scope["scheme"]` to it (`ws`/`wss` for websocket scopes). Otherwise leave `scheme` unchanged.
4. Always pass the app a copy of the scope with `STRIPPED_HEADERS` removed, trusted peer or not, so no handler can read a raw forwarding header.

- [ ] **Step 1: Write the failing tests** (`@pytest.mark.req("SR-41")`, `@pytest.mark.req("TC-SEC-21")`), driving the middleware around a tiny echo ASGI app that records the scope it receives. Each test names its assertion:
  - `test_untrusted_peer_ignores_forwarded_for_and_proto`: peer `203.0.113.9`, trusted `172.20.0.0/16`, XFF `198.51.100.7`, XFP `https` → client `("203.0.113.9", <original port>)`, scheme `http`.
  - `test_trusted_peer_uses_rightmost_untrusted_hop`: peer `172.20.0.3`, XFF `198.51.100.7, 172.20.0.9` → client `("198.51.100.7", 0)`.
  - `test_spoofed_leftmost_hop_is_not_believed`: peer `172.20.0.3`, XFF `10.9.9.9, 198.51.100.7` → client `198.51.100.7`.
  - `test_repeated_forwarded_for_lines_are_joined_in_order`: two XFF lines `198.51.100.1` and `198.51.100.7` → client `198.51.100.7`.
  - `test_all_hops_trusted_uses_leftmost`: XFF `172.20.0.8, 172.20.0.9` → client `172.20.0.8`.
  - `test_trusted_peer_sets_scheme_from_single_proto`: XFP `HTTPS ` → scheme `https`. Parametrised negatives: `"https, http"`, two lines, `"ftp"`, `""` → scheme unchanged.
  - `test_malformed_forwarded_for_keeps_peer` (Review Focus 2), parametrised: `"garbage"`, `"1.2.3.4:5678"`, `"[::1]"`, `"1.2.3.4,,5.6.7.8"`, 33 hops → client stays the peer, and a captured log (`structlog.testing.capture_logs`) has one `proxy_header_ignored` entry whose values do not contain the header text.
  - `test_ipv4_mapped_peer_and_hops_are_normalised` (Review Focus 1): peer `::ffff:172.20.0.3`, XFF `::ffff:198.51.100.7` → client `198.51.100.7`.
  - `test_forwarding_headers_are_stripped_for_every_peer`: for a trusted and an untrusted peer, none of `STRIPPED_HEADERS` reaches the app; other headers are untouched and keep their order.
  - `test_no_client_and_lifespan_scope_pass_through`: `client=None` → no rewrite; a `lifespan` scope reaches the app unchanged.
- [ ] **Step 2: Run, expect FAIL**: `uv run pytest tests/unit/core/test_core_trusted_proxy.py -v` → `ModuleNotFoundError`.
- [ ] **Step 3: Implement** `TrustedProxyMiddleware` as specified above. Do not mutate the caller's scope: pass `{**scope, "headers": filtered, ...}` down.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(core): trusted proxy middleware (S1-T09, SR-41, TC-SEC-21)`.

### Task 3: Body size limit middleware

**Files:**
- Create: `apps/api/src/aegissoc/core/body_limit.py`
- Test: `apps/api/tests/unit/core/test_core_body_limit.py`

**Interfaces:**
- Consumes: `core.errors.problem_response(request, *, status, detail, extensions=None, headers=None)`. It needs `scope["state"]["request_id"]`, which `RequestIdMiddleware` sets further out.
- Produces: `DEFAULT_MAX_BODY_BYTES = 1_048_576`; `class PayloadTooLarge(starlette.exceptions.HTTPException)` with `__init__(self, limit: int)`, status 413, detail `f"The request body exceeds the limit of {limit} bytes."`; `class BodySizeLimitMiddleware` with `__init__(self, app: ASGIApp, max_body_bytes: int = DEFAULT_MAX_BODY_BYTES) -> None` (refuses a negative or bool limit with `ValueError`).

Behaviour (http scopes only):
1. If a parseable `Content-Length` is over the limit, send `problem_response(Request(scope), status=413, detail=...)` without calling the app.
2. Otherwise wrap `receive`. Once the running total of `http.request` body bytes passes the limit, raise `PayloadTooLarge`. It is an `HTTPException`, so FastAPI's body parsing re-raises it (`except HTTPException: raise` in `fastapi/routing.py`) instead of turning it into a 400. The installed handler then renders a 413 problem.
3. If `PayloadTooLarge` still escapes to this middleware (raised outside routing): send the same 413 problem if the response has not started, otherwise re-raise.

- [ ] **Step 1: Write the failing tests** (`@pytest.mark.req("SR-22")`, `@pytest.mark.req("TC-SEC-22")`, `@pytest.mark.req("AC-PLAT-10")`), using `create_app`-free apps: a minimal `FastAPI()` with `install_error_handlers`, `RequestIdMiddleware` outside and this middleware inside, plus a `POST /echo` route that reads `await request.body()` and returns its length, all served over `httpx.ASGITransport`.
  - `test_body_at_the_limit_is_accepted` (Review Focus 3): 1048576 bytes → 200, length 1048576.
  - `test_content_length_over_the_limit_is_refused_before_the_app_runs`: 1048577 bytes → 413, `content-type: application/problem+json`, body `type` ends with `/payload-too-large`, `detail == "The request body exceeds the limit of 1048576 bytes."`, `request_id` equals the `X-Request-ID` header, and a route spy shows the handler was **not** called.
  - `test_chunked_body_over_the_limit_is_refused`: request body as an async generator (no `Content-Length`), 1048577 bytes in 64 KiB chunks → 413 problem as above, and the generator stopped being consumed shortly after the limit (at most one chunk read past it).
  - `test_handler_that_never_reads_the_body_is_not_refused_on_chunked`: route that ignores the body, chunked 2 MiB → 200 (the limit counts what is read; `Content-Length` requests are refused up front).
  - `test_body_limit_is_not_turned_into_400_by_fastapi`: a route with a Pydantic body model, 2 MiB JSON sent chunked → 413, not 400 or 422.
  - `test_custom_limit_and_invalid_limits`: `max_body_bytes=10` → an 11-byte body gives 413; `-1` and `True` raise `ValueError`.
- [ ] **Step 2: Run, expect FAIL** (`ModuleNotFoundError`).
- [ ] **Step 3: Implement** `PayloadTooLarge` and `BodySizeLimitMiddleware` as specified.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(core): request body size limit, 1 MiB default (S1-T09, SR-22, TC-SEC-22)`.

### Task 4: API security headers middleware

**Files:**
- Modify: `apps/api/src/aegissoc/core/security_headers.py` (replaces the skeleton docstring)
- Test: `apps/api/tests/unit/core/test_core_security_headers.py`

**Interfaces:**
- Produces: `API_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = ((b"cache-control", b"no-store"), (b"x-content-type-options", b"nosniff"))`; `class SecurityHeadersMiddleware` with `__init__(self, app: ASGIApp) -> None`. On every `http.response.start` it removes any header with the same name (case-insensitive) and appends these values. Other scopes pass through.

- [ ] **Step 1: Write the failing tests** (`@pytest.mark.req("SR-20")`, `@pytest.mark.req("AC-PLAT-11")`):
  - `test_headers_added_to_success_error_and_bodyless_responses`: 200 JSON, 404 problem, 204 → each has exactly one `cache-control: no-store` and one `x-content-type-options: nosniff`.
  - `test_handler_values_are_replaced_not_duplicated`: a route that sets `Cache-Control: public, max-age=600` and `X-Content-Type-Options: other` → one header each, with our values.
  - `test_other_headers_and_body_untouched`, `test_non_http_scopes_pass_through` (lifespan).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `feat(core): API security headers set by the app (S1-T09, SR-20)`.

### Task 5: Unhandled-error guard (S1-T03-SEC-01)

**Files:**
- Create: `apps/api/src/aegissoc/core/error_guard.py`
- Modify: `apps/api/src/aegissoc/core/errors.py` (module docstring only: the last bullet now names the guard and `configure_logging` as what keeps the message out of server logs)
- Test: `apps/api/tests/unit/core/test_core_error_guard.py`

**Interfaces:**
- Consumes: `core.errors.problem_response`, `core.logging.get_logger`.
- Produces: `class UnhandledErrorGuard` with `__init__(self, app: ASGIApp) -> None`. Meant to wrap the whole Starlette stack (Task 7).

Behaviour (http scopes; other scopes pass through untouched):
- Track whether `http.response.start` was sent.
- On `Exception` (never `BaseException`): log `unhandled_exception_escaped` at error level with `error_type`, `path`, `request_id` (from `scope["state"]`, if present) and `response_started` only. No `exc_info`, no message. If the response has not started, send `problem_response(Request(scope), status=500, detail="An internal error occurred.")`. In both cases return normally, so uvicorn has nothing to log.

- [ ] **Step 1: Write the failing tests** (`@pytest.mark.req("SR-18")`, `@pytest.mark.req("TC-SEC-20")`, `@pytest.mark.req("AC-PLAT-10")`). Use a FastAPI app with `install_error_handlers` and `RequestIdMiddleware`, wrapped in the guard, and drive the wrapped ASGI callable directly with a recording `send` (no httpx, which would hide a re-raise):
  - `test_exception_reraised_by_starlette_does_not_escape`: route raises `RuntimeError("SYNTHMARK-secret")` → the wrapped call returns without raising; the recorded response is a 500 problem with `X-Request-ID`; `capture_logs` holds `unhandled_exception_escaped` with `error_type == "RuntimeError"` and `response_started is True`, and no log value contains `SYNTHMARK`.
  - `test_exception_after_response_start_is_swallowed` (Review Focus 4): a `StreamingResponse` whose generator raises after the first chunk → no exception escapes; `response_started is True`; no second `http.response.start` was sent.
  - `test_cancelled_error_propagates` (Review Focus 4): route raises `asyncio.CancelledError` → `pytest.raises(asyncio.CancelledError)`.
  - `test_guard_sends_500_if_nothing_was_sent`: an inner ASGI app (not Starlette) that raises before sending → one 500 problem+json with `request_id`.
  - `test_lifespan_scope_passes_through`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement** the guard and correct the docstring.
- [ ] **Step 4: Run, expect PASS.**
- [ ] **Step 5: Commit** `fix(core): stop re-raised exceptions reaching the server log (S1-T03-SEC-01, SR-18)`.

### Task 6: Stdlib and uvicorn logs through the JSON chain (S1-T05-SEC-02, S1-T04-SEC-12)

**Files:**
- Modify: `apps/api/src/aegissoc/core/logging.py`
- Test: `apps/api/tests/unit/core/test_core_logging.py`

**Interfaces:**
- Produces: `configure_logging(level: str = "INFO", stream: TextIO | None = None) -> None`, same signature. In addition to configuring structlog, it now installs one handler on the stdlib root logger, writing to the same stream through `structlog.stdlib.ProcessorFormatter`: `foreign_pre_chain` = `merge_contextvars`, `add_log_level`, `structlog.stdlib.add_logger_name`, `TimeStamper(fmt="iso", utc=True)`, then processors `ProcessorFormatter.remove_processors_meta`, `render_exception`, `redact_sensitive`, `JSONRenderer()`. It sets the root level, and for `_TAKEN_OVER = ("uvicorn", "uvicorn.error", "uvicorn.access")` it clears the handlers and sets `propagate = True`. Idempotent: only the handler it installed earlier is replaced (marked with a private handler subclass), so pytest's capture handler and others stay.

- [ ] **Step 1: Write the failing tests** (`@pytest.mark.req("SR-18")`, `@pytest.mark.req("TC-SEC-23")`), each writing to an `io.StringIO` and restoring the logging state in a fixture:
  - `test_stdlib_records_become_json_lines`: `logging.getLogger("uvicorn.error").error("boom %s", "x")` → one line that `json.loads` to a dict with `event == "boom x"`, `level == "error"`, `logger == "uvicorn.error"`, and `timestamp`.
  - `test_stdlib_exception_keeps_type_not_message`: `logger.error("Exception in ASGI application", exc_info=ValueError("SYNTHMARK-1"))` → the `exception` field contains `ValueError` and the frames; `SYNTHMARK` appears nowhere in the output.
  - `test_chained_exception_messages_are_not_logged` (S1-T04-SEC-12): raise `RuntimeError("outer")` from a cause `Exception("Failing row contains (SYNTHMARK-hash)")`, log it through stdlib and through structlog `exc_info=True` → `SYNTHMARK` absent from both outputs.
  - `test_stdlib_extra_with_sensitive_key_is_redacted`: `logger.warning("x", extra={"password": "SYNTHMARK-2"})` → absent.
  - `test_configure_logging_twice_emits_each_line_once` (Review Focus 5); `test_foreign_handlers_are_kept` (a pre-existing root handler still receives the record).
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.** Check the exact `ProcessorFormatter` and `add_logger_name` behaviour for foreign records in the installed structlog 26.1.0 (`structlog/stdlib.py`) before writing it.
- [ ] **Step 4: Run, expect PASS**, plus the full `tests/unit/core/test_core_logging.py`.
- [ ] **Step 5: Commit** `fix(core): route stdlib and uvicorn logs through the redaction chain (S1-T05-SEC-02, S1-T04-SEC-12, SR-18)`.

### Task 7: Wiring in `create_app` and the served factory

**Files:**
- Modify: `apps/api/src/aegissoc/main.py`
- Test: `apps/api/tests/unit/test_main_wiring.py` (new)

**Interfaces:**
- Consumes: Tasks 1 to 6.
- Produces:
  - `class AegisApp(FastAPI)`, overriding `build_middleware_stack(self) -> ASGIApp` to return `SecurityHeadersMiddleware(UnhandledErrorGuard(super().build_middleware_stack()))`.
  - `create_app(settings: Settings | None = None, health_checks: HealthChecks | None = None) -> FastAPI`: same signature, returns an `AegisApp`. If `settings` is None and `health_checks` is None, it builds `Settings()` once and uses it for both the readiness resources and the proxy list (no second parse). If `health_checks` is given without `settings`, no proxy is trusted. User middleware is added in this order: `BodySizeLimitMiddleware`, then `TrustedProxyMiddleware(trusted=...)`, then `RequestIdMiddleware` (last added = outermost). Update the existing order comment.
  - `create_served_app() -> FastAPI`: calls `configure_logging()` first, then `create_app(settings=Settings())`. This is the uvicorn `--factory` target for S1-T12.

- [ ] **Step 1: Write the failing tests** (`req`: `AC-PLAT-10`, `SR-20`, `SR-22`, `SR-41`), all with injected stub `HealthChecks`, over `httpx.ASGITransport(app=..., client=("203.0.113.9", 5000))`:
  - `test_middleware_order_is_as_specified`: walk `app.build_middleware_stack()` through the `.app` attributes and assert the class sequence from Global Constraints (only the classes we own, in order).
  - `test_generic_500_carries_security_headers_and_request_id`: route raising `RuntimeError` → 500 problem, one `X-Request-ID`, `cache-control: no-store`, `x-content-type-options: nosniff`.
  - `test_413_from_the_app_carries_request_id_and_security_headers`: `POST /api/v1/health/live` with a 1048577-byte body → 413 problem+json with `X-Request-ID` and both headers (the limit applies before routing, even on a GET-only route).
  - `test_health_routes_still_answer`: `/api/v1/health/live` → 200 with the security headers.
  - `test_injected_checks_without_settings_trust_no_proxy` (Review Focus 5): a test-only route echoing `request.client.host`, XFF `198.51.100.7` from peer `172.20.0.3` → host `172.20.0.3`.
  - `test_settings_proxy_list_is_honoured`: `create_app(settings=Settings(env="ci", trusted_proxy_cidrs="172.20.0.0/16"), health_checks=stub)` → host `198.51.100.7`.
  - `test_create_served_app_configures_logging_first`: monkeypatch `configure_logging` and `Settings` in `aegissoc.main` with recorders → call order `["configure_logging", "Settings"]`, and it returns an `AegisApp`.
- [ ] **Step 2: Run, expect FAIL.**
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run the whole backend gate**: `make lint typecheck test-unit` → all exit 0. Existing tests must pass unchanged. If one fails because it asserted the old stack, stop and report it; do not weaken it.
- [ ] **Step 5: Commit** `feat(api): wire security middleware and served app factory (S1-T09, AC-PLAT-10, SR-20, SR-22, SR-41)`.

### Task 8: Over-the-wire tests under real uvicorn

**Files:**
- Create: `apps/api/tests/integration/test_served_app.py` (no database needed; runs in `make test-integration` and in the migration cycle)
- Create: `apps/api/tests/integration/served_app_factory.py`: `build() -> FastAPI` calls `create_served_app()` and adds the test-only routes `/__test/client` (echoes `request.client.host` and `request.url.scheme`), `/__test/boom` (raises `RuntimeError("SYNTHMARK-boom")`), `/__test/log` (logs `password="SYNTHMARK-pw"`) and `POST /__test/echo` (reads the body, returns its length)

**Interfaces:**
- Consumes: `create_served_app` (Task 7). A fixture runs the production command shape as a subprocess: `uv run uvicorn served_app_factory:build --factory --app-dir tests/integration --host 127.0.0.1 --port <free port> --no-proxy-headers --lifespan on`, with uvicorn's default log config, so the test proves `configure_logging` takes over from it. The env is `AEGIS_ENV=ci` plus `AEGIS_TRUSTED_PROXY_CIDRS` per test. The fixture waits for `/api/v1/health/live`, captures stdout and stderr separately, and terminates the process on teardown (kill after 5 s).

- [ ] **Step 1: Write the tests** (`req`: `TC-SEC-20`, `TC-SEC-21`, `TC-SEC-22`, `SR-18`, `SR-22`, `SR-41`):
  - `test_unhandled_error_leaves_no_trace_on_stdout_or_stderr` (S1-T03-SEC-01's proposed TC-SEC-20 addition): GET `/__test/boom` → 500 problem; after a follow-up request on the same connection (which must still be served), neither stream contains `SYNTHMARK`, `Traceback` or `Exception in ASGI application`.
  - `test_app_log_lines_are_json_and_redacted` (S1-T05-SEC-02's proposed addition): every non-empty stdout/stderr line `json.loads` to a dict (uvicorn's startup lines included), and a route logging `password="SYNTHMARK-pw"` leaves no `SYNTHMARK`.
  - `test_forwarded_for_from_untrusted_peer_is_ignored` (TC-SEC-21): trusted CIDR `192.0.2.0/24` (not loopback) → XFF `198.51.100.7` → echoed host `127.0.0.1`.
  - `test_forwarded_for_from_trusted_peer_is_used`: trusted `127.0.0.1/32` → echoed `198.51.100.7` and scheme `https` with XFP `https`.
  - `test_body_over_limit_on_the_wire` (TC-SEC-22, Review Focus 3): raw socket; `Content-Length: 1048577` with the body → 413 problem+json with `X-Request-ID`; chunked 1048577 to a reading route → 413; exactly 1048576 → 200. The server process is still serving afterwards (a `/api/v1/health/live` → 200).
- [ ] **Step 2: Run**: `cd apps/api && uv run pytest tests/integration/test_served_app.py -v` → all pass (this task's tests are written against finished code, so a failure here is a defect in Tasks 2 to 7: fix there, rerun).
- [ ] **Step 3: Run the full cycle on a private project**: `AEGIS_TEST_PROJECT=aegissoc-dev18 make test-db-migrate-cycle` → exit 0, all integration tests pass (the T04 and T05 suites unchanged).
- [ ] **Step 4: Gates and evidence**: `make lint typecheck test-unit scan` and `cd apps/api && uv run bandit -r src` → all exit 0. Save each output as `qa/reports/sprint-01/evidence/EV-S01-T09-0NN-<name>.txt` (implementer evidence; QA owns `MANIFEST.md`).
- [ ] **Step 5: Commit** `test(api): served-app tests for proxy, body limit and log hygiene (TC-SEC-20, TC-SEC-21, TC-SEC-22)`.

---

## After the tasks (orchestrator, per HANDOFF §3 and D-10)

1. QA Engineer: independent validation of S1-T09 against AC-PLAT-10, AC-PLAT-11 (app part), SR-18, SR-20, SR-22, SR-41, TC-SEC-20, TC-SEC-21, TC-SEC-22. Pass it the diff only, not the implementer's conclusions. QA flips the QA-S1T05-003 strict xfail.
2. Security Reviewer: SR-41 spoofing attempts, body-limit bypasses (chunked, `Content-Length` lies, slow bodies), log hygiene under real uvicorn, re-verification of S1-T03-SEC-01, S1-T05-SEC-02 and S1-T04-SEC-12.
3. Fix rounds as needed. Then the PR6 description and the commit split, both for your approval.

Branch: `feat/S1-T09-security-middleware`, created from `a2e75b7` (on top of PR5, because it needs the T05 `main.py`). If PR5 changes in review, rebase onto it.
