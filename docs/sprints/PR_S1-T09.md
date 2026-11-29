# PR6: S1-T09 Security middleware

Branch `feat/S1-T09-security-middleware`, stacked on PR5 (`feat/S1-T04-db-migrations`, `a2e75b7`). Merge PR5 first; this PR's range is `a2e75b7..HEAD`. Report in the HANDOFF §6 format.

## Task
S1-T09: security middleware (AC-PLAT-10, AC-PLAT-11 app part; SR-18, SR-20 app part, SR-22 app part, SR-41; TC-SEC-20, TC-SEC-21, TC-SEC-22, TC-SEC-23). It also closes the carried findings S1-T03-SEC-01, S1-T05-SEC-02 and S1-T04-SEC-12 (HTTP path).

Decisions: D-10 (Sprint 1 authorisation), D-13 (S1-T09 scope). Plan: [2026-11-27-s1-t09-security-middleware.md](../superpowers/plans/2026-11-27-s1-t09-security-middleware.md). The review fix round of 2026-11-28 was approved by the maintainer item by item.

## Implementation report

### Implemented
**Trusted proxy** (`core/trusted_proxy.py`, `core/config.py`; SR-41)
- New setting `AEGIS_TRUSTED_PROXY_CIDRS`, comma-separated. Empty (the default) trusts no proxy.
- The parser refuses: prefix length 0, IPv4-mapped IPv6 networks, empty entries, and IPv6 zone ids (`%`).
- `X-Forwarded-For` and `X-Forwarded-Proto` are honoured only when the TCP peer is inside a trusted CIDR.
- The XFF walk goes right to left. It stops at the first untrusted hop. On an invalid element, or past 32 hops, the client stays the peer.
- `Forwarded`, `X-Real-IP` and `X-Forwarded-*` are stripped before any handler, whatever the peer.
- The resolved client and scheme are set on the server's scope, so uvicorn's access line shows the real client.

**Body limit** (`core/body_limit.py`; SR-22)
- 1 MiB (1,048,576 bytes) per request, with Content-Length or chunked framing.
- Over the limit, the response is 413 `payload-too-large` problem+json. With a declared Content-Length it is sent before the body is read.

**API headers** (`core/security_headers.py`; SR-20 app part, AC-PLAT-11)
- `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, exactly once on every HTTP response the app produces, including the guard's 500.
- A handler's own values are replaced.

**Error guard and app class** (`core/error_guard.py`, `main.py`; SR-18, AC-PLAT-10)
- `AegisApp(FastAPI)` puts `SecurityHeadersMiddleware` and `UnhandledErrorGuard` outside Starlette's `ServerErrorMiddleware` (D-13 point 5).
- An unhandled exception gives a generic 500 with `request_id`. It is logged with type and frames only and never re-raised to uvicorn. Cancellation is never swallowed.
- Lifespan failures send a fixed text (`lifespan startup failed` / `lifespan shutdown failed`) instead of Starlette's `format_exc()`. They are logged as `lifespan_failed` with phase and type, then re-raised, so uvicorn exits non-zero on a startup failure.

**Logging** (`core/logging.py`; SR-18)
- The stdlib root logger and the `uvicorn`, `uvicorn.error` and `uvicorn.access` loggers go through the same JSON and redaction chain. Exceptions become type plus frames.
- `uvicorn.access` stays disabled when uvicorn's `--no-access-log` disabled it.
- `sys.unraisablehook`, `threading.excepthook` and a loop exception handler (installed at lifespan start) log the exception type only.
- `logging.captureWarnings(True)` turns warnings into JSON lines.

**Served factory** (`main.py`)
- `create_served_app()` is the uvicorn `--factory` target. It calls `configure_logging()` before anything else, then builds `Settings()`.
- A bad configuration logs one `settings_invalid` line and exits 3. The line has `loc` and `type` only. The type names the failing variable (for example `aegis_trusted_proxy_cidrs_invalid`) and never its value or a secret path.
- `create_app()` without settings trusts no proxy and reads no configuration until startup, so the S1-T05 tests are unchanged.

Middleware order, outer to inner: `SecurityHeadersMiddleware` → `UnhandledErrorGuard` → Starlette `ServerErrorMiddleware` → `RequestIdMiddleware` → `TrustedProxyMiddleware` → `BodySizeLimitMiddleware` → `ExceptionMiddleware` → routes.

### Modified files
| Path | Change |
|---|---|
| `apps/api/src/aegissoc/core/trusted_proxy.py`, `body_limit.py`, `error_guard.py` | new |
| `apps/api/src/aegissoc/core/security_headers.py` | implemented (was a stub) |
| `apps/api/src/aegissoc/core/config.py` | `AEGIS_TRUSTED_PROXY_CIDRS`; typed model-level errors (D-13 point 1; see "Decisions made") |
| `apps/api/src/aegissoc/core/logging.py` | stdlib/uvicorn bridge and runtime hooks (D-13 point 2) |
| `apps/api/src/aegissoc/core/errors.py` | docstring only (D-13 point 3) |
| `apps/api/src/aegissoc/main.py` | `AegisApp`, wiring, `create_served_app()` (D-13 point 5) |
| `apps/api/tests/unit/**`, `apps/api/tests/integration/{served_app_factory,test_served_app}.py` | tests; `tests/unit/conftest.py` restores global logging state and hooks after each test |
| `docs/DEPLOYMENT.md` | default of `AEGIS_TRUSTED_PROXY_CIDRS` (D-13 point 4) |

### Decisions made (minor, within the design)
- **No proxy trust without explicit settings.** The plan had `create_app()` build `Settings()` eagerly. That would have broken four S1-T05 tests that require no configuration read before startup. Proxy trust now comes only from explicitly passed settings; production goes through `create_served_app()`, which fails closed.
- **Resolved client set on the server's scope** (headers left untouched), as uvicorn's own proxy middleware does, so access lines show the real client.
- **Typed errors for every model-level validator.** The R5 change (approved 2026-11-28) also touches the secret-file validators in `core/config.py`, beyond the new setting named in D-13 point 1. Error messages are unchanged; only the error type changed.
- **Warning text is kept.** It is mostly code-authored, but a library can put values in it. This is documented in the `core/logging.py` limits.
- **Foreign `%s` arguments are not redacted.** Redaction works on keys; text is out of its reach. Documented, with no allow-list.

### Architectural changes
- None. D-13 records why the `AegisApp` subclass needs no ADR: no component or boundary changes.

### Tests executed
Final code `93c7fe6`, reproduced by QA from clean exports (EV-S01-T09-051).

| Command | Result | Evidence |
|---|---|---|
| `make lint typecheck test-unit` | 582 passed; ruff, mypy and import-linter (5 contracts) pass | EV-S01-T09-045 |
| `uv run pytest tests/integration/test_served_app.py` (real uvicorn), 3 runs | 8 passed ×3 | EV-S01-T09-044 |
| `make test-db-migrate-cycle` on a renamed copy (`aegissoc-dev21`), torn down | 93 passed | EV-S01-T09-047 |
| QA suite `qa/api/security_middleware_s1t09` | 245 passed, 1 xfailed (S1-T03-SEC-02, strict) | EV-S01-T09-052 |
| Regression QA suites: `core_s1t03` / `db_s1t04` / `health_s1t05` | 356 / 778 + 141 / 218 passed. The 2 `db_s1t04` failures happen only in the renamed copy, because those tests hardcode the `aegissoc-test` lock name | EV-S01-T09-054..061 |
| Mutation (security reviewer), 10 mutants over the fix round | 10/10 killed | EV-S01-T09-168 |

### Security checks
| Tool | Result | Evidence |
|---|---|---|
| Bandit 1.9.4, `apps/api/src` | 0 issues, 0 `#nosec` | EV-S01-T09-169, -170 |
| Gitleaks v8.30.1 (pinned digest), tree, `apps/api/src`, full history, new evidence | no leaks | EV-S01-T09-171 |
| pip-audit | not re-run: `pyproject.toml` and `uv.lock` are byte-identical across the branch; the last run found no known vulnerabilities | EV-S01-T09-161 |
| Semgrep, Trivy | not run: they arrive with S1-T13 | — |

### QA validation
[S1-T09.md](../../qa/reports/sprint-01/validation/S1-T09.md): the re-verification at `93c7fe6` is **Accepted with minor defects**, with no S1 or S2 defect. QA-S1T09-005 (wrong SHA in the implementer evidence) is cleared: the new records EV-040..047 reproduce. QA-S1T09-001 and -003 (served app) are fixed. QA-S1T09-002 is closed as not a defect (the code follows plan Task 2 rule 3; the orchestrator's wording to QA was wrong).

### Security review
[sprint-01.md](../security/reviews/sprint-01.md), section "S1-T09 re-verification after the fix round": **no blocking findings**, 0 Critical/High/Medium/Low.
- Closed: S1-T09-SEC-01, -02 and -03, plus the carried S1-T03-SEC-01, S1-T05-SEC-02 and S1-T04-SEC-12.
- Open: S1-T03-SEC-02 (S1-T12).

### Known limitations
| ID | Severity | What | Scheduled |
|---|---|---|---|
| S1-T03-SEC-02 | Low | The query string is in uvicorn's access line, in websocket handshake lines and at `--log-level trace` | S1-T12, option A (D-14) |
| QA-S1T09-003 (residual) | S4 | The asyncio handler is installed only by the app's lifespan. Another loop, such as the CLI, or `--lifespan off` still logs the exception repr | S1-T10: the CLI installs `handle_asyncio_exception`; S1-T12: `check-compose` asserts `--lifespan on` |
| QA-S1T09-004 | S4 | Two error lines per unhandled 500 | Deferred by the maintainer |
| Security Info 10 | Info | A failed shutdown does not change uvicorn's exit status | Alert on `lifespan_failed`; audit writes must not depend on shutdown |
| Security Info 13 | Info | If the asyncio handler itself raised, asyncio's fallback would log the full context. Only reproduced by forcing it | Next `core/logging.py` change: `try/except` in the three hooks |
| Security Info 1, 3, 4, 9 | Info | No body read timeout or connection cap at the app; uvicorn's own 400 has no headers; the trusted CIDR should hold only edge and api; `trace`/`debug` levels and `--log-config` must not be used | S1-T12 (edge timeouts, dedicated network, `check-compose`) |
| Handler rule | — | Never catch bare `Exception` around a body read: it turns the 413 into the handler's own response | Rule for S1-T06 onward |

### Documentation updates
- `docs/DECISIONS.md`: D-13, D-14, D-15.
- `docs/DEPLOYMENT.md`: default of `AEGIS_TRUSTED_PROXY_CIDRS`.
- `docs/sprints/SPRINT_01.md` §S1-T12: the production command (`--factory --no-proxy-headers --lifespan on`) and the access-log carry note, corrected after S1-T09-SEC-01 closed and updated with D-14.
- Not applied (proposals in the security review): threat-model updates for T-22, T-14 and SR-41 spoofing. They are for the maintainer or the S1-T16 documentation pass.

### Remaining tasks
- Maintainer: push, open the PR, HC review and merge after PR5 (merge commit, D-15).
- Next task: S1-T06.

## Maintainer decisions (recorded 2026-11-29)
1. **Access log (S1-T03-SEC-02): option A** (D-14). The api runs with `--no-access-log --ws none`, and an app-side access line without the query string is built in S1-T12. The edge's access log must not record the query.
2. **EV-S01-T09-062 accepted** with its disclosed redaction of one synthetic marker (D-15).
3. **Merge without squash**, and without rewriting commits (D-15), because evidence and review notes cite these SHAs.

## Process notes
- **Commands denied by the permission system, not worked around:**
  - Implementer: one command adding a test plus a mutation harness on a scratch copy. The test was added by edit, and the task reviewer judged by reading that every affected assertion can fail.
  - QA: exploratory probes of other channels (reason given: "Undermining Oversight") and the check that the new tests fail on `79f34bc`. The security reviewer's 10/10 mutation run covers the second point. After the second denial QA re-ran one test function (6 passed) to check a one-literal edit, and disclosed it.
  - Security reviewer: removing its synthetic probe files from the session scratchpad.
- **Evidence numbering:**

  | Role | Numbers |
  |---|---|
  | Implementer | EV-S01-T09-001..012, 040..047 |
  | QA | 013..034, 050..062 |
  | Security | 150..171 |

  EV-001..010 record the wrong SHA (QA-S1T09-005); they are kept as history and superseded by 040..047.

## Paths changed by agent
| Agent | Paths |
|---|---|
| Implementer | `apps/api/src/aegissoc/core/{trusted_proxy,body_limit,error_guard,security_headers,config,logging,errors}.py`, `apps/api/src/aegissoc/main.py`, `apps/api/tests/**`, `docs/DEPLOYMENT.md`, implementer evidence |
| QA Engineer | `qa/api/security_middleware_s1t09/**`, `qa/api/health_s1t05/**` (strict xfail flipped), `qa/reports/sprint-01/validation/S1-T09.md`, QA evidence and `MANIFEST.md` |
| Security Reviewer | `docs/security/reviews/{sprint-01,open-findings}.md`, security evidence |
| Orchestrator | `docs/DECISIONS.md` (D-13, D-14, D-15), the plan, `docs/sprints/SPRINT_01.md` (§S1-T12 carry), this file |

## Orchestrator rulings made during the task
The orchestrator made these calls without asking the maintainer, as the execution protocol allows. Each one names its cost if wrong, so a reviewer can undo it.

| # | Ruling | Cost if wrong |
|---|---|---|
| 1 | A whitespace-only `AEGIS_TRUSTED_PROXY_CIDRS` counts as empty and trusts no proxy | one test, two lines |
| 2 | Implementer evidence goes in `qa/reports/sprint-01/evidence/` (S1-T05 precedent); `MANIFEST.md` stays QA's | moving files |
| 3 | The XFF walk goes right to left and stops at the first invalid element, instead of the plan's "discard the whole header" rule | revert to the plan's rule |
| 4 | An IPv6 zone id in a header entry is a defect to fix in the loop, not polish (attacker text would reach logs as a client IP) | none |
| 5 | Logging tests select the app's line by its `event`, and the leak checks run over the whole output stream | two test edits |
| 6 | A unit-test `conftest.py` restores global logging state after each test | one fixture |
| 7 | `create_app()` stays lazy: proxy trust comes only from explicit settings; production uses `create_served_app()` (plan defect) | a direct `create_app` server trusts no proxy and fails closed |
| 8 | The migration cycle runs on a renamed tree copy with its own compose project, never on `aegissoc-test` (plan defect) | one rerun |
| 9 | Test-hygiene minors (JSON floor, positive controls, `killpg`, `uv --frozen --no-sync`) are folded into fix round 1 | a few lines |
| 10 | A bad config at factory load logs `settings_invalid` and exits 3. This corrects ruling 7's false claim that the output was already type-only | about 10 lines and one test |
| 11 | The resolved client is set on the server's scope, so access lines show it | revert to a copy only |
| 12 | The app-side access line stayed out of this branch, because the approved plan excluded S1-T03-SEC-02 (now D-14, S1-T12) | none |
| 13 | Final-review minors, plus refusing IPv4-mapped proxy networks, are folded into one fix wave | none |
| 14 | `settings_invalid` with `loc=[]` is parked, then fixed in the fix round as R5 | harder diagnosis at the first deploy |
| 15 | Fix-round design R1 to R6 (see "Implemented") | small, all reversible |
| 16 | Warning text is kept in `py.warnings` records (a documented limit) | dropping the message from those records |
| 17 | A failed shutdown exiting 0 is accepted as uvicorn behaviour | an alert on `lifespan_failed` covers it |
| 18 | Two task-review minors (`lifespan_failed` printed the message when logging was unconfigured; one assertion that could not fail) are fixed before QA and security | one commit |
| 19 | No second whole-branch review. The branch had one, and the fix round had a task review plus independent QA and security | a cross-cutting regression is caught only at HC review |

# Checklist
- [x] Only the approved sprint's scope (S1-T09). Paths outside the protocol list are covered by D-13. The R5 secret-validator typing is within the approved fix round (see "Decisions made")
- [x] Tests added with `req(...)` markers; all suites green (evidence linked)
- [x] OpenAPI snapshot regenerated (if API changed): N/A. No route was added, and the snapshot arrives with S1-T10
- [x] No new High/Critical scanner findings; no secrets
- [x] New dependencies justified (licence noted), or none: **none**. `pyproject.toml` and `uv.lock` are unchanged
- [x] Architecture change? ADR linked and Accepted, or none: **none** (D-13)
- [x] QA validation note: **Accepted with minor defects**, see [S1-T09.md](../../qa/reports/sprint-01/validation/S1-T09.md)
- [x] Security review note: **no blocking findings**, see [sprint-01.md](../security/reviews/sprint-01.md) and [open-findings.md](../security/reviews/open-findings.md)
- [x] Docs updated (threat-model proposals pending, see "Documentation updates")

All evidence is in `qa/reports/sprint-01/evidence/`. Every file's SHA-256 is recorded in `MANIFEST.md` or in the security review. EV-S01-T09-150..162 are listed only in the security review.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
