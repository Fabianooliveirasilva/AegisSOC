# PR5: S1-T04 Database and migrations + S1-T05 Health

This PR carries two tasks on one branch (`feat/S1-T04-db-migrations`), as the maintainer decided: S1-T05 builds on the T04 database layer, and HC-3 is reviewed once, at this PR. Part 1 is the S1-T04 report and Part 2 the S1-T05 report, both in the HANDOFF §6 format. The checklist at the end covers both.

# Part 1: S1-T04

## Task
S1-T04 — Database and migrations (AC-PLAT-08; SR-16, SR-17; TC-SEC-19; audit correction B-5)

Decisions: D-10 (Sprint 1 authorisation), D-11 (scope of `core/config.py` and `Makefile`; sequential migration ids).

## Implementation report

### Implemented
**Database layer** (`apps/api/src/aegissoc/core/db.py`)
- Async engine: pool of 10 connections, `pool_timeout` 10 s, `pool_pre_ping`.
- Per-connection `statement_timeout` 15 s and `idle_in_transaction_session_timeout` 30 s.
- `hide_parameters=True`, so bound values never appear in error messages or logs.
- One transaction per request. It commits before the response starts.

**Configuration** (`apps/api/src/aegissoc/core/config.py`, in scope by D-11)
- Owner password file setting, used only by migrations.
- `AEGIS_DATABASE_URL` and `AEGIS_REDIS_URL` are checked against a query-parameter allow-list. Credentials and connection overrides in the query string are refused (SR-16).

**Migration `0001_platform`**
- `users` and `audit_log`, with CHECK constraints on username, e-mail, action format, actor type and outcome.
- Three triggers on `audit_log`, all `ENABLE ALWAYS`:
  - `audit_log_immutable` blocks UPDATE and DELETE.
  - `audit_log_no_truncate` blocks TRUNCATE.
  - `audit_log_insert_guard` assigns `id` and `occurred_at` on the server and rejects the reserved purge action.
- `aegis_purge_audit_before(cutoff)` refuses NULL and any cutoff inside the 90-day floor, and writes one summary row.
- Grants: `aegis_app` gets SELECT and INSERT only on `audit_log`, and no DELETE on `users`. `TEMPORARY` is revoked from PUBLIC.
- The migration aborts unless it runs as `aegis_owner`.
- The downgrade is guarded. It takes `ACCESS EXCLUSIVE` locks, refuses to drop data by default, and restores the pre-upgrade state.

**`Makefile`: `test-db-migrate-cycle`** (in scope by D-11)
- Runs upgrade → downgrade → upgrade plus the integration tests on the disposable test stack, then always tears it down.
- One lock covers the whole cycle. A second run, a manual `test-db-up`, or a manual `test-db-down` is refused while a cycle runs.
- The internal lock marker is trusted only when fd 9 is the held lock file.
- pytest and docker never inherit the lock.
- On INT, TERM or HUP the teardown still runs, shielded with `setsid`.

### Modified files
- `apps/api/src/aegissoc/core/db.py`: engine, session dependency, connection settings
- `apps/api/src/aegissoc/core/config.py`: owner password setting, URL allow-list
- `apps/api/src/aegissoc/migrations/env.py`, `script.py.mako`: migration environment and template
- `apps/api/src/aegissoc/migrations/versions/0001_platform.py`: new
- `apps/api/src/aegissoc/platform/auth/models.py`, `platform/audit/models.py`: `users` and `audit_log` models
- `Makefile`: `test-db-migrate-cycle` and the test-stack lock guard
- Tests: `apps/api/tests/integration/` (4 files plus `pgtools.py`) and `apps/api/tests/unit/` (`core`, `migrations`, `platform`, `tooling`)
- QA: `qa/api/db_s1t04/` (independent suite), `qa/reports/sprint-01/validation/S1-T04.md`, `qa/reports/sprint-01/evidence/` (EV-S01-T04-001 to -099, `MANIFEST.md`)
- Security: `docs/security/reviews/sprint-01.md`, `docs/security/reviews/open-findings.md`
- Docs: `docs/DATABASE_DESIGN.md`, `docs/DECISIONS.md` (D-11), `docs/sprints/SPRINT_01.md` (S1-T04-SEC-22 carried into S1-T12), `docs/sprints/PR_S1-T04.md` (this description)

### Decisions made (minor, within the design)
- Sequential migration ids (`0001_platform.py`) instead of `YYYYMMDD_HHMM_<slug>.py`. Confirmed by the maintainer as D-11.
- `users` gets no DELETE grant: users are deactivated, not deleted. This follows the sprint text. `DATABASE_DESIGN.md` now matches it.
- The timeouts are sent per connection by the application, not set as role defaults, because `aegis_owner` cannot `ALTER ROLE`. Documented in `DATABASE_DESIGN.md`.

### Architectural changes
- None.

### Tests executed
| Command | Result | Evidence |
|---|---|---|
| `make test-unit` (implementer unit tests) | 408 passed | EV-S01-T04-073 |
| `make test-db-migrate-cycle` (upgrade → downgrade → upgrade plus integration, torn down) | 76 passed, exit 0 | EV-S01-T04-075; QA run EV-S01-T04-076 |
| `ruff check`, `ruff format --check`, `mypy`, `lint-imports` | all exit 0 | EV-S01-T04-073 |
| QA suite `qa/api/db_s1t04`, fresh disposable DB, with `req` markers | 780 passed; 780 of 780 tests carry a `req` marker | EV-S01-T04-098, EV-S01-T04-098b |
| Mutation, changed `Makefile` lines (21 mutants) | 21/21 killed by the implementer unit tests; 21/21 by the QA tests | EV-S01-T04-079 |
| Mutation, QA-only cases ported to implementer tests | 7/7 killed | EV-S01-T04-080 |

### Security checks
| Tool | Result | Evidence |
|---|---|---|
| Gitleaks v8.30.1 (pinned digest), `main..413fea6` and a clean export | no leaks | EV-S01-T04-086 |
| Bandit 1.9.4, `apps/api/src` | 0 findings | EV-S01-T04-087 |
| Bandit, changed test files | 0 High; 2 Medium B608, both false positives (table names come from fixed dicts in the tests) | EV-S01-T04-087 |
| Semgrep, Trivy, pip-audit | not run: Semgrep and Trivy arrive with S1-T13, and no dependency changed | — |

### QA validation
[S1-T04.md](../../qa/reports/sprint-01/validation/S1-T04.md): re-validation 7 at `413fea6` is **Accepted**, with no defect open from that round.

### Known limitations
| ID | Severity | What | Scheduled |
|---|---|---|---|
| S1-T04-SEC-12 | Low (partly fixed) | The chained asyncpg exception still carries PostgreSQL's `DETAIL` (for example `Failing row contains (…)`) into tracebacks | Before S1-T06 merges, together with S1-T03-SEC-01 |
| S1-T04-SEC-22 | Low | The test-stack lock is per `XDG_RUNTIME_DIR`, but compose project `aegissoc-test` is global to the Docker daemon, so a run with another runtime dir can tear down a running stack. It already existed and was not caused by this change | S1-T12 (SPRINT_01 §S1-T12) |
| S1-T04-SEC-07 | Info | `audit_log.details` has no size or content limit in the DB | S1-T08 (redaction and size cap) |
| S1-T04-SEC-23 | Info | If the lock file is deleted mid-run, the cycle refuses its own teardown and prints a recovery hint. It fails safe | No action |
| QA-S1T04-005, -008, -009, -010, -015, -020 | S4 | Minor drifts and observations carried from earlier rounds: `statement_timeout` is applied by the app, not as a role default; small spec gaps (`updated_at` has no DB trigger, audit indexes deferred); the tmpfs test DB is small; the bare `Depends(session_dependency)` form commits after the response; id order can differ slightly from time order across sessions | Tracked in the QA report. The `DATABASE_DESIGN.md` update now documents several of them but QA has not re-verified that |

QA-S1T04-006 (paths outside the T04 list) is closed by D-11.

### Documentation updates
- `docs/DATABASE_DESIGN.md` matches what was built: CHECK constraints, the three triggers, id versus time ordering, the guarded downgrade, connection settings, the URL allow-list and migration naming (D-11).
- `docs/DECISIONS.md` adds D-11.
- `docs/sprints/SPRINT_01.md` carries S1-T04-SEC-22 into S1-T12.

### Remaining tasks
- Maintainer: push, open the PR, merge.
- S1-T05 (Health) is in this PR (Part 2).

## Paths changed by agent (S1-T04)
| Agent | Paths |
|---|---|
| Implementer | `apps/api/src/aegissoc/core/{db,config}.py`, `apps/api/src/aegissoc/migrations/**`, `apps/api/src/aegissoc/platform/{auth,audit}/models.py`, `apps/api/tests/**`, `Makefile`, `docs/DATABASE_DESIGN.md` |
| QA Engineer | `qa/api/db_s1t04/**`, `qa/reports/sprint-01/validation/S1-T04.md`, `qa/reports/sprint-01/evidence/**` (QA evidence and `MANIFEST.md`) |
| Security Reviewer | `docs/security/reviews/sprint-01.md`, `docs/security/reviews/open-findings.md`, security evidence EV-S01-T04-086 to -093 |
| Orchestrator | `docs/DECISIONS.md` (D-11, as instructed by the maintainer), `docs/sprints/SPRINT_01.md` (SEC-22 entry), `docs/sprints/PR_S1-T04.md` |


# Part 2: S1-T05

## Task
S1-T05 — Health (AC-PLAT-09, AC-PLAT-10; SR-18, SR-35; TC-PLAT-07, TC-PLAT-08; threats T-14, T-22)

Decisions: D-10 (Sprint 1 authorisation), D-12 (error model for the 503, `core/errors.py` extension and wiring in `create_app`, local Postgres pause in TC-PLAT-07, live vs ready for the healthcheck left to S1-T12).

## Implementation report

### Implemented
**Routes** (`apps/api/src/aegissoc/observability/health.py`)
- `GET /api/v1/health/live` returns 200 while the process runs. It touches no dependency.
- `GET /api/v1/health/ready` checks Postgres (`SELECT 1`) and Redis (`PING`). Each check has a 1 s timeout. The body shows only `ok|fail` per check name, with no host names or versions.
- When a check fails, the 503 is `application/problem+json` with `request_id` and a `checks` extension member (D-12 point 1).

**Bounded readiness** (fixes S1-T05-SEC-01 and S1-T05-SEC-07)
- Single-flight: concurrent callers share one probe round. A result is reused for 0.5 s. The Redis pool is capped at 2 connections. An anonymous flood therefore opens at most one probe backend and one Redis client per instance.
- Each check waits at most 1 s, measured by the clock (`asyncio.wait`). A probe that does not stop when cancelled is abandoned, and there is at most one abandoned probe per check. While it is still running, that check reports `fail` at once and no new probe starts.
- The Postgres probe uses raw asyncpg with 0.8 s timeouts for connect and query, and closes with `terminate()`, so the close has no handshake that a frozen peer could block. It connects as `aegis_app`.
- `aclose` at shutdown is bounded (0.5 s grace).
- Worst-case time to a 503 is 1.5 s (0.5 s reuse window plus 1.0 s probe), inside the 2 s of AC-PLAT-09.

**Error model and wiring** (`apps/api/src/aegissoc/core/errors.py`, `apps/api/src/aegissoc/main.py`, in scope by D-12 point 2)
- `problem_response` is a public helper that builds a problem+json response with extension members. It refuses statuses outside 400–599 and any caller header that the error model owns (`Content-Type`, `Content-Length`, `X-Request-ID`, in any case or with padding whitespace).
- `HTTPException` handlers drop the owned headers too, including on bodyless 204/205/304 responses. A status below 200 becomes a generic 500 problem (S1-T05-SEC-04, -08).
- `create_app` now installs the error handlers, the request-id middleware and the health router, and owns the probe clients through the lifespan: they are created at startup and closed at shutdown. Since this change, every route returns problem+json errors.
- The comment in `main.py` fixes the middleware order: S1-T09 middleware must be added inside the request-id layer.

### Modified files
- `apps/api/src/aegissoc/observability/health.py`: routes, `HealthChecks`, `ReadinessResources`, probes
- `apps/api/src/aegissoc/core/errors.py`: `problem_response`, owned-header filter, status guard
- `apps/api/src/aegissoc/main.py`: `create_app(settings, health_checks)`, lifespan, wiring
- Tests: `apps/api/tests/unit/observability/test_observability_health.py` (new), `apps/api/tests/unit/core/test_core_errors.py`, `apps/api/tests/integration/test_health.py` (new; pauses/stops containers, `FreezingProxy` for frozen-peer cases)
- QA: `qa/api/health_s1t05/` (independent suite), `qa/reports/sprint-01/validation/S1-T05.md`, `qa/reports/sprint-01/evidence/` (EV-S01-T05-001 to -096 and -150 to -164, `MANIFEST.md`)
- Security: `docs/security/reviews/sprint-01.md`, `docs/security/reviews/open-findings.md`
- Docs: `docs/DECISIONS.md` (D-12), `docs/sprints/SPRINT_01.md` (carried items in S1-T09, S1-T12, S1-T13), `docs/sprints/PR_S1-T04.md` (this description)

### Decisions made (minor, within the design)
- The Postgres probe uses asyncpg directly instead of the SQLAlchemy engine, because SQLAlchemy's close does not stop when cancelled (S1-T05-SEC-07). asyncpg was already a direct dependency.
- 0.5 s result reuse window. It trades at most 0.5 s of staleness for a bounded connection count; the 2 s budget still holds (QA measured 1.51 s worst case).
- `HEAD` on the health routes returns 405. Healthchecks must use `GET` (recorded for S1-T12).

### Architectural changes
- None. The `errors.py` extension and the `create_app` wiring are covered by D-12.

### Tests executed
| Command | Result | Evidence |
|---|---|---|
| `make lint` (ruff, format, pre-commit), `make typecheck` (mypy 59 files, lint-imports 5 contracts) | exit 0 | EV-S01-T05-081, -082; reproduced by QA EV-S01-T05-095 |
| `make test-unit` | 472 passed | EV-S01-T05-083; QA reproduced 3 times EV-S01-T05-096 |
| `make test-db-migrate-cycle` (T04 cycle plus health integration, real stack) | 85 passed (76 T04 + 9 health), exit 0 | QA run EV-S01-T05-094 (the implementer's EV-S01-T05-084 shows exit 0, but its pytest count line was cut off) |
| `test_health.py`, 3 full runs; frozen-peer tests 11 runs | 9/9 each run; 33/33 | EV-S01-T05-087, -088 |
| QA suite `qa/api/health_s1t05`, fresh stack, real Redis stop | 217 passed, 1 strict xfail (QA-S1T05-003 = S1-T03-SEC-01), 0 skipped; `-m "not req"` selects 0 | EV-S01-T05-093, -096 |
| QA worst-case timing (Postgres, Redis, both, at four offsets) | worst 503 at 1.51 s against 2 s; 200 after recovery in ≤ 0.50 s | EV-S01-T05-093 |
| Mutation, fix round 2 (24 offline + 4 integration mutants) | every fix revert killed; 4 survivors in the implementer suite are killed by the QA suite (QA-S1T05-007); I3 (asyncpg step timeouts) survives everywhere, redundant with the clock bound | EV-S01-T05-090, -091, -092 |

At commit time the `ruff-format` hook re-wrapped long signatures in `qa/api/health_s1t05/test_qa_sec07_sec08.py`. The file was untracked, so `pre-commit run --all-files` (EV-S01-T05-095) had not checked it. The change is AST-identical, and the file's 36 tests pass after it (commit `956d3c7`).

### Security checks
| Tool | Result | Evidence |
|---|---|---|
| Bandit 1.9.4, `apps/api/src` | 0 issues, 0 `#nosec` | EV-S01-T05-085, -161, -162 |
| Gitleaks v8.30.1 (pinned digest), working tree, `src` and history (47 commits) | no leaks | EV-S01-T05-086, -164 |
| pip-audit, exported lock (80 packages) | no known vulnerabilities | EV-S01-T05-163 |
| Attack-driven re-test: frozen peer at 4 protocol points, real `docker pause`, bursts to 600, cancellation storm, SIGTERM during a freeze, credential leakage, ssl allow-list, header framing | all within budget, see the review | EV-S01-T05-150 to -160 |
| Semgrep, Trivy | not run: they arrive with S1-T13, and no dependency or image changed | — |

### QA validation
[S1-T05.md](../../qa/reports/sprint-01/validation/S1-T05.md): re-validation 2, after fix round 2, is **Accepted**. It introduced no S1, S2 or S3 defect. The one open S3 (QA-S1T05-003) was already deferred to S1-T09 and was not part of that round.

### Known limitations
| ID | Severity | What | Scheduled |
|---|---|---|---|
| S1-T03-SEC-01 (= QA-S1T05-003) | Medium | Starlette re-raises after sending the 500, so uvicorn logs the full traceback with the exception message. Since this PR the path exists on every route. A strict xfail in the QA suite turns into a failure once it is fixed | S1-T09, before S1-T06 merges (maintainer) |
| S1-T05-SEC-02 | Low | Nothing calls `configure_logging()`, so under uvicorn logs are plain text without redaction. Nothing sensitive is logged yet | S1-T09, before S1-T06 merges (maintainer) |
| S1-T05-SEC-01 residual | — | The edge must not expose `/api/v1/health/*`, or must rate-limit it | S1-T12; generic limiter S2-T02 |
| S1-T05-SEC-03 | Info | With `--lifespan off` a bad configuration does not stop the process | S1-T12 (`--lifespan on`) |
| S1-T05-SEC-05 | Info | Failure-class timing on `/ready` (fast refusal vs 1 s hang); no topology beyond the check names | Accepted |
| D-12 point 3 | — | Locally TC-PLAT-07 pauses Postgres instead of stopping it (a stop wipes the shared tmpfs test DB). Redis is really stopped | S1-T13 CI job: real stop, recovery on the same app instance |
| QA-S1T05-002, -004 | S4 | Edge normalisation of non-standard methods and keep-alive after 500; no redirects built from `Host` | S1-T12 |
| QA-S1T05-006 | S4 | The 503 margin is about 0.5 s. A change to the reuse window or the check timeout needs a re-run of `test_qa_worst_case.py` | Observation |
| QA-S1T05-007 | S4 | Implementer unit tests let 4 mutants survive; the QA suite kills them | Implementer, next touch of `health.py` / `errors.py` |
| QA-S1T05-008 | S4 | A probe that never stops when cancelled occupies its single abandoned slot for the process lifetime; that check reports `fail` meanwhile. This is the designed bound | No action |
| QA-S1T05-009 | S4 | `qa/api/health_s1t05/README.md` does not list the three newer test files | QA, on request |
| Security Info notes 1–3 (no ID) | Info | Header names with an inner space are not token-validated; a non-cooperative future probe can outlive shutdown; `health.check.failed` carries only the round starter's `request_id` | Next touch of `errors.py`; rule kept in the `health.py` docstring |

Threat-model proposal (T-14, readiness instance mitigated) is in the security review and is **not applied**. It needs a maintainer decision.

### Documentation updates
- `docs/DECISIONS.md` adds D-12.
- `docs/sprints/SPRINT_01.md` records the carried items: S1-T09 (SEC-02, S1-T03-SEC-01, middleware order), S1-T12 (edge, `--lifespan on`, GET healthchecks, QA-002/-004), S1-T13 (real Postgres stop and the definition of "recovery").
- `docs/security/reviews/open-findings.md` adds S1-T05-SEC-01 to -08.

### Remaining tasks
- Maintainer: HC-3 review, push, open the PR, merge.
- Next task: S1-T09 with S1-T05-SEC-02 and S1-T03-SEC-01, before S1-T06 merges.

## Paths changed by agent (S1-T05)
| Agent | Paths |
|---|---|
| Implementer | `apps/api/src/aegissoc/observability/health.py`, `apps/api/src/aegissoc/core/errors.py`, `apps/api/src/aegissoc/main.py`, `apps/api/tests/unit/{core,observability}/**`, `apps/api/tests/integration/test_health.py`, implementer evidence EV-S01-T05-001 to -011, -046 to -051 and -081 to -086 |
| QA Engineer | `qa/api/health_s1t05/**`, `qa/reports/sprint-01/validation/S1-T05.md`, QA evidence and `MANIFEST.md` |
| Security Reviewer | `docs/security/reviews/sprint-01.md`, `docs/security/reviews/open-findings.md`, security evidence EV-S01-T05-031 to -043, -066 to -080 and -150 to -164 |
| Orchestrator | `docs/DECISIONS.md` (D-12, as instructed by the maintainer), `docs/sprints/SPRINT_01.md` (carried items), `docs/sprints/PR_S1-T04.md` |

# Checklist (S1-T04 and S1-T05)
- [x] Only the approved sprint's scope (S1-T04, S1-T05). Paths outside the protocol lists are covered by D-11 (T04) and D-12 (T05)
- [x] Tests added with `req(...)` markers; all suites green (evidence linked). T04 QA suite 780/780 marked (EV-S01-T04-098b); T05 QA suite `-m "not req"` selects 0 (EV-S01-T05-096)
- [x] OpenAPI snapshot regenerated (if API changed): N/A. The health routes are new API, but the snapshot and `make openapi` arrive with S1-T10, and the app serves no OpenAPI (`openapi_url=None`)
- [x] No new High/Critical scanner findings; no secrets
- [x] New dependencies justified (licence noted), or none: **none**. `pyproject.toml`, `uv.lock` and the pnpm files are unchanged; asyncpg was already a direct dependency
- [x] Architecture change? ADR linked and Accepted, or none: **none**
- [x] QA validation note: **Accepted** for both, see [S1-T04.md](../../qa/reports/sprint-01/validation/S1-T04.md) and [S1-T05.md](../../qa/reports/sprint-01/validation/S1-T05.md)
- [x] Security review note: **no blocking findings** for both (0 Critical/High, 0 open Medium in task scope; S1-T03-SEC-01 is deferred by the maintainer to S1-T09), see [sprint-01.md](../security/reviews/sprint-01.md) and [open-findings.md](../security/reviews/open-findings.md)
- [x] Docs updated

All evidence is in `qa/reports/sprint-01/evidence/`. Every file's SHA-256 is recorded in `MANIFEST.md` or in the security review. EV-S01-T05-029, -030, -044 and -045 were never issued (044 and 045 are recorded as unused in the security review).

🤖 Generated with [Claude Code](https://claude.com/claude-code)
