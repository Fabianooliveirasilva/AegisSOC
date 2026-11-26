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
- Next task: S1-T05 (Health).

## Paths changed by agent
| Agent | Paths |
|---|---|
| Implementer | `apps/api/src/aegissoc/core/{db,config}.py`, `apps/api/src/aegissoc/migrations/**`, `apps/api/src/aegissoc/platform/{auth,audit}/models.py`, `apps/api/tests/**`, `Makefile`, `docs/DATABASE_DESIGN.md` |
| QA Engineer | `qa/api/db_s1t04/**`, `qa/reports/sprint-01/validation/S1-T04.md`, `qa/reports/sprint-01/evidence/**` (QA evidence and `MANIFEST.md`) |
| Security Reviewer | `docs/security/reviews/sprint-01.md`, `docs/security/reviews/open-findings.md`, security evidence EV-S01-T04-086 to -093 |
| Orchestrator | `docs/DECISIONS.md` (D-11, as instructed by the maintainer), `docs/sprints/SPRINT_01.md` (SEC-22 entry), `docs/sprints/PR_S1-T04.md` |

## Checklist
- [x] Only the approved sprint's scope (S1-T04; the two paths outside the protocol list are covered by D-11)
- [x] Tests added with `req(...)` markers; all suites green (evidence linked). All 780 QA tests carry a `req` marker (EV-S01-T04-098b), and so do the implementer test files. Besides the task IDs, some QA tests are also tagged AC-PLAT-07 (`users` schema), SR-11 (bound parameters) and SR-35 (`statement_timeout`).
- [x] OpenAPI snapshot regenerated (if API changed): N/A, no API change
- [x] No new High/Critical scanner findings; no secrets
- [x] New dependencies justified (licence noted), or none: **none**. `pyproject.toml`, `uv.lock` and the pnpm files are unchanged
- [x] Architecture change? ADR linked and Accepted, or none: **none**
- [x] QA validation note: **Accepted**, see [S1-T04.md](../../qa/reports/sprint-01/validation/S1-T04.md)
- [x] Security review note: **no blocking findings** (0 Critical/High/Medium), see [sprint-01.md](../security/reviews/sprint-01.md) and [open-findings.md](../security/reviews/open-findings.md)
- [x] Docs updated

All evidence is in `qa/reports/sprint-01/evidence/`. Every file's SHA-256 is recorded in `MANIFEST.md` (QA and implementer evidence) or in the security review (EV-086 to -093).

🤖 Generated with [Claude Code](https://claude.com/claude-code)
