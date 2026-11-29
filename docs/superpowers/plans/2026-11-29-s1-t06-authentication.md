# S1-T06 Authentication Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Status:** approved by the maintainer 2026-11-29 together with scope decision D-16 (DECISIONS.md); execution subagent-driven.

**Goal:** Browser users can log in, stay logged in through a server-side session, call `GET /auth/me`, change their password and log out. Login is protected by the D-09 throttling, and unsafe requests are protected by a CSRF token.

**Architecture:**
- Opaque 256-bit session ids are stored hashed in Redis (`sess:<sha256>`) and sent in a `__Host-` cookie. The server enforces idle and absolute expiry from stored timestamps, using the injected clock. The Redis TTL only cleans up.
- Login throttling has two layers in Redis: a per-IP fixed window and a per-username progressive delay. The username failure is counted **before** the password is verified, so parallel requests cannot buy extra guesses.
- argon2 runs in a worker thread under a small concurrency cap.
- The auth service owns its database transactions. A failed login still commits its audit row and `last_failed_login_at`, which the per-request session (rolled back on error) cannot do.

**Tech Stack:**
- Python 3.12, FastAPI 0.165, Starlette 1.10.
- redis-py 8.1 (`redis.asyncio`), argon2-cffi 25.1, SQLAlchemy 2.1 async with asyncpg, structlog.
- anyio 4.16 (already installed with Starlette; not a new direct dependency).

**Spec:**
- `docs/sprints/SPRINT_01.md` §S1-T06 (primary).
- `SECURITY.md` SR-01 to SR-05 and §3.2; ADR-0007 with its D-09 amendment; `docs/SYSTEM_DESIGN.md` §2.
- `docs/API_SPECIFICATION.md` §1.1 to §1.3, §1.6 and §2.2; `docs/ACCEPTANCE_CRITERIA.md` AC-PLAT-01 to -05; `docs/TEST_PLAN.md` TC-PLAT-01 to -04, TC-SEC-01 to -04, -08 and -23.

**Branch:** `feat/S1-T06-authentication`, created from `feat/S1-T09-security-middleware` at `2bc1bc2`, so this becomes PR7, stacked on PR6. Rebase onto `main` only after PR5 and PR6 merge, and only with the maintainer's approval (D-15 forbids rewriting PR6's commits, not PR7's).

## Scope decision D-16 (approved 2026-11-29)

Protocol §3 allows S1-T06 to touch `platform/auth/{passwords,sessions,csrf,throttle,service,api,schemas,repository}.py` and tests. The task cannot be built without six more paths. Each is named here with the reason and the smallest change that works:

| # | Path | Change | Why it cannot wait |
|---|---|---|---|
| 1 | `platform/audit/service.py` | `record(session, entry)`: inserts one `audit_log` row into the caller's session. No query API (still S1-T08) | S1-T06 must write `auth.*` audit rows, and the import contract forbids `platform.auth` from touching `platform.audit.models` |
| 2 | `platform/auth/rbac.py` | the §3.2 role-to-permission table and `permissions_for(role)`. No enforcement (still S1-T07) | `GET /auth/me` must return `permissions[]` (API §2.2) |
| 3 | `core/redis.py` | `build_redis(settings) -> Redis` (the file is a skeleton) | sessions and the throttle need one shared, bounded Redis client |
| 4 | `main.py` | builds the auth runtime (engine, sessionmaker, Redis, clock) at startup and closes it at shutdown; includes the auth router; `create_app(..., clock=None)` | the routes need these resources |
| 5 | `tests/fixtures/common_passwords.txt` → `src/aegissoc/platform/auth/data/common_passwords.txt` | `git mv`, header unchanged (SecLists 10k, MIT, source and SHA-256 recorded); `docs/sprints/SPRINT_01.md` line 96 updated | SR-01 requires a **bundled** list; a test fixture is not shipped in the package or image. Moving the file keeps one copy |
| 6 | `docs/API_SPECIFICATION.md` §2.2 | `POST /auth/password` returns `200 {csrf_token}` with a new session cookie; auth routes return `503 unavailable` when Redis is down | records the API decisions in rulings 3 and 6 below |

No new dependency, no migration and no settings change.

## Rulings made in this plan (the maintainer can change any of them)

1. **The username failure is counted before verification.** The attempt increments `n` and sets `last_failure = now` atomically (a Lua script) before argon2 runs. A success deletes the state. Without this, 1,000 parallel requests at `n = 4` would all be verified (Review Focus 1). The spec's observable rules hold: 401 or 429 per attempt, delays 30→900 s, no increment while delayed. *Cost if wrong:* a crash during verification counts as one failure.
2. **Audit volume is bounded.**
   - `auth.login.throttled` is written once per per-IP window (on the 21st attempt) and once per username delay period, not on every rejected request.
   - `auth.login.failure` is written for each verified failure. Verified attempts are already bounded by the throttle.
   - *Cost if wrong:* fewer rows for an attacker's rejected attempts. The structlog lines still record each one.
3. **A password change revokes every session, including the caller's, then issues a new session to the caller.** SR-02 and SYSTEM_DESIGN §2 say "all sessions"; API §2.2 says "other sessions". Revoking all of them and issuing a fresh id satisfies both, and also rotates the id after a credential change. The response is `200 {csrf_token}` with a new cookie. *Cost if wrong:* the SPA must read the new CSRF token from the response (one line in the frontend).
4. **A wrong `current_password` on `POST /auth/password` counts against the user's login throttle state.** A stolen session must not allow unthrottled password guessing. The error is `422 validation-error` on `["body", "current_password"]`, or `429` while throttled. *Cost if wrong:* a user who mistypes repeatedly is slowed down.
5. **An inactive user gets the same 401 as a wrong password.** The real hash is still verified (same timing), the attempt counts as a failure, and the audit row records `details.reason = "inactive"`. *Cost if wrong:* none observable to the client.
6. **Redis unavailable → `503 unavailable`** on every auth route (ADR-0007: a Redis outage makes the authenticated API unavailable). A missing or invalid session never falls back to "allowed". *Cost if wrong:* a status code.
7. **Attempted usernames are never stored in clear when no user matches.** A user who typed the password into the username field must not leave it in the audit log. The audit and log lines record `username_sha256` (the throttle key hash) for unknown users. For known users they record the user id. *Cost if wrong:* an admin investigating sees hashes instead of names.
8. **argon2 runs in a worker thread, at most 4 at a time** (`anyio.CapacityLimiter(4)`, via `anyio.to_thread.run_sync`). One verification uses 64 MiB, so the cap bounds memory to 256 MiB and keeps the event loop free. *Cost if wrong:* login latency under a burst. The value is one constant.
9. **Session id format is checked before any Redis call:** 43 characters of base64url. Anything else counts as no session. *Cost if wrong:* none.
10. **A valid session cookie presented at login is revoked** before the new session is created (TC-SEC-03: rotation, and the pre-login cookie is no longer honoured). *Cost if wrong:* none.

## Global Constraints

- argon2id `PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)`; `check_needs_rehash` on every successful login (SR-01).
- Password policy: length 12–128, not in the bundled list (case-insensitive), not equal to the username (case-insensitive). The list loader skips lines that start with `#` and blank lines (SR-01).
- Session id: 32 random bytes (`secrets.token_bytes`), base64url without padding, 43 characters. Redis key `sess:<sha256 hex of the id string>`.
- Session hash fields: `user_id`, `role`, `csrf_token` (32 random bytes, base64url), `created_at`, `last_seen` (Unix seconds, float), `ip`, `ua_hash` (SHA-256 hex of the User-Agent, or empty).
- Per-user set: `user_sess:<user_id>`.
- Idle timeout 30 min, absolute 8 h. Expired means `now >= last_seen + 30 min` or `now >= created_at + 8 h`. The Redis TTL is `ceil(min(last_seen + 30 min, created_at + 8 h) - now)`, at least 1 s (SR-02).
- Cookie `__Host-aegis_session=<id>; Secure; HttpOnly; SameSite=Strict; Path=/`: no `Domain`, no `Max-Age`, no `Expires`. Clearing it sends the same attributes plus `Max-Age=0` (SR-03).
- CSRF: `X-CSRF-Token` is required on POST, PUT, PATCH and DELETE with cookie auth, compared with `hmac.compare_digest`. A failure is `403` with slug `csrf-failed`. A missing session is `401` and is checked first (SR-04).
- Per-IP throttle: key `rl:login:ip:<ip>`, fixed window of 60 s, limit 20, the 21st attempt gets `429 rate-limited`. The IP is the resolved client from `TrustedProxyMiddleware`, or the literal `unknown` (SR-05).
- Per-username throttle: key `auth:fail:<sha256(lower(username))>`, a hash `{n, last_failure}`, TTL 24 h, the same for unknown usernames. Delay `min(30 · 2^(n−5), 900)` s once `n ≥ 5`. During the delay: `429` with `Retry-After` (integer seconds, rounded up), no verification, no change to `n`. Success deletes the state. Each verified failure on an existing user sets `users.last_failed_login_at`. At `n` = 10, 20, 30 … audit `auth.login.repeated_failures`. No hard lockout (D-09).
- Responses are identical where they must be (SR-05). Unknown user, wrong password and inactive user give the same 401 body. Throttled unknown and throttled existing users give the same 429 body, and the same `Retry-After` for the same `n`. An unknown username is verified against a dummy hash computed once per process with the same parameters.
- Routes under `/api/v1`: `POST /auth/login`, `POST /auth/logout`, `GET /auth/me`, `POST /auth/password`. Errors are RFC 9457 problems built with `core.errors.problem_response` or `HTTPException` (slugs from API §1.3).
- Request bodies are strict Pydantic models (`extra="forbid"`). Login: `username` 1–64 characters, `password` 1–128. Password change: `current_password` 1–128, `new_password` 1–128 (the policy then enforces ≥ 12) (SR-09).
- `User` schema: `{id, username, display_name, email, role, is_active, last_login_at, created_at}`, never `password_hash`.
- Audit actions: `auth.login.success`, `auth.login.failure`, `auth.login.throttled`, `auth.login.repeated_failures`, `auth.logout`, `auth.password.change`.
  - `actor_type` is `user` (the only CHECK value that fits). `actor_id` is the user id or null.
  - `outcome`: `success`, `failure`, or `denied` for throttled.
  - `ip` and `request_id` are filled.
  - `details` never contains a password, session id, CSRF token or the clear attempted username of an unknown user.
- Logs: no password, session id, session hash, CSRF token or cookie value in any log line (SR-18, TC-SEC-23).
- Every test carries `@pytest.mark.req(...)` with the AC, SR and TC ids. No new dependency. Pure ASGI rules from S1-T09 still apply. Synthetic data only.

## Review Focus

1. **Parallel guessing.** 50 concurrent wrong logins for one username at `n = 4` → at most one more argon2 verification is performed, and all the others get 429. Test in Task 3 (Redis level) and Task 7 (HTTP level, counting `verify` calls through a spy).
2. **Redis down mid-request** (connection refused or timeout) on login, `/auth/me` and logout → `503 unavailable` problem+json, no 500, no traceback, and never an authenticated response. Test in Task 6.
3. **Malformed or hostile cookies:** an empty value, 44 or 42 characters, non-base64 characters, two `__Host-aegis_session` cookies, or a value that is the SHA-256 hash of a real id → 401, no Redis key lookup for malformed values, no 500. Test in Task 6.
4. **A huge or odd login body:** a 128-character password with multibyte characters, a 129-character password (→ 422 before any verification), a NUL byte in the username (→ 401 like an unknown user, not 500), and a username differing only in case (→ the same user; the throttle key is the same). Test in Task 5 and Task 6.
5. **Clock edges:** exactly 30 min idle → expired; 29:59 → valid and touched; 7:59:59 after creation with constant activity → valid; 8 h → expired even when just touched; delay expiry at exactly `last_failure + delay` → allowed. Test in Task 2 and Task 3.

---

### Task 1: Password hashing and policy

**Files:**
- Move: `apps/api/tests/fixtures/common_passwords.txt` → `apps/api/src/aegissoc/platform/auth/data/common_passwords.txt` (D-16 #5; `git mv`, content unchanged)
- Modify: `docs/sprints/SPRINT_01.md` line 96 (new path)
- Implement: `apps/api/src/aegissoc/platform/auth/passwords.py`
- Test: `apps/api/tests/unit/platform/test_auth_passwords.py`

**Interfaces:**
- Produces:
  - `HASHER: argon2.PasswordHasher` (the module constant);
  - `async def hash_password(password: str) -> str`;
  - `async def verify_password(password_hash: str, password: str) -> bool` (False on mismatch or an invalid hash; never raises for those);
  - `async def verify_dummy(password: str) -> None` (verifies against the cached dummy hash);
  - `def needs_rehash(password_hash: str) -> bool`;
  - `def check_policy(password: str, username: str) -> str | None` (returns a reason code `too_short | too_long | common | equals_username`, or None);
  - `HASH_CONCURRENCY = 4`.
- All argon2 calls go through `anyio.to_thread.run_sync(..., limiter=_LIMITER)`.

- [ ] **Step 1: Write the failing tests** (`req("SR-01", "TC-SEC-02")`):
  - `test_hasher_parameters`: `HASHER.time_cost == 3`, `HASHER.memory_cost == 65536`, `HASHER.parallelism == 4`, and the hash string starts with `$argon2id$v=19$m=65536,t=3,p=4$`.
  - `test_hash_and_verify_round_trip`: true for the right password, false for a wrong one, false for the garbage hash `"not-a-hash"`.
  - `test_needs_rehash_for_weaker_parameters`: a hash made with `PasswordHasher(time_cost=1, memory_cost=8192, parallelism=1)` → True; a current hash → False.
  - `test_policy` parametrised: 11 characters → `too_short`; 12 → None; 128 → None; 129 → `too_long`; `"Password1234"` when `password1234` is in the list → `common`; the username in upper case → `equals_username`.
  - `test_common_list_loader_skips_comments_and_blanks`: the loaded set has no entry starting with `#`, and has more than 9,900 entries.
  - `test_unknown_user_path_verifies_dummy` (`req("SR-05", "TC-PLAT-02")`): patch `HASHER.verify` with a spy; `await verify_dummy("x")` calls it exactly once with the cached dummy hash, and two calls reuse the same hash.
  - `test_hashing_runs_off_the_event_loop`: a spy on `anyio.to_thread.run_sync` sees the limiter whose `total_tokens == 4`.
- [ ] **Step 2: Run them and see them fail.** Run `cd apps/api && uv run pytest tests/unit/platform/test_auth_passwords.py -v`. Expected: ImportError or failures.
- [ ] **Step 3: Implement `passwords.py`.** Load the list once (`functools.cache`) with `importlib.resources.files("aegissoc.platform.auth") / "data/common_passwords.txt"`, compared lower-case. The dummy hash is computed lazily once, from `secrets.token_urlsafe(32)`.
- [ ] **Step 4: Check the list ships in the wheel.** Run `cd apps/api && uv build --wheel -o /tmp/<scratch> && unzip -l <wheel> | grep common_passwords`. Expected: the file is listed. If hatchling leaves it out, stop and report; do not edit `pyproject.toml`.
- [ ] **Step 5: Run the tests to green**, then run `make lint typecheck test-unit`.
- [ ] **Step 6: Commit.** Message: `feat(auth): argon2id hashing and password policy (S1-T06, SR-01, TC-SEC-02)`.

### Task 2: Redis client and session store

**Files:**
- Implement: `apps/api/src/aegissoc/core/redis.py` (D-16 #3)
- Implement: `apps/api/src/aegissoc/platform/auth/sessions.py`
- Test: `apps/api/tests/unit/platform/test_auth_sessions_unit.py` (pure functions), `apps/api/tests/integration/test_auth_sessions.py` (real Redis from `make test-db-env`: `AEGIS_TEST_REDIS_HOST`, `_PORT`, `_PASSWORD_FILE`; skip cleanly when they are absent, `AEGIS_REQUIRE_DB=1` makes absence a failure, as `tests/integration/conftest.py` does for Postgres; add a `redis` fixture there that flushes only keys with the test's own prefix — see Step 1)

**Interfaces:**
- Produces:
  - In `core/redis.py`:
    - `def build_redis(settings: Settings) -> Redis`, with `socket_connect_timeout=2`, `socket_timeout=2` and `max_connections=50`, the password read from `settings.redis_password`;
    - constants `REDIS_TIMEOUT_SECONDS = 2.0` and `REDIS_MAX_CONNECTIONS = 50`.
  - In `sessions.py`:
    - constants `IDLE_TIMEOUT = timedelta(minutes=30)`, `ABSOLUTE_TIMEOUT = timedelta(hours=8)` and `SESSION_COOKIE = "__Host-aegis_session"`;
    - `@dataclass(frozen=True) class SessionRecord(user_id: uuid.UUID, role: str, csrf_token: str, created_at: datetime, last_seen: datetime, ip: str, ua_hash: str)`;
    - `@dataclass(frozen=True) class NewSession(session_id: str, record: SessionRecord)`;
    - `def is_valid_session_id(value: str) -> bool`;
    - `class SessionStore(redis: Redis, clock: Clock, key_prefix: str = "")` with these methods:
      - `async create(user_id, role, ip, user_agent) -> NewSession`;
      - `async get(session_id) -> SessionRecord | None` (None when malformed, missing or expired; an expired session is deleted);
      - `async touch(session_id, record) -> SessionRecord`;
      - `async revoke(session_id) -> None`;
      - `async revoke_all_for_user(user_id) -> int`.
- `key_prefix` exists only so parallel test runs on one Redis cannot collide. Production uses `""`. Keys are `f"{key_prefix}sess:<hash>"` and `f"{key_prefix}user_sess:<user_id>"`.

- [ ] **Step 1: Write the failing tests** (`req("SR-02", "AC-PLAT-03", "TC-PLAT-04")`; the fixture uses `key_prefix=f"t{uuid4().hex}:"` and deletes `prefix*` keys after the test with `SCAN`, never `FLUSHALL`).
  - Unit:
    - `test_session_id_format`: 1,000 generated ids all match `^[A-Za-z0-9_-]{43}$` and are distinct;
    - `test_is_valid_session_id` rejects `""`, 42 and 44 characters, `+` and `/`, `=`.
  - Integration:
    - `test_create_stores_only_the_hash`: the Redis key is `prefix + "sess:" + sha256(id).hexdigest()`; no Redis key or value contains the clear id;
    - `test_record_fields`: the hash has exactly the 7 fields of the Global Constraints;
    - `test_idle_expiry_boundaries`: FrozenClock +29:59 → the record is returned; a fresh session then +30:00 → None, and the key is gone;
    - `test_absolute_expiry_with_activity`: touch every 20 min; at 7 h 59 min 59 s valid; at 8 h None;
    - `test_ttl_is_bounded_by_absolute`: at 7 h 50 min after creation, `TTL <= 600`;
    - `test_ids_differ_across_logins`: two `create` calls for one user → different ids;
    - `test_revoke_and_revoke_all`: `revoke_all_for_user` deletes every session of that user and not another user's; it returns the count; the set key is gone.
- [ ] **Step 2: Run them and see them fail.** Run `cd apps/api && uv run pytest tests/unit/platform/test_auth_sessions_unit.py tests/integration/test_auth_sessions.py -v` with the `make test-db-env` values exported. Expected: failures.
- [ ] **Step 3: Implement `build_redis` and `SessionStore`.** `create` writes the hash, EXPIRE, SADD to the user set and EXPIRE of the set to `ABSOLUTE_TIMEOUT` in one `MULTI` pipeline. `get` checks expiry with the injected clock before returning.
- [ ] **Step 4: Run the tests to green**, then run `make lint typecheck test-unit`.
- [ ] **Step 5: Commit.** Message: `feat(auth): Redis session store with idle and absolute expiry (S1-T06, SR-02, TC-PLAT-04)`.

### Task 3: Login throttle

**Files:**
- Implement: `apps/api/src/aegissoc/platform/auth/throttle.py`
- Test: `apps/api/tests/unit/platform/test_auth_throttle_unit.py`, `apps/api/tests/integration/test_auth_throttle.py`

**Interfaces:**
- Consumes: the `redis` fixture and the `key_prefix` convention from Task 2.
- Produces:
  - constants `IP_LIMIT = 20`, `IP_WINDOW_SECONDS = 60`, `FREE_FAILURES = 5`, `BASE_DELAY_SECONDS = 30`, `MAX_DELAY_SECONDS = 900` and `STATE_TTL_SECONDS = 86400`;
  - `def username_key_hash(username: str) -> str` (`sha256(username.lower())` hex);
  - `def delay_seconds(n: int) -> int` (0 when `n < 5`);
  - `@dataclass(frozen=True) class IpDecision(allowed: bool, retry_after: int, first_rejection: bool)`;
  - `@dataclass(frozen=True) class Attempt(allowed: bool, retry_after: int, n: int, first_rejection_in_period: bool)`;
  - `class LoginThrottle(redis: Redis, clock: Clock, key_prefix: str = "")` with these methods:
    - `async check_ip(ip: str) -> IpDecision`;
    - `async begin_attempt(username: str) -> Attempt` (atomic Lua: when delayed, return `allowed=False` and change nothing except the once-per-period audit marker; otherwise `HINCRBY n 1`, set `last_failure = now`, EXPIRE 24 h, return `allowed=True` and the new `n`);
    - `async record_success(username: str) -> None` (DEL);
    - `async reset_throttle(username: str) -> None` (DEL; backs S1-T07's admin endpoint);
    - `async state(username: str) -> tuple[int, int]` (`(consecutive_failures, retry_after_seconds)`, for S1-T07's admin view).
- Time comes only from `clock.now()`, passed into the Lua script as an argument. Redis `TIME` is never used, so the frozen-clock tests work.

- [ ] **Step 1: Write the failing tests** (`req("SR-05", "AC-PLAT-05", "TC-SEC-01")`).
  - Unit: `test_delay_sequence`: `[delay_seconds(n) for n in range(4, 12)] == [0, 30, 60, 120, 240, 480, 900, 900]`.
  - Integration, with FrozenClock:
    - `test_progressive_delay_with_injected_clock`: 5 `begin_attempt` calls are allowed; the 6th at +0 s gets `retry_after == 30`; at +30 s it is allowed (`n` = 6); the next immediate one gets `retry_after == 60`; continue until the cap and assert the AC sequence 30, 60, 120, 240, 480, 900, 900;
    - `test_no_extension_during_delay`: 100 rejected attempts during a delay leave `n` and `last_failure` unchanged;
    - `test_unknown_and_known_usernames_identical`: the same sequence for a name with no user (the throttle has no DB access, so this asserts it never needs one);
    - `test_success_deletes_state`;
    - `test_reset_throttle`;
    - `test_state_ttl_24h`;
    - `test_ip_window`: 20 allowed, the 21st rejected with `retry_after` in 1..60 and `first_rejection=True`, the 22nd `first_rejection=False`, a new window at +60 s;
    - `test_first_rejection_in_period_once`: during one delay period only the first rejected attempt has it True;
    - `test_parallel_attempts_cannot_bypass` (Review Focus 1): at `n = 4`, `asyncio.gather` of 50 `begin_attempt` calls → exactly 1 allowed.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Implement `throttle.py`.** Use `redis.register_script` for both scripts. The IP window is `INCR`, then `EXPIRE NX` on the first increment, in one script.
- [ ] **Step 4: Run the tests to green**, then run `make lint typecheck test-unit`.
- [ ] **Step 5: Commit.** Message: `feat(auth): D-09 login throttle, per-IP window and per-username delay (S1-T06, SR-05, TC-SEC-01)`.

### Task 4: Audit record, user repository and RBAC table

**Files:**
- Implement: `apps/api/src/aegissoc/platform/audit/service.py` (D-16 #1), `apps/api/src/aegissoc/platform/audit/schemas.py` (the entry model only)
- Implement: `apps/api/src/aegissoc/platform/auth/repository.py`, `apps/api/src/aegissoc/platform/auth/rbac.py` (D-16 #2)
- Test: `apps/api/tests/integration/test_auth_repository.py`, `apps/api/tests/unit/platform/test_auth_rbac.py`

**Interfaces:**
- Produces:
  - In `audit/schemas.py`: `class AuditEntry(BaseModel, extra="forbid", frozen=True)` with fields `action: str`, `outcome: Literal["success", "denied", "failure"]`, `actor_type: Literal["user", "api_key", "system", "ai_suggested_user"] = "user"`, `actor_id: uuid.UUID | None = None`, `actor_label: str | None = None`, `target_type: str | None = None`, `target_id: str | None = None`, `ip: str | None = None`, `request_id: str | None = None` and `details: dict[str, str | int | bool | None] = {}`.
  - In `audit/service.py`: `async def record(session: AsyncSession, entry: AuditEntry) -> None`. It adds the row to the caller's session; no commit and no flush policy.
  - In `auth/repository.py`:
    - `async def get_by_username(session, username: str) -> User | None` (case-insensitive, citext);
    - `async def get_by_id(session, user_id: uuid.UUID) -> User | None`;
    - `async def mark_login_success(session, user: User, now: datetime, new_hash: str | None) -> None`;
    - `async def mark_login_failure(session, user_id: uuid.UUID, now: datetime) -> None`;
    - `async def set_password(session, user: User, new_hash: str, now: datetime) -> None`.
  - In `auth/rbac.py`: `PERMISSIONS_BY_ROLE: Mapping[str, frozenset[str]]` (exactly SECURITY.md §3.2) and `def permissions_for(role: str) -> list[str]` (sorted; `KeyError` for an unknown role).

- [ ] **Step 1: Write the failing tests.**
  - `test_rbac_matrix_matches_security_md` (`req("SR-06")`): parse the §3.2 table from `SECURITY.md` at test time and compare it with `PERMISSIONS_BY_ROLE` cell by cell.
  - `test_record_writes_one_row` (`req("SR-17")`): inside a transaction it inserts one row with the given fields; a rollback leaves none.
  - `test_record_rejects_extra_fields`: `AuditEntry(..., password="x")` raises `ValidationError`.
  - Repository tests on the migrated test DB, using the app role:
    - lookup by `"ADMIN"` finds `admin`;
    - `mark_login_failure` sets `last_failed_login_at`;
    - `set_password` updates `password_hash` and `password_changed_at`.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Implement.** Check that `make typecheck` still passes the import-linter contracts: `auth` uses `audit.service` only.
- [ ] **Step 4: Run the tests to green**, then run `make lint typecheck test-unit`.
- [ ] **Step 5: Commit.** Message: `feat(auth,audit): audit record, user repository and RBAC table (S1-T06, SR-06, SR-17)`.

### Task 5: Auth service

**Files:**
- Implement: `apps/api/src/aegissoc/platform/auth/service.py`, `apps/api/src/aegissoc/platform/auth/schemas.py`
- Test: `apps/api/tests/integration/test_auth_service.py`

**Interfaces:**
- Consumes: Tasks 1 to 4.
- Produces:
  - In `schemas.py`:
    - `LoginRequest(username: str[1..64], password: str[1..128])`, strict, `extra="forbid"`;
    - `PasswordChangeRequest(current_password: str[1..128], new_password: str[1..128])`;
    - `UserOut` (the API `User` schema);
    - `LoginResponse(user: UserOut, csrf_token: str)`;
    - `SessionInfo(expires_at: datetime, idle_expires_at: datetime)`;
    - `MeResponse(user: UserOut, permissions: list[str], csrf_token: str, session: SessionInfo)`;
    - `CsrfResponse(csrf_token: str)`.
  - In `service.py`:
    - `@dataclass(frozen=True) class RequestMeta(ip: str, user_agent: str, request_id: str | None)`;
    - result types:
      - `LoginOk(session: NewSession, user: User)`;
      - `LoginRejected(kind: Literal["unauthenticated", "throttled"], retry_after: int = 0)`;
      - `PasswordChanged(session: NewSession)`;
      - `PasswordRejected(field: Literal["current_password", "new_password"], reason: str)`;
      - `PasswordThrottled(retry_after: int)`;
    - `class AuthService(sessionmaker, sessions: SessionStore, throttle: LoginThrottle, clock: Clock)` with these methods:
      - `async login(body, meta, presented_session_id: str | None) -> LoginOk | LoginRejected`;
      - `async logout(session_id, record, meta) -> None`;
      - `async me(session_id) -> tuple[User, SessionRecord] | None` (touches the session; returns None and revokes all of the user's sessions if the user is missing or inactive);
      - `async change_password(session_id, record, body, meta) -> PasswordChanged | PasswordRejected | PasswordThrottled`.
- Every database write runs in its own `async with sessionmaker() as s, s.begin():` inside the service, so failure audits commit. The service never raises for an expected rejection; it returns a result.
- Login order:
  1. `check_ip`;
  2. `begin_attempt`;
  3. look up the user;
  4. verify (the dummy hash when there is no user);
  5. on success:
     - `record_success`;
     - rehash if needed;
     - `mark_login_success` and audit success in one transaction;
     - revoke the presented valid session;
     - create the new session;
  6. on failure:
     - `mark_login_failure` for an existing user;
     - audit failure;
     - audit `repeated_failures` when `n % 10 == 0`;
  7. when rejected: audit `throttled` only when `first_rejection` (IP) or `first_rejection_in_period` (username).

- [ ] **Step 1: Write the failing tests** (`req` with the AC, SR and TC ids shown). They run on the test DB and Redis; users are inserted through the repository, with hashes from Task 1.
  - `test_login_success_creates_session_and_audits` (AC-PLAT-01): the session exists, `last_login_at` is set, there is one `auth.login.success` row, and `details` holds no secret.
  - `test_wrong_password_and_unknown_user_same_result` (TC-PLAT-02): the same `LoginRejected`; the unknown path calls `verify_dummy` (spy); the audit row for the unknown user has `actor_id` null and `details.username_sha256`, and no column contains the attempted username.
  - `test_failure_audit_survives` (Review Focus): after a failed login, the `auth.login.failure` row and `last_failed_login_at` are committed.
  - `test_inactive_user_same_401` (ruling 5).
  - `test_repeated_failures_audit_at_10_and_20` (FrozenClock, advanced past each delay): exactly 2 rows after 20 failures.
  - `test_throttled_audit_once_per_period`.
  - `test_rehash_on_login`: a hash with weaker parameters is replaced after a successful login.
  - `test_presented_session_revoked_on_login` (TC-SEC-03).
  - `test_change_password` (ruling 3):
    - all of the user's previous sessions are revoked, the returned session is new, the hash is changed, and the audit row is written;
    - the policy failure reasons are returned as `PasswordRejected("new_password", reason)`;
    - a wrong current password gives `PasswordRejected("current_password", "incorrect")` and increments the throttle state (ruling 4).
  - `test_username_case_and_nul` (Review Focus 4): `"ADMIN"` logs in as `admin`; `"ad\x00min"` → `LoginRejected("unauthenticated")`, with no exception.
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Implement `service.py` and `schemas.py`.**
- [ ] **Step 4: Run the tests to green**, then run `make lint typecheck test-unit`.
- [ ] **Step 5: Commit.** Message: `feat(auth): login, logout, me and password change service (S1-T06, AC-PLAT-01..05, SR-01..05)`.

### Task 6: CSRF, routes and app wiring

**Files:**
- Implement: `apps/api/src/aegissoc/platform/auth/csrf.py`, `apps/api/src/aegissoc/platform/auth/api.py`
- Modify: `apps/api/src/aegissoc/main.py` (D-16 #4)
- Modify: `docs/API_SPECIFICATION.md` §2.2 (D-16 #6: the password response and 503)
- Test: `apps/api/tests/integration/test_auth_api.py`, `apps/api/tests/unit/test_main_wiring.py` (additions)

**Interfaces:**
- Consumes: Task 5.
- Produces:
  - In `api.py`:
    - `@dataclass(frozen=True) class AuthContext(session_id: str, record: SessionRecord)`;
    - the dependency `require_session(request) -> AuthContext` (401 `unauthenticated` when there is no session or it is invalid; reads exactly one cookie named `SESSION_COOKIE`, and two such cookies count as invalid);
    - the dependency `get_auth_service(request) -> AuthService` (from `request.app.state.auth_service`; 503 when it is missing);
    - `def build_auth_router() -> APIRouter` (prefix `/api/v1/auth`).
  - In `csrf.py`:
    - `class CsrfFailed(DomainError)`: `status_code = 403`, `slug = "csrf-failed"`, `title = "CSRF token missing or invalid"`;
    - the dependency `require_csrf(request, ctx: AuthContext) -> AuthContext`, which S1-T07 reuses for every unsafe route.
  - In `main.py`:
    - `create_app(settings=None, health_checks=None, clock: Clock | None = None)`;
    - the lifespan builds `AuthService` (engine through `build_engine`, `build_sessionmaker`, `build_redis`, `SessionStore`, `LoginThrottle`, clock default `SystemClock()`) after the asyncio handler and before `resources.start()`, stores it on `app.state.auth_service`, and on shutdown awaits `redis.aclose()` and `engine.dispose()` with the same bounded-close helper style as the health resources.
  - Redis `ConnectionError`/`TimeoutError` (from `redis.exceptions`) raised inside an auth route or dependency → `503 unavailable`, logged as `auth_backend_unavailable` with `error_type` only.
- Cookie writing: `response.set_cookie(SESSION_COOKIE, id, secure=True, httponly=True, samesite="strict", path="/")`. No `max_age` and no `domain`. The exact header string is asserted in a test.

- [ ] **Step 1: Write the failing tests** with `httpx.AsyncClient(transport=ASGITransport(app), base_url="https://testserver")`, the lifespan run with `asgi-lifespan`-style manual startup (follow the pattern in `test_main_wiring.py`), the test DB and Redis, and FrozenClock.
  - `test_login_sets_hardened_cookie` (TC-PLAT-01, SR-03): 200; the `Set-Cookie` header exactly matches `^__Host-aegis_session=[A-Za-z0-9_-]{43}; HttpOnly; Path=/; SameSite=strict; Secure$` (adjust the order to what Starlette emits, but assert every attribute and no `Max-Age`, `Expires` or `Domain`); the body has `csrf_token` and `user` without `password_hash`.
  - `test_login_failures_identical` (TC-PLAT-02): the unknown-user and wrong-password bodies are equal once `request_id` and `instance` are removed; the same for throttled-unknown and throttled-existing 429s, including `Retry-After`.
  - `test_logout_revokes` (TC-PLAT-03, AC-PLAT-02): 204; `/auth/me` with the old cookie → 401; the Redis key is absent; the response clears the cookie (`Max-Age=0`).
  - `test_expiry_idle_and_absolute` (TC-PLAT-04, AC-PLAT-03): +31 min → 401; with activity every 20 min, at +8 h → 401.
  - `test_session_fixation` (TC-SEC-03): a forged 43-character cookie is not honoured (401 on `/auth/me`); after login the id differs from any presented cookie.
  - `test_csrf` (TC-SEC-08, AC-PLAT-04): logout without the header → 403 `csrf-failed`; with a wrong token → 403; with the right one → 204; password change likewise. Also: no cookie plus a header → 401, not 403.
  - `test_me` (API §2.2): `permissions == permissions_for(role)`; `session.expires_at == created + 8h`; `idle_expires_at == now + 30 min`.
  - `test_password_change_http` (ruling 3): 200 `{csrf_token}` and a new cookie; the old cookie → 401; a policy failure → 422 with `errors[0].loc == ["body", "new_password"]` and no password text in the body.
  - `test_redis_down_is_503` (Review Focus 2): point the app at a closed port → login, me and logout give 503 problem+json; captured logs hold no traceback text and no secret.
  - `test_hostile_cookies` (Review Focus 3), parametrised over the listed values → 401; a spy on the Redis `hgetall` sees no call for malformed values.
  - `test_long_password_422` (Review Focus 4): 129 characters → 422, and `verify_password` and `verify_dummy` are not called.
  - `test_ip_limit_http`: 21 logins from one client → the 21st gets 429 `rate-limited` with `Retry-After`.
  - `test_wiring_closes_resources` (unit, `test_main_wiring.py`): after the lifespan ends, the Redis client is closed and the engine disposed (spies).
- [ ] **Step 2: Run them and see them fail.**
- [ ] **Step 3: Implement `csrf.py`, `api.py` and the `main.py` wiring, and update API §2.2.**
- [ ] **Step 4: Run the tests to green**, then run `make lint typecheck test-unit` and the integration file.
- [ ] **Step 5: Commit.** Message: `feat(auth): auth routes, CSRF and app wiring (S1-T06, AC-PLAT-01..04, SR-03, SR-04, TC-PLAT-01..04, TC-SEC-03, TC-SEC-08)`.

### Task 7: Served-app checks, log hygiene and evidence

**Files:**
- Test: `apps/api/tests/integration/test_served_app.py` (additions), `apps/api/tests/integration/served_app_factory.py` (an auth-enabled factory pointed at the test DB and Redis)
- Evidence: `qa/reports/sprint-01/evidence/EV-S01-T06-001…` (implementer records; header rules as in EV-S01-T09-040: the literal command, UTC time, the full 40-character HEAD, empty `git status --short`, tool versions; private paths as placeholders)

- [ ] **Step 1: Write the failing served tests** under real uvicorn with the production flags.
  - `test_auth_flow_over_the_wire`: login → me → password change → logout. Every stdout and stderr line is JSON. Grep the whole output: the synthetic passwords, every session id and CSRF token seen in responses, and the hex SHA-256 of each session id are absent (TC-SEC-23, SR-18).
  - `test_parallel_login_over_the_wire` (Review Focus 1): 50 concurrent wrong logins for one user, spread over 3 trusted-proxy `X-Forwarded-For` clients so the per-IP limit does not interfere from a fresh state → exactly 5 responses are 401 (the free failures; the 5th sets the delay) and 45 are 429. The `auth.login.failure` row count is 5, and a spy-free check is enough: the count of 401s is the count of verifications.
- [ ] **Step 2: Run them, fix any defect found in Tasks 1 to 6** (commit fixes separately, with their own messages), and run them three times in a row.
- [ ] **Step 3: Run the gates from a clean, committed tree.**
  - `make lint typecheck test-unit`.
  - The integration suite on the test stack.
  - `make test-db-migrate-cycle` on a renamed tree copy (procedure of EV-S01-T09-043: its own compose project, a private `XDG_RUNTIME_DIR`, the Makefile edit recorded as a diff, teardown proven).
  - `make scan` and `uv run bandit -r src`.
  - Record each as an EV-S01-T06 file.
- [ ] **Step 4: Commit the evidence files only.** Message: `test(qa): S1-T06 implementer evidence (EV-S01-T06-001..NNN)`.

---

## Not in this plan

- User administration, `POST /users/{id}/reset-login-throttle`, enforcing route permissions, session revocation on role change or deactivation by an admin (S1-T07).
- `GET /audit-log` and the audit details size cap (S1-T08, S1-T04-SEC-07).
- The bootstrap admin CLI (S1-T10), the generic rate limiter and `RateLimit-*` headers (S2-T02), and TC-SEC-04 through the edge: HSTS and the cookie through Caddy (S1-T12).

## After the build (D-10)

Independent QA validation (TC-PLAT-01 to -04, TC-SEC-01 to -03, -08, -23) and a security review run as separate agent passes. Then comes the PR7 description in `docs/sprints/PR_S1-T06.md`.
