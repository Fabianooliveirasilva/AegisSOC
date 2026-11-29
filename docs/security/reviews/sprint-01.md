# Sprint 1 — Security review notes

Author: Security Reviewer agent (independent of the implementers). Format per `docs/SPRINT_01_EXECUTION_PROTOCOL.md` §7 and `.claude/agents/security-reviewer.md`.
Severity scale: Critical / High / Medium / Low / Info. Findings of **High or above block the task** (§9).

---

## Review context: S1-T01 and S1-T02 (PR2)

| Field | Value |
|---|---|
| Branch | `feat/S1-T01-T02-repo-tooling-backend-skeleton` |
| Commits | `cdd5c9f` (S1-T01), `b796214` (S1-T02). Diff reviewed: `git diff bcb8712..b796214` |
| HEAD at scan time | `b79621461818d1d9132a5961ba6b523a945b1d93` |
| Date (UTC) | 2026-11-22T01:52Z – 01:54Z |
| Environment | Linux 6.8.0-149-generic (Ubuntu 22.04 host, `/bin/sh` = dash), Docker 29.1.3, uv 0.13.7, Python 3.12.16 (project venv), pre-commit 4.7.0 |
| Requirements | SR-16, SR-13, SR-25, SR-26, SR-39, SR-40; threats T-20, T-23, T-25, T-26, T-32 |
| Producer | security-reviewer agent |

### Scanner results (both tasks)

| Scanner | Command | Exit | Result | Raw artefact (SHA-256) |
|---|---|---|---|---|
| Bandit 1.9.4 | `cd apps/api && uv run bandit -r src -f json -o <scratch>/bandit.json -q` | 0 | 0 issues (60 LOC, 0 `#nosec`) | `bandit.json` `ea639824f7fbbbd8ec585700a9006a5327b9b61d8351228250d32b0a7cd217ca` |
| pip-audit 2.10.1 (installed env, dev + runtime) | `cd apps/api && uv run pip-audit -f json -o <scratch>/pip-audit-env.json` | 0 | 80 dependencies, 0 known vulnerabilities. The local `aegissoc` 0.0.0 is skipped (not on PyPI), so `--strict` exits 1 for that reason only | `pip-audit-env.json` `d05fd7462f752eee21713e0445c49d41e96c6ad108484def3e8a168a54a41f66` |
| pip-audit (lockfile, hash-checked) | `uv export --frozen --all-groups --no-emit-project --format requirements-txt -o req-locked.txt` then `uv run pip-audit -r req-locked.txt --require-hashes --disable-pip -f json -o pip-audit-lock.json` | 0 | 79 dependencies, 0 known vulnerabilities | `pip-audit-lock.json` `55b68c135ea525a89e5e9f6e7c3e09050c170ceefdfbbe8a4a7f1467891ed0d8` |
| Gitleaks v8.30.1 (working tree) | `sg docker -c 'make scan'` (runs `docker run --rm -v "$(CURDIR):/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1 dir /repo --redact --no-banner`) | 0 | `scanned ~794720 bytes (794.72 KB) in 279ms` / `no leaks found` | console output only (quoted here) |
| Gitleaks v8.30.1 (full git history, all refs) | `docker run --rm --network none -v "$PWD:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1 git /repo --log-opts=--all --redact --no-banner -f json -r /dev/stdout` | 0 | `10 commits scanned.` / `scanned ~758760 bytes` / `no leaks found`; JSON report empty | `gitleaks-history.json` `e3b0c442…b855` (empty file) |
| Image digest used | `docker image inspect` | — | `ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f` | — |
| Semgrep | — | — | **Not run.** Arrives with S1-T13 (`.semgrep/aegissoc.yml`, container image) | — |
| Trivy fs / config / image | — | — | **Not run.** Arrives with S1-T13; no images exist yet | — |
| pnpm audit | — | — | **Not applicable.** Root `package.json` declares no dependencies and there is no `pnpm-lock.yaml` yet (S1-T11) | — |

**Artefact retention gap:** the raw JSON/log files are in the session scratchpad only. My attempt to copy them under `docs/security/reviews/evidence/` was refused by the session's permission classifier, and I did not work around it. Per §7 the orchestrator or QA should commit the re-produced artefacts under `qa/reports/sprint-01/evidence/` (the commands above are reproducible at the SHA). The hashes above identify the files I produced.

Manual history checks (no secret file ever committed):

```
$ git log --all --name-only --pretty=format: | sort -u | grep -Ei '(^|/)(\.env($|\.)|secrets/|.*\.(pem|key)$|id_rsa|credentials)'
.env.example
$ git grep -nIiE '(password|passwd|secret|token)\s*[:=]\s*["'\'']?[A-Za-z0-9+/_-]{12,}' b796214 -- . ':!apps/api/uv.lock' ':!apps/api/tests/fixtures/*'
(no output)
```

### File-bounds check (§3, §5.2)

| Task | Paths changed | Within §3 bounds? |
|---|---|---|
| S1-T01 (`cdd5c9f`) | `.editorconfig`, `.env.example`, `.gitignore`, `.pre-commit-config.yaml`, `CHANGELOG.md`, `Makefile`, `package.json`, `pnpm-workspace.yaml`, `scripts/check-prereqs`, `scripts/setup-secrets` | **Yes.** `.gitignore` diff has no `-` lines (additions only). Nothing under `infrastructure/compose/secrets/` is tracked (`git ls-files infrastructure` lists only `README.md` and `.gitkeep` files) |
| S1-T02 (`b796214`) | `apps/api/{.importlinter,alembic.ini,pyproject.toml,uv.lock}`, `apps/api/src/aegissoc/**` (41 files), `apps/api/tests/unit/test_skeleton.py`, `apps/api/tests/fixtures/common_passwords.txt` | **Yes.** `apps/api/README.md` (referenced by `readme =`) was already in the planning baseline `2946f06` and is not modified |

No out-of-bounds path.

---

## S1-T01 — Repository tooling (including secret generation)

**Status (initial review): No blocking findings** (0 Critical, 0 High, 2 Medium, 3 Low, 3 Info). I recommend fixing **S1-T01-SEC-01** before S1-T12a starts using the generated files. *Current status after fix cycle 1: see "Re-verification after fix cycle 1" below.*

### What was verified (no finding)

- **Entropy source:** `head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n'` gives 32 bytes (256 bits) as 43 base64url characters. Test T1: all 5 files are 43 characters matching `^[A-Za-z0-9_-]{43}$`, and all 5 values are distinct.
- **File modes:** `umask 077` is set before `mkdir` and before file creation, so files are created `0600`. No window exists in which they are wider. The directory is forced to `0700` even if it already existed with `0755` (T4).
- **No overwrite / idempotent:** a second run reports `0 created, 5 already present`, and the SHA-256 of every file is unchanged (T2).
- **Symlink / TOCTOU:** a planted dangling symlink `redis_password -> ../victim` is counted as kept and **not followed**: the victim is not created (T3). The create uses `set -C` (noclobber). For a path that does not exist, dash opens it with `O_CREAT|O_EXCL`, so a symlink planted between the check and the open makes the create fail instead of being followed. A race with a non-regular object is only possible for the same UID inside a `0700` directory. If `AEGIS_SECRETS_DIR` points at a directory owned by another user, `chmod 700` fails and `set -e` aborts.
- **No secret on stdout, in argv or in Makefile output:** values only travel through the pipe into the file. stdout carries only counts and the directory (T1 grep of stdout for each value: no match). The Make recipes are `@`-silenced. `psql` reads the password inside the container (`$$(cat /run/secrets/...)`), so the echoed recipe has no value. `bootstrap-admin` prompts for the password interactively.
- **Argument handling:** an unknown option is rejected (`setup-secrets: unknown option: --bogus`, exit 2). All expansions of `$target` and `$file` are quoted. `$names` is a fixed internal list.
- **`.gitignore` / `.env.example`:** `infrastructure/compose/secrets/*` is added, and the existing `secrets/` already covers it (`git check-ignore -v --no-index infrastructure/compose/secrets/x` → `.gitignore:5:secrets/`). `.env` and `.env.*` are ignored with `!.env.example`. `.env.example` holds only non-secret settings, and AI is off by default.
- **`check-prereqs`:** only parses tool version output. It handles no secrets and executes no external input.
- **`make clean`:** uses `rm -r --` on a fixed list without `-f`. A symlink is removed as a link and not followed.

### Findings

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| **S1-T01-SEC-01** | **Medium** | `scripts/setup-secrets` line with `( set -C; head -c 32 /dev/urandom \| base64 \| … > "$file" )` | SR-16, T-20, T-32 | **The script fails open: a failure in the entropy source or the encoder creates empty secrets and exits 0.** The subshell's status is that of the last command in the pipeline (`tr`). If `head`/`/dev/urandom` or `base64` fails, the script creates a 0-byte file, counts it as "created" and exits 0. Because existing files are never overwritten or validated, later runs keep the empty "secret" for good. An empty `redis_password` would mean Redis has no auth (contradicts "No default or fixed credentials"). Evidence below (T7–T9) | Generate into a variable, validate, then write: `v=$(head -c 32 /dev/urandom \| base64 \| tr '+/' '-_' \| tr -d '=\n')`; `case $v in *[!A-Za-z0-9_-]*\|'') fail;; esac; [ ${#v} -eq 43 ] \|\| fail`; then `( set -C; printf '%s' "$v" > "$file" )` (`printf` is a dash builtin, so the value is never in argv). Add a unit or QA test that shims `head` to fail and expects a non-zero exit and no file |
| **S1-T01-SEC-02** | **Medium** | `Makefile` `GITLEAKS_IMG`, `scan` target; `.pre-commit-config.yaml` `gitleaks-docker` entry | T-23, T-25, SR-25 / SR-40 (pinning intent), SR-23 (digest pinning for images) | **The Gitleaks image is pinned by a mutable tag (`:v8.30.1`), not by digest, and runs with network access over the whole repository.** `make scan` mounts the repo read-only but with network enabled. That mount includes the git-ignored `infrastructure/compose/secrets/*` and any `.env`. The pre-commit `docker_image` hook is worse: pre-commit itself mounts the repo **read-write** (`pre_commit/languages/docker.py:154` → `-v {cwd}:/src:rw,Z`), including `.git/`. So a re-tagged or compromised image could exfiltrate the local secrets, or write `.git/hooks/*` and get code execution on the host. The likelihood is low (it needs an upstream registry compromise), but the impact is high and the fix is cheap | Pin by digest in both places: `ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:<digest>`. The digest I observed locally is `sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f`; verify it against the upstream release before adopting it. Add `--network none` to the `scan` recipe. In the pre-commit entry, prefix the docker flags (`entry: --network none ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:… git --pre-commit --redact --staged --verbose`; pre-commit passes leading entry tokens to `docker run`). DevOps owns the change; scanner coverage is unchanged, so HC-5 is not triggered |
| S1-T01-SEC-03 | Low | `.pre-commit-config.yaml` `rev:` values | T-23 | Hook repositories are pinned by git **tags** (`v0.17.6`, `v6.0.0`, `v3.1.0`, `v8.30.1`), and tags can be moved upstream. `pre-commit/mirrors-prettier` has been archived upstream and pins an old Prettier (3.1.0) | `pre-commit autoupdate --freeze` (commit SHA + `# frozen: vX` comment). Consider a maintained Prettier hook or a local hook that uses the pnpm-locked Prettier once S1-T11 adds it |
| S1-T01-SEC-04 | Low | `Makefile` `CLEAN_PATHS` (also `COMPOSE`, `GITLEAKS_IMG`) | T-26, SR-39 | Make variables set on the command line override `:=` assignments, so `make clean` is an arbitrary `rm -r` despite the comment "Fixed, relative cache locations". §5.2 offers `make clean` to agents as the safe alternative to `rm -rf`. Evidence: `make -n clean CLEAN_PATHS=/nonexistent-aegis-probe` expands to `for p in /nonexistent-aegis-probe; do … rm -r -- "$p" …`. The same override can swap the scanner image (`GITLEAKS_IMG=…`) | Use `override CLEAN_PATHS := …`, `override GITLEAKS_IMG := …` and `override COMPOSE := …`, or put the literals in the recipes |
| S1-T01-SEC-05 | Low | `scripts/setup-secrets` "kept" branch | SR-16 | Files that already exist are kept without any check of type, size or mode. A pre-existing `0644` 1-byte `redis_password` stays `0644` with 1 byte (T4). This is how SEC-01's empty files persist, and how a hand-made weak secret would be accepted silently | For each kept file: require a regular file (not a symlink) of 43 characters, and `chmod 600` it. Otherwise print a warning that names the file (never the value) and exit non-zero |
| S1-T01-SEC-06 | Info | `Makefile` `logs` target, `$(SERVICE)` unquoted | — | Shell injection through a make argument: `make -n logs 'SERVICE=x; echo INJECTED'` → `… logs -f x; echo INJECTED`. Only the operator controls the argument, so there is no trust boundary today | Validate the value (`case`/`grep -E '^[a-z0-9_-]*$'`) or quote it |
| S1-T01-SEC-07 | Info | `scripts/setup-secrets` `mkdir -p "$target"`, `chmod 700 "$target"` | — | No `--` separator. `AEGIS_SECRETS_DIR=-p` fails closed (`mkdir: falta operando`, exit 1). `chmod` follows a symlinked target directory | `mkdir -p -- "$target"`, `chmod 700 -- "$target"` |
| S1-T01-SEC-08 | Info | `Makefile` `scan` | SR-26, protocol §10 | `make scan` runs Gitleaks in `dir` mode (working tree only). There is no target for the full-history scan that §10 requires after a local secret commit. I ran it manually: 10 commits, no leaks | When S1-T13 adds `.gitleaks.toml`, add a `git --log-opts=--all` stage to `make scan` (and to CI) |

**Evidence for S1-T01-SEC-01** (run against scratch directories only, never the real secrets directory; the shims are throwaway scripts in the session scratchpad that put a failing `head` / `base64` first on `PATH`):

```
== T7 entropy source failure (shim 'head' exits 1, prints nothing) ==
setup-secrets: 4 created, 0 already present (dir: …/sst/d7)
exit=0
600 size=0 …/d7/postgres_app_password
600 size=0 …/d7/postgres_owner_password
600 size=0 …/d7/postgres_superuser_password
600 size=0 …/d7/redis_password
== T8 second run after failure keeps empty files ==
setup-secrets: 0 created, 4 already present (dir: …/sst/d7)
size=0 …/d7/postgres_app_password
== T9 base64 missing (shim) ==
setup-secrets: 4 created, 0 already present (dir: …/sst/d9)
exit=0
size=0 …/d9/postgres_app_password
```

Evidence for the positive checks (T1–T5):

```
== T1 fresh run (--ci) ==            exit=0; "5 created, 0 already present"
700 …/d1 ; 600 for each of the 5 files ; each len=43 charset_ok=yes ; distinct: 5 of 5
secret in stdout? (none)
== T2 rerun idempotent ==            "0 created, 5 already present" ; sha256 diff: unchanged
== T3 dangling symlink planted ==    "3 created, 1 already present" ; victim: No such file or directory
== T4 pre-existing dir 755, file 644 ==  dir -> 700 ; redis_password stays 644, 1 byte   (SEC-05)
== T5 ==  --bogus -> "unknown option", exit=2 ; AEGIS_SECRETS_DIR=-p -> mkdir: missing operand, exit=1
```

---

## S1-T02 — Backend skeleton (dependency and configuration hygiene)

**Status (initial review): No blocking findings** (0 Critical, 0 High, 0 Medium, 1 Low, 4 Info). *Current status: see the re-verification below.* §3 lists S1-T02 for QA only; this section covers the dependency and configuration hygiene the orchestrator asked for.

### What was verified (no finding)

- **Dependencies vs SPRINT_01 §1:** the direct runtime deps match the approved list exactly (`fastapi`, `uvicorn[standard]`, `pydantic`, `pydantic-settings`, `sqlalchemy[asyncio]`, `asyncpg`, `alembic`, `redis`, `argon2-cffi`, `structlog`, `uuid6`). The dev deps also match exactly (`pytest`, `pytest-asyncio`, `pytest-cov`, `httpx`, `ruff`, `mypy`, `import-linter`, `bandit`, `pip-audit`). No dependency outside §1, so **HC-2 is not required**.
- **Lockfile integrity:** `uv lock --check` → `Resolved 81 packages`, exit 0. All 80 third-party packages come from `registry = "https://pypi.org/simple"` (no git, URL or path sources besides the editable project). Every package carries sha256 hashes (465 hashes, none missing).
- **Licences** (from installed metadata): the 34 runtime packages are all permissive (MIT, BSD-2/3, Apache-2.0, PSF-2.0, MIT-0, `MIT OR Apache-2.0`). The dev-only tree adds MPL-2.0 (`certifi`, `pathspec`), which is fine for dev tooling. No GPL/AGPL.
- **Known vulnerabilities:** none (pip-audit on the env and on the hash-checked lock export, see the table above).
- **App factory:** `docs_url=None`, `redoc_url=None`, `openapi_url=None`, with a unit test asserting all three (`tests/unit/test_skeleton.py`).
- **`alembic.ini`:** no `sqlalchemy.url` and no credential. The `sqlalchemy.engine` logger is at WARNING, so SQL is not logged by default.
- **Static analysis config:** ruff selects `S` (flake8-bandit), and only `S101` is ignored, under `tests/**`. mypy is `strict`. Bandit is clean. Nothing in the skeleton deserialises data (SR-13).
- **`common_passwords.txt`:** the header names the source (SecLists `Passwords/Common-Credentials/10k-most-common.txt`), the licence (MIT, Daniel Miessler and contributors, which is SecLists' licence), the retrieval date, and the SHA-256 of the original. I recomputed it: `tail -n +9 … | sha256sum` → `68782d6a4a19a4768d5f15dd66bd534e7a33055cc755411e33f16d18c50fdcce`, which **matches the header**. The body has 10,001 lines and no `#` lines, so the specified comment-skipping loader drops no entry. It contains public data, not credentials.

### Findings

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T02-SEC-01 | Low | `apps/api/pyproject.toml` `[build-system] requires = ["hatchling"]` | T-23, SR-25 | The build backend is not version-bounded and not covered by `uv.lock`. Each isolated build of the editable project (`uv sync`) resolves the latest `hatchling` from PyPI | Bound it (e.g. `hatchling>=1.27,<2`), or rely on `uv sync --frozen` together with uv's `build-constraint-dependencies` |
| S1-T02-SEC-02 | Info | `apps/api/pyproject.toml` dependency specifiers | SR-25 | Only lower bounds (`>=`) are declared. This is fine because `uv.lock` pins everything, as long as CI and the Dockerfile install with `uv sync --frozen` / `--locked` | S1-T12 and S1-T13 must use `--frozen`/`--locked`; I will check this in those reviews |
| S1-T02-SEC-03 | Info | `uvicorn[standard]` extras | SR-23 | The approved extras pull in `watchfiles` (auto-reload), `python-dotenv` (`--env-file`) and `websockets`. They are harmless if unused | S1-T12: the container command must not use `--reload` or `--env-file` (secrets via `*_FILE` only) |
| S1-T02-SEC-04 | Info | transitive `opentelemetry-api` 1.45.2 (via `fastapi` 0.165.0) | T-23 | An unexpected transitive runtime package (Apache-2.0, from PyPI). It comes with an approved direct dependency, so it is not an HC-2 item | None; note it in the PR dependency justification |
| S1-T02-SEC-05 | Info | `common_passwords.txt` provenance | — | The header hash matches the body, but I could not compare it with the upstream file: outbound fetches (`curl`/`wget`) are denied to agents by design | The maintainer can verify once: `sha256sum` of the upstream file at the retrieval date = `68782d6a…fdcce` |

---

## Threat-model change proposals (for the maintainer; not applied)

1. **T-23** (supply chain) mitigations: add "developer tooling executed from container images or hook repositories (Gitleaks, pre-commit hooks, later Semgrep/Trivy) is pinned by digest/commit SHA and run with `--network none` where possible". Today SR-23 covers application images and SR-40 covers GitHub Actions, but neither covers local or CI scanner images (S1-T01-SEC-02/03).
2. **T-20 / T-32**: add to SR-16's verification (TC-SEC-27) that the secret generator **fails closed**: a non-zero exit and no file when entropy or encoding fails, and kept files are validated (S1-T01-SEC-01/05).

## Guardrail observations during this review

- A combined read-only Bash command that included `ls -la infrastructure/compose/secrets` was **denied** before execution, consistent with the secrets-path deny intent (EV-S01-000). I re-ran the command without that path. I did not read the real secrets directory at any point. All secret-generation tests used scratch directories.
- Copying scanner artefacts into `docs/security/reviews/evidence/` was denied by the session's permission classifier. I did not work around it (see "Artefact retention gap").

## Verdict (initial review at `b796214`; superseded by the re-verification below)

| Task | Verdict | Open ≥ High | Notes |
|---|---|---|---|
| **S1-T01** | **No blocking findings** | 0 | Medium: SEC-01 (fail-open secret generation; fix before S1-T12a consumes the files), SEC-02 (Gitleaks image tag-pinned, rw/networked mount). Low: SEC-03, SEC-04, SEC-05. Info: SEC-06 to SEC-08 |
| **S1-T02** | **No blocking findings** | 0 | Low: SEC-01 (unbounded build backend). Info: SEC-02 to SEC-05. No HC-2 needed |

This review approves nothing; merge stays with the maintainer, and the QA notes are separate.

---

## Re-verification after fix cycle 1: S1-T01 and S1-T02 (fix commit `7e69ead`)

| Field | Value |
|---|---|
| Branch | `feat/S1-T01-T02-repo-tooling-backend-skeleton` |
| Fix commit | `7e69ead6ab1c10768bb5a115f8d23627a5f7ca39` on top of `cdd5c9f` and `b796214`. Diff: `git diff b796214..7e69ead` |
| Date (UTC) | 2026-11-22T01:58Z – 02:07Z |
| Environment | as above. Docker commands were run through `sg docker -c` |
| Method | Every fix was checked by **running** it: shims first on `PATH`, `/dev/urandom` bind-mounted over in a user and mount namespace (`unshare -rm`), a full 8 KiB tmpfs, `strace` (execve, openat, delayed openat), a logging docker wrapper and an inspecting docker wrapper, a throwaway git repo, a scratch copy of the `Makefile`. I did not rely on the diff alone. Everything ran in `mktemp -d` scratch directories. The real `infrastructure/compose/secrets/` was never read, written or listed by me. The only exception is that `make scan` mounts the whole repository into Gitleaks, as designed |

### File-bounds check (§3) for `7e69ead`

| Path | Task | Within bounds? |
|---|---|---|
| `.pre-commit-config.yaml`, `Makefile`, `scripts/setup-secrets` | S1-T01 | Yes |
| `apps/api/pyproject.toml` | S1-T02 | Yes |

No other path changed. `git status` after my tests shows only the untracked review and QA notes; no build output was left in the repo (`uv build` wrote to a scratch `--out-dir`).

### Status of each finding

| ID | Sev. | Status | Evidence (summary; details below) |
|---|---|---|---|
| S1-T01-SEC-01 | Medium | **Fixed** | Failing `head` → exit 1, no file. Failing `base64` → exit 1, no file. `head` returning 16 bytes → exit 1. `base64` returning garbage with exit 0 → exit 1. `/dev/urandom` bind-mounted to `/dev/null` (0 bytes) or to a 10-byte file → exit 1, directory empty. Full filesystem (8 KiB tmpfs) → `head: write error: No space left on device`, exit 1, directory empty. Every case left 0 secret files and 0 temp files |
| S1-T01-SEC-02 | Medium | **Fixed** (Info residual) | Digest pinned in the `Makefile` and in the pre-commit entry. Registry: `imagetools inspect ghcr.io/gitleaks/gitleaks:v8.30.1` → index `sha256:c00b6bd0…bbb7f` (multi-arch OCI index: amd64 `b109bc5f…`, arm64 `6b2d5224…`, plus attestations), the same as the pin. `--network none` was really applied: `docker inspect` of the actual containers shows `NetworkMode=none Networks=none` for **both** `make scan` and the pre-commit hook, and the running image is `sha256:c00b6bd0…`. The hook still blocks a staged synthetic `ghp_` token (`RuleID: github-pat`, exit 1, value redacted). Residual: pre-commit still mounts the repo `rw` (inherent to `docker_image`); with no network and a pinned digest, this needs a malicious image at pin time |
| S1-T01-SEC-03 | Low | **Partially fixed** | All four `rev:` values are commit SHAs. `git ls-remote` resolves each claimed tag to exactly the pinned SHA (all lightweight tags, so there is no `^{}` peel), and `git cat-file -t` in the cached clones says `commit` for each. **Open part:** `mirrors-prettier` is still archived upstream and pins Prettier 3.1.0. It is marked as an OPEN ITEM in the config and deferred to S1-T11 |
| S1-T01-SEC-04 | Low | **Fixed** (for the named variables; Info residual SEC-11) | `make -n clean CLEAN_PATHS=/nonexistent-aegis-probe`, `make -n -e clean` with `CLEAN_PATHS` in the environment, `make -n scan GITLEAKS_IMG=evil/img:latest`, `GITLEAKS_IMG=… make -n scan`, and `--eval='override CLEAN_PATHS := …'` all expand to the fixed values |
| S1-T01-SEC-05 | Low | **Fixed** | 13 pre-existing-file cases (table below). Each bad file was reported by name, left **unmodified** (type, mode, size and SHA-256 identical before and after), and the run exited 1. A valid `0600` file is kept, and the run exits 0. A dangling symlink is not followed: the victim is not created |
| S1-T01-SEC-06 | Info | **Fixed** | Scratch `Makefile` copy, fake `docker`: `SERVICE=api` → `[logs] [-f] [api]`. Rejected with exit 2: `x; echo INJECTED`, `` `id` ``, `--since=1h`, `-f`, `a b`, `*`, an embedded newline, and an injection through the environment. `SERVICE=$(id)` is expanded by make to an empty string, so nothing runs. Usability note: a list of several services (`api worker`) is now rejected |
| S1-T01-SEC-07 | Info | **Partially fixed** | `mkdir -p --` and `chmod 700 --` added. `chmod` still follows a symlinked target directory (a `0755` `realdir` behind `linkdir` became `0700`; same UID only). `mktemp "$target/.gen.XXXXXX"` has no `--`: `AEGIS_SECRETS_DIR=-x` makes it fail closed (`mktemp: invalid option -- 'x'`, exit 1, no file) |
| S1-T01-SEC-08 | Info | **Open** (deferred) | `make scan` is still dir mode only. I ran a full-history scan manually (below). Due with S1-T13 |
| S1-T02-SEC-01 | Low | **Fixed** (Info residual) | `requires = ["hatchling>=1.33.0,<2"]`. `uv build` resolves `hatchling==1.33.0` and builds sdist and wheel. Adding a `hatchling>=2` build constraint makes the build fail with "unsatisfiable", which shows the upper bound is enforced. Residual: the build environment (`hatchling` and its deps `packaging`, `pathspec`, …) is still resolved fresh and is not hash-locked; track it in S1-T12 (Dockerfile) |
| S1-T02-SEC-02 … SEC-05 | Info | Unchanged | Carried forward to S1-T12/S1-T13 as stated above |

### New findings introduced by the fix (`scripts/setup-secrets`, `Makefile`)

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T01-SEC-09 | Low | `scripts/setup-secrets`: `( set -C; : > "$file" )` followed by `printf '%s' "$secret_value" > "$file"` | SR-16, T-20 | **Regression of the atomic create I verified in round 1.** The file is now opened twice. `strace` shows `openat(…redis_password, O_WRONLY\|O_CREAT\|O_EXCL)` and then `openat(…redis_password, O_WRONLY\|O_CREAT\|O_TRUNC)`. The second open follows symlinks. Demonstrated by delaying the openat calls with `strace -e inject=openat:delay_enter=3000000` and, between them, replacing the new empty file with a symlink to `race-victim2` (0 bytes, 0644): the script exited 0 and reported "4 created". The 43-byte secret ended up **in the victim file**, which was also `chmod`ed to 600, and `redis_password` was left as a symlink. The code comment ("Noclobber makes the create atomic") is therefore not true for the write. Exploiting it needs the same UID with write access to the 0700 directory (an attacker who could read the secrets anyway), so the severity is Low | Write through the same descriptor the exclusive open returned, e.g. `set -C; exec 3> "$file"; set +C; created_file=$file; printf '%s' "$secret_value" >&3 && exec 3>&-` (an `exec` redirection failure aborts a non-interactive dash, so it fails closed). Alternatively, restore the single-open form of round 1, now with the validated value: `( set -C; printf '%s' "$secret_value" > "$file" )`. Add a test: a symlink planted at the target path makes the run fail and the symlink target stays untouched |
| S1-T01-SEC-10 | Info | `scripts/setup-secrets` `generate()` temp file `"$target/.gen.XXXXXX"` | SR-16 | The new temp file holds the raw 32 random bytes inside the secrets directory. (1) A `SIGKILL` leaves it behind: a shim `base64` that runs `kill -9 $PPID` left `.gen.K6HVl3` (32 bytes, 0600), and the next run ignores it (exit 0, no warning). SIGTERM is handled correctly (exit 143, no residue). The residue is never used as a secret, so the impact is clutter. (2) `head > "$tmp"` reopens the path with `O_TRUNC`, the same pattern as SEC-09. The temp file is not needed: when the padding is stripped, base64 of *n* bytes is 43 characters only for *n* = 32, so `valid_value` alone already detects a short, empty or failed read | `secret_value=$(head -c 32 /dev/urandom \| base64 \| tr '+/' '-_' \| tr -d '=\n')` followed by the existing `valid_value` check (43 chars), with no temp file. Optionally, warn about leftover `.gen.*` files |
| S1-T01-SEC-11 | Info | `Makefile` built-in variables | T-26, SR-39 | `override` locks the five named variables, but the built-ins can still be overridden on the command line. `make clean SHELL=/bin/echo` (scratch copy) ran the recipe through `/bin/echo`, so any program can be run. `make scan PATH=<dir>:…` used a fake `docker` from `<dir>`. `make -n scan CURDIR=/` mounts the host `/` into Gitleaks (read-only, no network). There is no `Bash(make …)` allow rule in `.claude/settings.json` (only `make reset *` is ask), so every make call is still prompted. No trust boundary is crossed | Document that make arguments are operator-controlled. Optionally add `override SHELL := /bin/sh` and use `$(abspath .)` instead of `$(CURDIR)` in `scan`. PATH cannot be fully locked |
| S1-T01-SEC-12 | Info | `scripts/setup-secrets` | SR-16 | The script cannot detect a broken RNG. With a constant 64-byte zero file bind-mounted over `/dev/urandom`, all 4 secrets were identical (same SHA-256) and the run exited 0. If `/dev/urandom` is subverted the host is already compromised, so this is not a defect | Optional and cheap: fail if two generated values in one run are equal |

### Verified positive properties of the new code (no finding)

- **No value leaks.** `strace -f -e execve` over a full `--ci` run recorded 54 execs: `base64`, `tr +/ -_`, `tr -d =\n`, `wc -c`, `head`, `mktemp`, `rm -f -- …/.gen.*`, `chmod 600 -- <file>`, `mkdir`, `dirname`. None of the 5 generated values appears anywhere in the trace (grep per value: no match). `printf`, `[` and `valid_value` are shell builtins or functions. stdout and stderr hold only counts, paths and file names. None of the 13 SEC-05 cases printed the synthetic existing value.
- **Positive path:** `--ci` gives `5 created`, exit 0, dir `700`, 5 × `600`, each 43 characters matching `^[A-Za-z0-9_-]{43}$`, 5 distinct values, no `.gen.*` left. The rerun gives `0 created, 5 already present`, exit 0, and the SHA-256 of every file is unchanged.
- **Error paths and traps:** the EXIT trap removes the temp file and, on a non-zero status, the file created in this run. SIGTERM during generation → exit 143, directory empty. An interruption between the create and the write leaves at most an empty file, which the next run rejects ("is empty", exit 1), so it still fails closed. An unwritable target (`/proc/aegis-probe`) → exit 1.
- **`find -prune -perm 600`:** exact match. It rejects `644`, `400` and `2600` (setgid). The `[ -L ]` and `[ -f ]` checks run first, so `find` only sees regular files. A target named `!` or `(` works, because `find` receives `!/name`, which is not an operator. A target that starts with `-` cannot get this far, because `mktemp` fails first (fail closed). A file that is valid but has a trailing newline (44 bytes) or an embedded NUL is rejected by the `wc -c` = 43 check, which catches what command substitution strips.

SEC-05 matrix (all in scratch directories; "unmodified" = type, mode, size and SHA-256 identical before and after):

```
case                                   message                                              exit  unmodified
valid value, mode 644                  does not have mode 600                               1     yes
empty, 600                             is empty                                             1     yes
symlink -> valid 600 file              is a symlink                                         1     yes
dangling symlink                       is a symlink (victim not created)                    1     yes
garbage, 14 bytes                      does not hold a valid 43-character secret            1     yes
43 bytes, bad charset (= +)            does not hold a valid 43-character secret            1     yes
valid + trailing newline (44 bytes)    does not hold a valid 43-character secret            1     yes
43 chars + embedded NUL                does not hold a valid 43-character secret            1     yes
directory                              is not a regular file                                1     yes
FIFO 600                               is not a regular file (no hang)                      1     yes
valid, mode 400                        does not have mode 600                               1     yes
valid, mode 2600                       does not have mode 600                               1     yes
valid, mode 600 (control)              (kept)                                               0     yes
```

In every case the other three missing files were still created (`600`, 43 bytes) before the non-zero exit.

SEC-01 evidence (excerpt):

```
== shim head (exit 1) ==        exit=1  setup-secrets: ERROR: could not generate a valid value for postgres_superuser_password   dir: empty
== shim base64 (exit 1) ==      exit=1  (same message)  dir: empty
== shim head (16 bytes) ==      exit=1  dir: empty
== shim base64 (garbage, 0) ==  exit=1  dir: empty
== /dev/urandom -> /dev/null ==  (unshare -rm; mount --bind)  head|wc -c = 0 ; exit=1 ; dir: empty
== /dev/urandom -> 10-byte file ==  exit=1 ; dir: empty
== full tmpfs (8 KiB) ==        head: write error: No space left on device ; exit=1 ; dir: empty
```

SEC-02 evidence (logging and inspecting docker wrappers; paths shortened):

```
WRAP-DOCKER argv: [run] [--rm] [-u] [1000:139] [-v] [repo.3pjGAz:/src:rw,Z] [--workdir] [/src] [--network] [none]
                  [ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0…bbb7f] [git] [--pre-commit] [--redact] [--staged] [--verbose]
INSPECT (pre-commit hook) NetworkMode=none Networks=none Image=sha256:c00b6bd0…bbb7f Mounts=repo.3pjGAz->/src:rw=true User=1000:139
INSPECT (make scan)       NetworkMode=none Networks=none Image=sha256:c00b6bd0…bbb7f Mounts=mk.oCVQac->/repo:rw=false
staged synthetic ghp_ token: Detect hardcoded secrets....Failed / RuleID: github-pat / Secret: REDACTED / leaks found: 1 (exit 1)
```

SEC-03 evidence:

```
9026c9127e153371d7a78dfcb0c45ae2046a3d10  refs/tags/v0.17.6   astral-sh/ruff-pre-commit     (pinned: same)
3e8a8703264a2f4a69428a0aa4dcb512790b2c8c  refs/tags/v6.0.0    pre-commit/pre-commit-hooks   (pinned: same)
ffb6a759a979008c0e6dff86e39f4745a2d9eac4  refs/tags/v3.1.0    pre-commit/mirrors-prettier   (pinned: same)
83d9cd684c87d95d656c1458ef04895a7f1cbd8e  refs/tags/v8.30.1   gitleaks/gitleaks             (pinned: same)
```

### Scanner results at `7e69ead`

| Scanner | Command | Exit | Result | Raw artefact (SHA-256, scratchpad) |
|---|---|---|---|---|
| Bandit 1.9.4 | `cd apps/api && uv run bandit -r src -f json -o <scratch>/bandit.json -q` | 0 | 0 issues, 60 LOC, 0 `#nosec` | `4ced7680…5fe15f22` |
| pip-audit 2.10.1 (env) | `uv run pip-audit -f json -o …` | 0 | 80 deps, 0 vulns (`aegissoc` skipped, local) | `d05fd746…41f66` (byte-identical to round 1) |
| pip-audit (hash-checked lock export) | `uv export --frozen --all-groups --no-emit-project …` then `pip-audit -r … --require-hashes --disable-pip` | 0 | 79 deps, 0 vulns. `uv lock --check`: `Resolved 81 packages` | `55b68c13…0ed8` (byte-identical to round 1) |
| Gitleaks (pinned digest), `sg docker -c 'make scan'` on the **working tree** | as in the `Makefile` | **2** (gitleaks exit 1) | `leaks found: 1`: `generic-api-key` in **untracked** `qa/reports/sprint-01/evidence/MANIFEST.md:14`, entropy 3.55. This is a false positive: the "Generic API Key" match is a SHA-256 evidence hash next to the word `secrets` (`t01_secrets.sh … : 84009c54…`). It is not a secret and not part of the reviewed commits | `make-scan.txt` `d10eb8b7…e1`; redacted JSON `eada6c92…9e25` |
| Gitleaks `dir` on the committed tree (`git archive 7e69ead`) | `docker run --rm --network none -v <tree>:/repo:ro <pinned> dir /repo --redact` | 0 | `no leaks found` (~715 KB) | console |
| Gitleaks `git`, full history, all refs | `… git /repo --log-opts=--all --redact -f json` | 0 | `11 commits scanned`, `no leaks found`; JSON `[]` | `37517e5f…b570` |
| Semgrep, Trivy | — | — | **Not run.** Arrive with S1-T13 | — |

**Observation (process, not a T01 code defect):** once the QA evidence manifest is committed, `make scan` and the future CI secret scan will fail on the false positive above. The QA author can reword or restructure the line so that no hash sits next to a word that triggers the rule. Alternatively, the maintainer can decide on a `.gitleaks.toml` allowlist in S1-T13. I do not grant or write waivers; this is a recommendation only.

The artefact retention gap from round 1 still applies. The raw files are under the session scratchpad `rv2.YX4V5v/` only, and they are reproducible with the commands above.

### Threat-model proposals (update)

Proposals 1 and 2 above still stand. The fix implements both for S1-T01, so they can now become verification items in TC-SEC-27. Proposal 3: in SR-16's verification, add "secret files are created with a single exclusive open (no second open by path)" (SEC-09).

## Verdict (after fix cycle 1, at `7e69ead`)

| Task | Verdict | Open ≥ High | Remaining Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T01** | **No blocking findings** | 0 | **0** (SEC-01 and SEC-02 Fixed) | Low: SEC-03 (partial: archived Prettier mirror, deferred to S1-T11), **SEC-09 (new: two-open create race)**. Info: SEC-07 (partial), SEC-08 (deferred to S1-T13), SEC-10, SEC-11, SEC-12 (new). I recommend fixing SEC-09 together with SEC-10 (both are small changes in `generate`/write) before S1-T12a consumes the files. It does not block |
| **S1-T02** | **No blocking findings** | 0 | 0 | SEC-01 Fixed (Info residual: build environment not hash-locked → S1-T12). Info SEC-02 to SEC-05 unchanged |

This review approves nothing. Merge stays with the maintainer, and the QA notes are separate.

---

## Re-verification after fix cycle 2: S1-T01 (fix commits `ec6bf1d` and `d5a6fd8`)

| Field | Value |
|---|---|
| Branch | `feat/S1-T01-T02-repo-tooling-backend-skeleton` |
| Fix commits | `ec6bf1d` (`.pre-commit-config.yaml` only) and `d5a6fd8f4eca5fc3e2d22a05b1cb98e7d8cb6b46` (`scripts/setup-secrets` only). Diff: `git diff 7e69ead..d5a6fd8 -- scripts/setup-secrets`. Script SHA-256 at `d5a6fd8`: `5b402f12…82664d92` |
| Date (UTC) | 2026-11-22T02:15Z – 02:28Z |
| Environment | as above; `/bin/sh` is dash 0.5.11 (Ubuntu); bash 5 used only for comparison. Docker through `sg docker -c` |
| Method | All tests **run**, in `mktemp -d` scratch directories only. PATH shims for `od` (fixed input, failure, signals, and a simulated concurrent attacker that plants an object at the target path inside the check-to-open window), `strace` (execve/openat/write, delayed `write`), `unshare -rm` bind mounts over `/dev/urandom` and small tmpfs mounts, a throwaway git repo for the pre-commit change. The real `infrastructure/compose/secrets/` was not read, written or listed; `make scan` mounts the repository read-only, as designed |

File bounds: `ec6bf1d` changes only `.pre-commit-config.yaml`, `d5a6fd8` only `scripts/setup-secrets` (S1-T01). Within bounds. While I worked, the working tree also showed uncommitted QA round-3 files under `qa/reports/sprint-01/` (another agent's pass). I did not touch them, and they are not part of the reviewed commits.

### Status of SEC-09, SEC-10, SEC-12

| ID | Sev. | Status | Evidence |
|---|---|---|---|
| S1-T01-SEC-09 | Low | **Fixed** (residual: new Low SEC-13) | `strace` of a full run: per file, one `newfstatat` (ENOENT), then one `openat(…, O_WRONLY\|O_CREAT\|O_EXCL, 0666) = 3`, then `dup2(3,1)` and `write(1, …, 43)`. There is **no** `O_TRUNC` open and no `chmod`/`fchmodat` on any file (the only `fchmodat` is the directory, `0700`). Round-2 race repeated: every `write` was delayed 1.5 s and, during the delay, the new `postgres_superuser_password` was renamed away and replaced by a symlink to `victimA` (0 bytes, `0644`). Result: `victimA` **still 0 bytes, 0644**. The 43-byte secret went into the original inode (the renamed file, `0600`). No write or chmod reached the victim. The run exits 0 ("4 created"), and the next run rejects the swapped-in symlink ("is a symlink", exit 1) |
| S1-T01-SEC-10 | Info | **Fixed** | There is no temp file, no `mktemp`, and no `head`/`base64`/`tr` (0 matches in the script). An `od` shim sending `SIGKILL` to the script during generation leaves **0 entries** in the directory (exit 137). With `SIGTERM` the run exits 143, also with 0 entries. Fail-closed generation still holds: `od` exits 1 → exit 1, 0 files. 31-byte source → exit 1, 0 files. `/dev/urandom` bind-mounted to `/dev/null` → exit 1, 0 files. Full tmpfs (write fails) → `printf: I/O error`, exit 1, and the file this run created is removed |
| S1-T01-SEC-12 | Info | **Partially fixed** | Within one run the guard works. With a constant source (zero file through an `od` shim, and separately bind-mounted over `/dev/urandom` with `unshare -rm`), the first file is created, then "random source produced a duplicate value; refusing", exit 1. Shim tests of 305 vectors all gave exit 1 with exactly 1 file. **Across runs it does not work.** The guard only remembers values from the current run, so simply re-running gives `exit 1, 1, 1, 0`. After 4 runs there are **4 secret files with the same SHA-256** (`0f007385…`), and the last run reports "1 created, 3 already present", exit 0. Fix (cheap): add each existing value that passes validation to `seen` (it is already read into `existing`), so a duplicate against a kept file is also refused. Severity stays Info (a subverted `/dev/urandom` means the host is already compromised) |

### Other attempts to break `d5a6fd8` (no finding unless stated)

- **Encoder correctness and bias.** I compared the output with `base64 -w0 | tr '+/' '-_' | tr -d '='` for 305 inputs: all zero, all `0xff`, the bytes 0–31 and 224–255, a vector that hits the last two alphabet characters, and 300 random vectors. There were **0 mismatches**. The alphabet string is the RFC 4648 §5 URL-safe alphabet in the correct order. Each character comes from an exact 6-bit field (`>> k & 63`), with no modulo, so there is no bias. The final 2-byte group gives 3 characters, and the last carries 4 bits. This is 10 × 24 + 16 = 256 bits, and 32 bytes give 43 characters. `od -tu1` pads with spaces, not leading zeros, so no value is read as octal by `$(( ))`. The largest intermediate value is 2^24 − 1. Each value decodes back to exactly 32 bytes.
- **Entropy.** `od -An -v -N 32 -tu1 /dev/urandom` reads 32 bytes. `-v` stops `*` line suppression, and `[ "$#" -eq 32 ]` rejects short output, so nothing is truncated. 4 or 5 values per run were distinct.
- **`set -- $raw` / `case $seen`.** `od` output contains only digits and blanks, so globbing and word splitting cannot produce anything else. An `IFS=0123456789` inherited from the environment had no effect: dash and bash both reset `IFS`, and the run created 4 valid files. The `case` pattern `*" $secret_value "*` quotes the value, and values are already restricted to `[A-Za-z0-9_-]`, so the match is literal. Only a malicious `od` earlier on `PATH` could inject other words, and that is operator-level control, not a trust boundary.
- **fd 3.** An `od` shim listing `/proc/$$/fd/3` shows fd 3 **closed** in every `od` child. The secret descriptor exists only between `exec 3>` and `exec 3>&-`, and only builtins run in that window. If the caller passes in its own fd 3, the first `od` inherits it. That is harmless: it is the caller's descriptor, and the script closes it at the first create. On the write-error path, the EXIT trap's `rm` inherits fd 3, which points at the file being removed. This is harmless.
- **Argv, environment, stdout and stderr.** `strace -f -s 65535 -v -e execve` over a `--ci` run and a re-run (28 execs: `od`, `mkdir`, `chmod`, `dirname`, and for existing files `find`, `cat`, `wc`) found **0 matches** for any of the 5 values in argv or envp, stdout or stderr. `printf`, `[`, `b64char` and `valid_value` are builtins or functions. No secret variable is exported, so nothing reaches `/proc/<pid>/environ`. Values do sit in shell memory, as in any generator. Core dumps are governed by the host's `ulimit -c`.
- **Modes at creation.** `umask 077` runs before `mkdir -p`. With the caller's umask at `000`, a new nested target `a/b` and every intermediate directory came out `700`, and the file `600`. No chmod by path happens on files, so there is no window.
- **Existing-file validation** (12-case matrix rerun; each case "exit 1, unmodified, other 3 files created" unless noted): 644, empty, symlink to a valid file, dangling symlink (the victim was not created), garbage, valid value plus newline, embedded NUL, directory, FIFO (no hang), 400, 2600 → each rejected with the right message. A valid `0600` file is kept (exit 0). The result is unchanged from round 2.
- **Pre-commit change `ec6bf1d`.** The config has no top-level `exclude`. The two new `exclude: ^qa/reports/[^/]+/evidence/` keys sit only under `end-of-file-fixer` and `prettier`, and the `gitleaks-docker` hook has no `exclude`/`files`. I tested this in a throwaway repo with a copy of the config, a synthetic `ghp_` token staged in `qa/reports/sprint-99/evidence/tok.json`, and a no-EOL JSON file both inside and outside that directory. `pre-commit run gitleaks-docker` → **Failed, `RuleID: github-pat`, `File: qa/reports/sprint-99/evidence/tok.json`, leaks found: 1** (value redacted). The fixers changed only `other/noeol.json`; the evidence file kept its SHA-256. A `dir` scan of the same repo with the pinned image (as `make scan` runs it) → leaks found: 1. `make scan` has no path filter, and there is no `.gitleaks.toml`. **No scanner is weakened.**

### New findings in `d5a6fd8`

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T01-SEC-13 | Low | `scripts/setup-secrets:159-166` (`set -C; exec 3> "$file"`) and its comment | SR-16, T-20 | **noclobber is not a pure `O_EXCL` open.** dash (and bash) first runs `stat()`, which follows symlinks. If the path exists and is *not a regular file*, the shell opens it `O_WRONLY` without `O_EXCL` and keeps the descriptor. Using an `od` shim as a simulated concurrent attacker, I planted an object in the window between the `[ -e ]` check and the open (the window includes the whole `od` run). Results: **symlink → FIFO** and **plain FIFO**: the attacker's reader got the **43-byte secret**, and the run exited 0 with "4 created". **Symlink → `/dev/null`**: the value was discarded, exit 0, "4 created" (the next run flags "is a symlink"). **Symlink → `/dev/full`**: `printf: I/O error`, exit 1, and the EXIT trap then **removed the planted symlink, which this run did not create** (its target was untouched). Planted regular file, symlink to a regular file, dangling symlink, or symlink to a directory: the open failed, exit 2, nothing was written or removed, and the victim was untouched. The precondition is the same as for SEC-09: same UID with write access to the `0700` directory, so the attacker could read the secrets anyway. The code comment "it fails if the path exists, even as a symlink" is therefore not accurate | After the open, check the **descriptor**, not the path, and only then claim the file: `[ -f /dev/fd/3 ] && [ ! -s /dev/fd/3 ] \|\| { exec 3>&-; echo …; exit 1; }`, followed by `created_file=$file`. Tested in dash: a symlink to a FIFO is detected as "not regular", so the run refuses instead of writing. Opening a FIFO with no reader still blocks, so the residual is a hang, not a leak. Correct the comment. Add a test: a FIFO planted at the path is never written to |
| S1-T01-SEC-14 | Info | `scripts/setup-secrets:160-164` | SR-16 | The "could not create" branch is dead code in dash. A failing redirection on the special built-in `exec` aborts the non-interactive shell **before** the `if` runs, and `2>/dev/null` hides the shell's own message. Planted regular file, dangling symlink, symlink to a directory or full inode table (tmpfs `nr_inodes=3`) each gave **exit 2 with no output at all**. bash gives exit 1 with the message; `bash --posix` gives exit 1, silent. The run still fails closed, so only the diagnostics are lost | Use `command exec 3> "$file"` (POSIX: `command` removes the special-built-in fatal-error rule). Tested in dash, bash and `bash --posix`: the error branch is reached and the script continues to its own `exit 1`. Drop `2>/dev/null` so the cause (EEXIST, ENOSPC, …) is shown |
| S1-T01-SEC-15 | Info | `scripts/setup-secrets` (whole generation path) | SR-16, SR log hygiene | **The xtrace leaks the secret values.** `sh -x scripts/setup-secrets <scratch>` writes each value in full to stderr, on 5–8 trace lines per value (`secret_value=…`, `seen=…`, `printf %s …`), plus the raw decimal bytes (`set -- 23 237 …`) and every `out=` and `ch=` step. Under bash, the trace can also be enabled from the environment (`SHELLOPTS=xtrace` or a `BASH_ENV` that runs `set -x`): 5 lines per value. Under dash, neither `SHELLOPTS` nor `ENV` has any effect on a non-interactive shell (0 lines). The `Makefile` runs the script through its `#!/bin/sh` shebang. This is pre-existing (round-1 and round-2 versions also traced `printf '%s' "$secret_value"`) and needs an operator to turn tracing on. It matters if a CI job ever runs `make setup` or the script with `-x` or under bash with tracing, because the values would land in CI logs | Add `set +x` right after `set -eu`. This works even when the script is started as `sh -x`, and limits the trace to the first line. Optionally, state in the header: "do not run under xtrace" |
| S1-T01-SEC-16 | Info | `scripts/setup-secrets:111,153` | SR-16 | `seen` keeps every value generated in the run and is never cleared. In a normal run this only matters for process memory. If the script is **sourced** (`. scripts/setup-secrets`, which is not supported), `seen` stays in the caller's shell with all 4 values, and `umask 077`, `set -eu` and the traps remain set. dash also ignores arguments given to `.`, and `$0` is the caller, so the target resolves relative to the caller's working directory (in my scratch test it went to `<cwd>/../infrastructure/compose/secrets`) | `seen=""` before the final `echo`. Optionally, refuse to be sourced. Low priority |

### Scanner results at `d5a6fd8`

| Scanner | Command | Exit | Result | Raw artefact (SHA-256, session scratchpad `scan-d5a6fd8.9DONQS/`) |
|---|---|---|---|---|
| Bandit 1.9.4 | `cd apps/api && uv run bandit -r src -f json -o … -q` | 0 | 0 issues, 60 LOC, 0 `#nosec` | `bandit.json` `9f96d9b7…e960efd2a3` |
| pip-audit 2.10.1 (env) | `uv run pip-audit -f json -o …` | 0 | 80 deps, 0 vulns | `pip-audit.json` `d05fd746…41f66` (byte-identical to round 2) |
| pip-audit (hash-checked lock export) | `uv export --frozen --all-groups --no-emit-project`, then `pip-audit -r … --require-hashes --disable-pip`. `uv lock --check`: `Resolved 81 packages` | 0 | 79 deps, 0 vulns | `pip-audit-locked.json` `55b68c13…0ed8` (byte-identical to round 2) |
| Gitleaks (pinned digest), `sg docker -c 'make scan'` on the working tree | as in the `Makefile` | 0 | `scanned ~1.04 MB`, **no leaks found**. The round-2 false positive in `MANIFEST.md` no longer triggers | `make-scan.txt` `e1565bb9…c011b` |
| Gitleaks `dir` on the committed tree (`git archive d5a6fd8`) | `docker run --rm --network none -v <tree>:/repo:ro <pinned> dir /repo --redact` | 0 | ~928 KB, no leaks found | console (`tree.log`) |
| Gitleaks `git`, full history, all refs (mirror clone) | `… git /repo --log-opts=--all --redact` | 0 | 16 commits scanned, no leaks found | console (`history.log`) |
| Semgrep, Trivy | — | — | **Not run.** They arrive with S1-T13 | — |

The artefact retention gap still applies: the raw files are in the session scratchpad only, and they can be reproduced with the commands above.

### Threat-model proposals (update)

Proposal 3 (single exclusive open) is met for regular files. I propose to extend it: "the opened descriptor is verified to be a new, empty regular file before the value is written; a non-regular object at the path is refused" (SEC-13). Proposal 4: SR-16 verification adds "secret generators disable shell tracing and never write values to stdout or stderr, including under `-x`" (SEC-15).

## Verdict (after fix cycle 2, at `d5a6fd8`)

| Task | Verdict | Open ≥ High | Open Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T01** | **No blocking findings** | 0 | **0** | Low: SEC-03 (partial, deferred to S1-T11), **SEC-13 (new: noclobber opens a planted FIFO or device; same-UID precondition)**. Info: SEC-07 (partial), SEC-08 (deferred to S1-T13), SEC-11, SEC-12 (partial: no guard across runs), SEC-14 (new: silent exit 2), SEC-15 (new: xtrace leaks values), SEC-16 (new: `seen` not cleared). SEC-09 and SEC-10 are **Fixed**. I recommend SEC-13, SEC-14, SEC-15 and the SEC-12 cross-run check as one small follow-up before S1-T12a consumes the files. None of them blocks |
| **S1-T02** | **No blocking findings** | 0 | 0 | Unchanged since round 2. `d5a6fd8` and `ec6bf1d` do not touch S1-T02 paths. Bandit and pip-audit results are identical |

This review approves nothing. Merge stays with the maintainer, and the QA notes are separate.

---

## S1-T03 — Core (log redaction, error model, request id, cursor validation, config secret loading)

| Field | Value |
|---|---|
| Branch | `feat/S1-T03-core` |
| Commit | `61bbdd6` (`61bbdd6103b8a40fbbb656a9934fdd40fb01a3f3`). Diff reviewed: `git diff 8489ea3..61bbdd6` (14 files, +1703/−6) |
| Date (UTC) | 2026-11-22T02:58Z – 03:01Z |
| Environment | Linux 6.8.0-149-generic, Python 3.12 (project venv), uv 0.13.7, Docker 29.1.3. Libraries in the venv: structlog 26.1.0, pydantic 2.14.4, pydantic-settings 2.16.3, FastAPI 0.165.0, Starlette 1.10.0, uvicorn 0.54.0 |
| Method | Clean export with `git archive 61bbdd6 apps/api` into the session scratchpad. Attack scripts ran against that copy with `python -I`. A throwaway FastAPI app wired `RequestIdMiddleware` and `install_error_handlers` the way `main.py` is expected to, and ran under uvicorn on `127.0.0.1:18731`, driven by a raw-socket client. The real secrets directory was never read. Synthetic secret marker: `S3CRET-VALUE-xyz` |
| Requirements | SR-18, SR-16, SR-13, SR-09, SR-22 (context only); AC-PLAT-10; audit finding B-2; threats T-22, T-08, T-14, T-25 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, **1 Medium**, 7 Low, 8 Info). I recommend closing **S1-T03-SEC-01** before any endpoint that handles credentials (S1-T06) merges. The fix can land in this task or in the `main.py` wiring (S1-T05/S1-T09), but it must be tracked.

### File-bounds check (§3)

`git diff --name-only 8489ea3..61bbdd6 | grep -vE '^apps/api/(src/aegissoc/core/|tests/unit/core/)'` prints nothing, so every path is within S1-T03 bounds. `uv.lock` and `pyproject.toml` are unchanged (`git diff --quiet 8489ea3 61bbdd6 -- uv.lock pyproject.toml` → exit 0). The only new import, `uuid6` in `core/ids.py`, was already a declared and locked dependency from S1-T02 (MIT), so this task adds no dependency. The working tree has an untracked `qa/api/core_s1t03/`. It is not part of `61bbdd6` and I did not review it.

### Scanner results

| Scanner | Command | Exit | Result | Raw artefact (SHA-256) |
|---|---|---|---|---|
| Bandit 1.9.4 | `cd apps/api && uv run bandit -r src -f json -o <scratch>/bandit.json -q` | 0 | 0 issues, 540 LOC, 0 `#nosec` | `bandit.json` `7504d385…6bb0c` |
| pip-audit (installed env) | `uv run pip-audit -f json -o <scratch>/pip-audit-env.json` | 0 | 80 deps, 0 known vulnerabilities | `pip-audit-env.json` `d05fd746…1f66` (identical to the S1-T02 run) |
| pip-audit (lockfile, hash-checked) | `uv export --frozen --all-groups --no-emit-project …` then `pip-audit -r req-locked.txt --require-hashes --disable-pip` | 0 | 79 deps, 0 known vulnerabilities | `pip-audit-lock.json` `55b68c13…d0d8` (identical to the S1-T02 run) |
| Gitleaks v8.30.1 (working tree) | `sg docker -c 'make scan'` (digest-pinned image, `--network none`, `:ro`) | 0 | `scanned ~1367225 bytes (1.37 MB) in 519ms` / `no leaks found` | console only |
| Gitleaks v8.30.1 (commit range) | `docker run --rm --network none -v "$PWD:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0… git /repo --log-opts=8489ea3..61bbdd6 --redact --no-banner` | 0 | `1 commits scanned.` / `no leaks found` | console only |
| Semgrep, Trivy | — | — | **Not run.** They arrive with S1-T13 | — |
| pnpm audit | — | — | Not applicable (no frontend change) | — |

Attack-run outputs (scratchpad, `…/scratchpad/t03/`): `log_attack.out` `cc7aa112…e110`, `log_blowup.out` `563dad2f…d0c7`, `client.out` `c7aaf91e…e2ba`, `uvicorn.stdout` `38bdc997…69ef`, `uvicorn.stderr` `50e8a446…ef88`, `cursor_attack.out` `8fcadf0d…d6f8`, `config_attack.out` `874a0950…40eb`, `fifo.out` `296a37e9…856c`. The same artefact retention gap as in earlier rounds applies: the orchestrator or QA should re-produce and commit them under `qa/reports/sprint-01/evidence/` if they are needed.

### What was verified (no finding)

- **Redaction at depth and case:** `PASSWORD=`, nested `{"a":{"b":{"password":…}}}`, `[{"password":…}]`, bytes values and bytes keys (`{b"password": …}`), header dicts (`X-CSRF-Token`, `set-cookie`, `Authorization`), `.bind(session_id=…)` and `contextvars.bind_contextvars(csrf_token=…)` are all dropped. A non-string key whose `__str__` returns `"password"` is dropped too, because `str(key)` is matched.
- **Logger created before `configure_logging()` is redacted:** `early = get_logger("early")` before configuration, then `early.info("e", password=S)` → `{"logger_name": "early", "event": "e", …}`, with no value.
- **Log forging:** newlines, CR, ANSI ESC, U+2028 and U+0085 in values **and keys** are JSON-escaped (`"k\n{\"f\":1}": "v"`, `"\u001b[31m"`, `"k y"`). No second line can be forged (SR-18).
- **Depth and cycles:** a 5000-deep dict and self-referencing dicts and lists stop at depth 8 with `"[truncated]"`. No `RecursionError`.
- **`format_exc_info` does not print frame locals:** `password = S` as a local in the raising frame does not appear (structlog's plain `format_exc` path).
- **Error model, 4xx:** 422 bodies carry only `loc`/`msg`/`type`. Pydantic `input` and `ctx` are dropped, so neither the submitted `password` nor the `extra` field value is reflected. The same holds for query validation (`?limit=S3CRET…` → `int_parsing`, no value). Malformed JSON → 400 `bad-request` "Malformed JSON body", with no parser position or excerpt. A non-string `HTTPException.detail` (`{"secret": …}`) is replaced by the title. `instance` never includes the query string.
- **Error model, 500:** the body is the fixed `internal-error` problem: no trace, no class, no message, no path to a source file. The app's own log line has `error_type`, `path` and `request_id` only. The 500 response still carries `X-Request-ID`.
- **Response splitting:** an `HTTPException` header value with `\r\nSet-Cookie:` is refused by the server (`RuntimeError: Invalid HTTP header value.`), and the connection closes with no response. No header is injected.
- **X-Request-ID:** `fullmatch` on `[A-Za-z0-9-]{8,64}`. Too short, 65 characters, `<script>`, a space, `!` and Latin-1 `é` are all replaced by a fresh UUIDv7 and never echoed. ASGI lowercases header names, so `X-REQUEST-ID` works the same. With duplicate headers the first one wins, and if it is invalid a fresh id is generated (the second one is not used as a fallback). A handler-set `X-Request-ID` is replaced: only one header goes out. `request_id` is only ever written into JSON or one header value from a restricted alphabet, so there is no log or header injection.
- **Cursor (B-2):** the 512-character length and alphabet check runs **before** any decode (1,000,000 characters → 400 in 41 µs). Padding, a non-canonical last base64 character, a BOM, invalid UTF-8, a list payload, duplicate keys, extra or missing keys, `v` of `true` or `1.0`, a bool, float, `NaN`, `1e2`, or `"5"` where an int is expected, `2**63`, a braced or uppercase UUID, naive or `+01:00` or `Z` datetimes, and a key type that differs from the sort field are all rejected with the fixed `"Invalid cursor"` (the input is never echoed, the chained exception is suppressed with `from None`). A 300-digit integer is rejected (it is out of range, well below Python's int-parsing limit). Nesting depth is bounded by the length cap, so there is no `RecursionError`. `decode_cursor` returns typed values (`str | int | datetime`, `uuid.UUID`). No module in `core/` builds SQL text (`git diff … | grep -E 'text\(|execute\('` finds nothing), so forging a cursor gives only what a bound parameter under the caller's permissions allows. Timing does not matter: there is no secret to compare against.
- **Config:** `extra="forbid"` plus `PrivateAttr` means neither `Settings(_database_password=…)` nor `Settings(database_password=…)` is accepted, and `AEGIS_DATABASE_PASSWORD` / `AEGIS__DATABASE_PASSWORD` in the environment have no effect (the secret still comes from the file). `repr`, `model_dump`, `model_dump_json`, `vars()` and `__pydantic_private__`'s string form do not contain the secret. Errors for a missing file, a directory, `/dev/null`, a file holding only `"\n"` and non-UTF-8 content name the path only. The `UnicodeDecodeError` (which would show bytes) is suppressed with `from None`, and the formatted traceback contains neither the content nor the decode error. `AEGIS_ENV=production` is rejected (`Literal["local","ci"]`). In `local`, missing `*_FILE` values fail closed.

### Findings

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| **S1-T03-SEC-01** | **Medium** | `core/errors.py` `_handle_unhandled` (module docstring: "The server log gets the exception class and the request id, not the message"); `core/logging.py` processor order (`redact_sensitive` before `format_exc_info`) | SR-18, T-22 | **Unhandled exceptions reach the server log with their full message and traceback, unredacted and not as JSON.** Starlette's `ServerErrorMiddleware` calls the `Exception` handler, sends the 500, and then **re-raises** so the server can log it. uvicorn's `uvicorn.error` logger then writes `Exception in ASGI application` plus the full traceback to stderr. That includes the exception message and, for a Pydantic `ValidationError` raised inside a service, `input_value='<the submitted value>'`. So the docstring's guarantee does not hold in a real deployment. Realistic carriers of secrets in exception text: Pydantic errors on internal models built from request data (login bodies in S1-T06), and driver errors (asyncpg `DETAIL: Key (…)=(…)`). The same applies inside the app: any `log.exception(…)` / `exc_info=True` renders the message via `format_exc_info`, which runs **after** redaction, so the `exception` field is never redacted | (a) In `configure_logging`, take over stdlib logging: route `uvicorn`, `uvicorn.error` and the root logger through `structlog.stdlib.ProcessorFormatter` with the same JSON and redaction chain, and drop `exc_info` on `uvicorn.error` "Exception in ASGI application" records (the app's own line already gives class plus request id). Alternatively, (b) add an outermost pure-ASGI guard that swallows the re-raised exception after the 500 has been sent. Also decide on a policy for `exc_info` in app logs: either strip `exc_info` and log only `error_type`, or put a processor after `format_exc_info` that keeps only the frame list and the exception class. Add a test: a route raising `ValueError("…S3CRET…")` and an internal `ValidationError` with a password input; capture **stdout and stderr** of the server/app logging and assert the marker is absent (proposed TC under TC-SEC-20) |
| S1-T03-SEC-02 | Low | uvicorn access log (wiring outside `core/`, noted here because the `instance` design relies on it) | SR-18, T-22 | The uvicorn access log is plain text (not JSON) and records the **full query string**: `"GET /boom?token=S3CRET-VALUE-xyz HTTP/1.1" 500`. `errors.py` deliberately keeps query strings out of `instance` because "they may hold tokens", but the access log writes them anyway | In S1-T05/S1-T09 wiring, run uvicorn with `--no-access-log` (or a `log_config`) and emit a JSON access line from middleware with method, path (no query), status, duration and `request_id`. Or redact query values whose names match the sensitive pattern |
| S1-T03-SEC-03 | Low | `core/logging.py` `_SENSITIVE_KEY`, `_clean` | SR-18 | **Gaps in the key denylist.** Not redacted: `pwd`, `passwd`, `credential(s)`, bare `csrf`, `private_key`, `ingest_key` and other `*_key` names, `anthropic_key` (SR-18 names Anthropic keys explicitly), and `dsn` (`postgresql://u:S3CRET@h/db` was logged verbatim). Keys are not normalised, so `ｐａｓｓｗｏｒｄ` (fullwidth), `pass​word` and `pаssword` (Cyrillic а) bypass it. That matters only where keys come from untrusted data, such as a logged header or JSON dict. `set`/`frozenset` values are not traversed and render as `repr`: `{("password", S)}` gave `"{('password', 'S3CRET-VALUE-xyz')}"`. Sequences of pairs (`[("password", S)]`) are not treated as mappings | Extend the pattern to `passw(or)?d\|pwd\|secret\|token\|session\|authori[sz]ation\|cookie\|csrf\|credential\|api[-_]?key\|private[-_]?key\|(^\|[-_])key$\|dsn`. Normalise the key first: `unicodedata.normalize("NFKC", str(key))`, then remove `Cf` characters, then casefold. Traverse `set`/`frozenset` as lists. Add the cases above to `test_core_logging.py` |
| S1-T03-SEC-04 | Low | `core/logging.py` `_clean` | T-14 | **No breadth or size bound, so shared references expand exponentially.** Depth is capped at 8, but a dict that references itself under *n* keys expands to n⁸ nodes: n=5 → 1.7 MB in 0.05 s, n=7 → 17.4 MB in 0.53 s, n=10 → about 10⁸ nodes (not run). A flat 2,000,000-item list → a 16.9 MB log line in 0.86 s. JSON parsed from a request cannot build shared references, so an attacker can trigger this only if code logs a large untrusted collection. That is why the severity is Low | Cap the items per container (for example 100, then `"[truncated]"`) and the total node budget per event. Track `id()` of containers already visited and emit `"[cycle]"`. Optionally cap the length of rendered strings |
| S1-T03-SEC-05 | Low | `core/pagination.py` `_decode`, `_decode_key` | B-2, SR-09 | **The decoder is not as strict as its docstring claims, and some `str` keys will fail later as a 500.** Accepted although `encode_cursor` never produces them: whitespace JSON (`{"v": 1, "k": 5, …}`), reordered keys, `A` escapes, `-0`. Also accepted as `str` keys: `"a\u0000b"` (PostgreSQL `text` rejects NUL, so the bound parameter will raise a driver error and the client gets a 500 instead of a 400) and a lone surrogate `"\ud800"` (cannot be UTF-8 encoded by the driver, also a 500). The nil UUID is accepted (harmless). There is no security bypass because the values stay bound parameters, but it is an availability and error-hygiene gap and the docstring is wrong | After parsing, rebuild with `encode_cursor(key, id)` and require `== token`. That enforces the canonical form fully, and a surrogate raises `UnicodeEncodeError` (a `ValueError`) → 400. Additionally reject `str` keys that contain `\x00`–`\x1f` or surrogates. Add tests |
| S1-T03-SEC-06 | Low | `core/config.py` `read_secret_file` | SR-16, T-14 | `path.read_bytes()` has **no type or size check**. A FIFO blocks startup forever (`timeout 5 … Settings()` → exit 124). A 200 MiB file of NUL bytes is accepted as the password (432 MiB RSS, 0.72 s). `/dev/zero` would exhaust memory. A symlink is followed (`link → /etc/hostname` was accepted). The path is operator-controlled (an environment variable or Docker secret), so there is no remote trust boundary | `fd = os.open(path, os.O_RDONLY \| os.O_NONBLOCK \| os.O_CLOEXEC)`. Use `os.fstat` and require `S_ISREG`, then read at most `MAX_SECRET_BYTES + 1` (for example 4096) and reject anything longer. Reject NUL and control characters in the value. Following a symlink is fine, because Docker secrets can be symlinks; just document it |
| S1-T03-SEC-07 | Low | `core/config.py` `database_url`, `redis_url` (plain `str`) | SR-16, SR-18 | **A secret can still enter through an environment variable.** `AEGIS_DATABASE_URL=postgresql://u:S3CRET@h/db` is accepted and printed by `repr(settings)` (`leak_in_repr=True`), and it would appear in a `ValidationError` `input_value` and in any log of the settings. That contradicts the module docstring ("Secrets are never read from plain environment variables") | Validate both URLs and reject any URL with a password in its userinfo (`urllib.parse.urlsplit(u).password is not None` → `ValueError("… must not contain a password; use *_PASSWORD_FILE")`, without echoing the URL). Or type them as `SecretStr` |
| S1-T03-SEC-08 | Low | `core/logging.py` (documented limit) | SR-18 | **Redaction covers keys only, never text.** `log.info(f"login password={S}")` and `exception="password=…"` are logged verbatim. I find this limit **acceptable** as a design choice, because redacting free text is unreliable. It is only safe with a mechanical guard, because SR-18 is a hard requirement | When S1-T13 adds `.semgrep/aegissoc.yml`, add a rule against f-strings, `%` or `.format` in the first argument of `log.*` calls, and against passing `password`/`token`/`secret` variables as positional arguments. Until then, reviewers check it by hand |
| S1-T03-SEC-09 | Info | `core/errors.py` `_slug_and_title` | AC-PLAT-10 | Statuses outside the table map to `bad-request` / "Bad request" while keeping their own status: 405 → `{"type": ".../bad-request", "title": "Bad request", "status": 405, "detail": "Method Not Allowed"}`, and 418 likewise. `type`/`title` no longer match the status. This is not a disclosure | Add `405 method-not-allowed` (keep `Allow`), or map unknown 4xx codes to a generic `client-error` slug. Ask the maintainer whether API_SPECIFICATION §1.3 should list 405 |
| S1-T03-SEC-10 | Info | `core/errors.py` `_handle_http_exception` | T-22 | `HTTPException.detail` (when it is a string) and `.headers` pass through verbatim. Both are developer-controlled today (Starlette's own details are "Not Found" and "Method Not Allowed"), but a future `HTTPException(400, f"user {name} …")` would reflect input or internal data | Prefer `DomainError` subclasses with fixed details in services. Consider passing through only an allowlist of headers (`Allow`, `Retry-After`, `WWW-Authenticate`) |
| S1-T03-SEC-11 | Info | `core/errors.py` `instance=request.url.path` | T-22 | `instance` reflects the percent-decoded path, including control characters (`"/S3CRET-VALUE-xyzX-Injected: 1\u001b[31m"`) and long paths (a 20,000-character path → a 20,173-byte body). It is JSON-encoded, sent only to the same requester and bounded by the server's request-line limit. **Acceptable** | Optionally truncate `instance` (for example to 256 characters) |
| S1-T03-SEC-12 | Info | `core/request_id.py` | T-08 | A client can choose any valid id, including one that another request already used, so correlation by `request_id` can be confused on purpose. This is inherent to accepting client ids | When the trusted-proxy work lands (S1-T09), consider accepting client ids only from the trusted proxy, or log both `client_request_id` and a server-generated id |
| S1-T03-SEC-13 | Info | `core/config.py` | SR-13 | `SecretStr` pickles in plain text (`pickle.dumps(settings)` contains the secret). `model_copy(update={"_database_password": "X"})` can overwrite a private secret. `copy.deepcopy` keeps the secret. None of this is reachable from input, and SR-13 already forbids `pickle` | No action beyond SR-13 enforcement (Bandit/Semgrep) |
| S1-T03-SEC-14 | Info | `core/config.py` | SR-16 | `AEGIS_DATABASE_PASSWORD=…` is silently ignored instead of rejected, so an operator who sets it believes it took effect (it fails safe, because the file is still required) | Optionally fail fast if `AEGIS_*_PASSWORD` (without `_FILE`) is present |
| S1-T03-SEC-15 | Info | `core/config.py` `read_secret_file` | SR-16 | Only one `\n` is stripped, so a CRLF-terminated file keeps a trailing `\r` in the password ("crlf value ends with CR: True"). This only causes an authentication failure, not a disclosure | Document it, or also strip one `\r\n` |
| S1-T03-SEC-16 | Info | `core/logging.py` `get_logger` | — | `log.info("e", event=…)` raises `TypeError` (structlog's `event` positional). A future handler logging a dict that contains `event` would turn a log call into a 500 | Avoid `**untrusted_dict` in log calls (reviewer checklist item) |

**Evidence for S1-T03-SEC-01** (throwaway app under uvicorn 0.54.0; `/boom` raises `RuntimeError("db password=S3CRET-VALUE-xyz …")`, `/boom-validation` builds a model with an invalid password):

```
$ client: GET /boom?token=S3CRET-VALUE-xyz
HTTP/1.1 500 Internal Server Error
x-request-id: 01a20131-7162-7f22-b289-229d67168563
content-type: application/problem+json
{"type":"https://aegissoc.local/problems/internal-error","title":"Internal server error","status":500,"detail":"An internal error occurred.","instance":"/boom","request_id":"01a20131-…"}
leak S3CRET: False                                   <- response body is clean

uvicorn.stdout:
{"logger_name": "aegissoc.errors", "error_type": "RuntimeError", "path": "/boom", "request_id": "01a20131-…", "event": "unhandled_exception", "level": "error", …}
INFO:     127.0.0.1:54190 - "GET /boom?token=S3CRET-VALUE-xyz HTTP/1.1" 500 Internal Server Error   <- SEC-02

uvicorn.stderr:
5:   ERROR:    Exception in ASGI application
       (… full traceback, starlette/middleware/errors.py line 186 re-raise …)
60:  RuntimeError: db password=S3CRET-VALUE-xyz at /srv/app/x.py
61:  ERROR:    Exception in ASGI application
119: pydantic_core._pydantic_core.ValidationError: 2 validation errors for Login
124:   String should have at least 100 characters [type=string_too_short, input_value='S3CRET-VALUE-xyz', input_type=str]
```

App logger with `exc_info` (`log_attack.out`): `[exc_info-msg] leak=True … "exception": "Traceback (most recent call last):\n … ValueError: bad password S3CRET-VALUE-xyz"`.

**Evidence for S1-T03-SEC-03 / SEC-08** (`log_attack.out`, excerpts):

```
[pwd] leak=True        [passwd] leak=True     [credential] leak=True   [csrf] leak=True
[api_key: ingest_key] leak=True   [private_key] leak=True   [dsn] leak=True
[fullwidth] leak=True  out='{… "ｐａｓｓｗｏｒｄ": "S3CRET-VALUE-xyz" …}'
[zero-width] leak=True [cyrillic-a] leak=True
[set-of-tuples] leak=True out='{… "a": "{(\'password\', \'S3CRET-VALUE-xyz\')}" …}'
[obj-repr] leak=True   (object whose __repr__ prints a secret; documented limit)
[event-text] leak=True out='{… "event": "login password=S3CRET-VALUE-xyz" …}'   (documented limit, SEC-08)
[upper] leak=False  [nested-dict] leak=False  [list-dict] leak=False  [bytes-key] leak=False  [early-logger] leak=False
```

**Evidence for S1-T03-SEC-04** (`log_blowup.out`): `self-ref dict with 5 keys: 0.05s, 1699313 bytes` / `7 keys: 0.53s, 17431755 bytes`; `big list time 0.86 s, bytes 16888993`.

**Evidence for S1-T03-SEC-05** (`cursor_attack.out`):

```
[whitespace json] ACCEPTED key=5      [reordered keys] ACCEPTED key=5     [unicode escape in str] ACCEPTED key='A'
[NUL in str key] ACCEPTED key='a\x00b'                 [lone surrogate] ACCEPTED key='\ud800'
[-0] ACCEPTED key=0                    [uuid nil] ACCEPTED
[bool] / [float] / [NaN int] / [1e2 int] / [int as str] / [int64 max+1] / [dup key] / [uuid upper] / [dt +01] / [dt Z] / [padding] / [long 1e6] -> 400 detail='Invalid cursor'
```

**Evidence for S1-T03-SEC-06 / SEC-07** (`config_attack.out`, `fifo.out`):

```
[symlink to /etc/hostname] OK …
[200MiB sparse file] OK …   time 0.72 s maxrss MiB 432
[url with password] OK repr=Settings(env='local', database_url='postgresql://u:S3CRET-VALUE-xyz@h/db', …)  leak_in_repr=True
FIFO: exit=124 (124 = killed by timeout, i.e. blocked on FIFO)
[binary content] ValidationError leak=False: "… secret file …/bin is not valid UTF-8 [type=value_error, input_value={'database_password_file'…}, …]"
[traceback of binary-content failure] leak: False | mentions UnicodeDecodeError: False
```

### Threat-model change proposals (for the maintainer; not applied)

1. **T-22** mitigations: add "server and third-party loggers (uvicorn, stdlib) are routed through the same JSON and redaction pipeline; server tracebacks for handled 500s are suppressed or reduced to class plus request id". Add a test case under TC-SEC-20: "a 500 caused by an exception whose message or Pydantic input contains a marker secret leaves no trace of it on stdout or stderr".
2. **SR-18** verification: "access logs omit query strings (or redact sensitive parameters)" (SEC-02), and "sensitive-key matching is Unicode-normalised" (SEC-03).
3. **SR-16**: "connection URLs must not contain passwords; secret files must be regular files of bounded size" (SEC-06, SEC-07).

### Verdict (S1-T03 at `61bbdd6`)

| Task | Verdict | Open ≥ High | Open Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T03** | **No blocking findings** | **0** | **1**: SEC-01 (unhandled-exception message and Pydantic `input_value` reach uvicorn's stderr traceback; app `exc_info` is unredacted) | Low: SEC-02 (access log query string), SEC-03 (denylist gaps, Unicode, sets), SEC-04 (exponential expansion / no size cap), SEC-05 (non-canonical cursors; NUL/surrogate str keys → future 500), SEC-06 (secret file type/size), SEC-07 (password in URL settings), SEC-08 (text redaction limit, accepted with Semgrep follow-up). Info: SEC-09 … SEC-16 |

SEC-01 should be fixed, or tracked with an owner and a test, before S1-T06 (authentication) merges, because that is the first code path where secrets reach exceptions. This review approves nothing. Merge stays with the maintainer, and the QA notes are separate.

---

## Re-verification at `e9d1473`: S1-T03 (fix commit for S1-T03-SEC-01 … SEC-16)

| Field | Value |
|---|---|
| Branch | `feat/S1-T03-core` |
| Commit | `e9d1473` (`e9d1473883d5d33b86791ab0a4e8b49ac9e60e15`). Diff reviewed: `git diff 61bbdd6..e9d1473` (10 files, +625/−47; source: `core/config.py`, `core/errors.py`, `core/logging.py`, `core/pagination.py`, `core/request_id.py`) |
| Date (UTC) | 2026-11-22T18:36Z – 18:38Z |
| Environment | Same as the initial S1-T03 review (Python 3.12 project venv; structlog 26.1.0, pydantic 2.14.4, FastAPI 0.165.0, Starlette 1.10.0, uvicorn 0.54.0) |
| Method | Clean export with `git archive e9d1473 apps/api` into the session scratchpad. All attack scripts were rewritten (the earlier scratchpad was gone) and ran with `python -I` against the export. A throwaway FastAPI app wired `RequestIdMiddleware` and `install_error_handlers` and ran under `uvicorn.run(...)` with uvicorn's default log config on `127.0.0.1:18732`, driven by a raw-socket client. Secret files were synthetic files in the scratchpad; the real secrets directory was never read. Marker: `S3CRET-VALUE-xyz` |
| Requirements | SR-18, SR-16, SR-09; AC-PLAT-10; B-2; T-22, T-14, T-08 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, **1 Medium still open: SEC-01, now narrowed to the server/stdlib path**, 4 Low open or partially fixed, 1 new Low, Info items below).

### File-bounds check (§3)

`git diff --name-only 61bbdd6..e9d1473 | grep -vE '^apps/api/(src/aegissoc/core/|tests/unit/core/)'` prints nothing (exit 1), so the commit stays within S1-T03 bounds. `uv.lock` and `pyproject.toml` are unchanged (`git diff --quiet 61bbdd6 e9d1473 -- uv.lock apps/api/pyproject.toml pyproject.toml` → exit 0). The new imports (`os`, `stat`, `traceback`, `unicodedata`, `urllib.parse`) are stdlib, so no dependency was added. The untracked `qa/**` files in the working tree are not part of `e9d1473` and I did not review them.

### SEC-01: plain answer

**It is not closed by this commit. It is partially fixed.**

- **Fixed (app logger):** `render_exception` replaces structlog's `format_exc_info` and keeps only the frames and the exception type. `log.exception(...)`, `exc_info=True`, `exc_info=<exception>`, `exc_info=sys.exc_info()`, chained exceptions, `ExceptionGroup`, `add_note()` and a Pydantic `ValidationError` with a password input all leave no marker in the app's JSON line (`log_attack.out`, nine `exc_info-*` cases, all `leak=False`). Under uvicorn, `/app-exc` (handled `ValueError("bad password …")` + `log.exception`) gives a JSON line with frames and `ValueError` only.
- **Still open (server path):** the fix does nothing about stdlib or uvicorn logging. `configure_logging` still configures structlog only (`PrintLoggerFactory`), and Starlette's `ServerErrorMiddleware` still re-raises after the 500 is sent. uvicorn's `uvicorn.error` logger still writes `Exception in ASGI application` and the full traceback, **with the exception message and the Pydantic `input_value`**, to stderr as plain text:

```
uvicorn.stderr (e9d1473, default uvicorn log config):
5:   ERROR:    Exception in ASGI application
60:  RuntimeError: db password=S3CRET-VALUE-xyz at /srv/app/x.py
61:  ERROR:    Exception in ASGI application
119: pydantic_core._pydantic_core.ValidationError: 1 validation error for Login
121:   String should have at least 100 characters [type=string_too_short, input_value='S3CRET-VALUE-xyz', input_type=str]
```

The response bodies are still clean (`leak S3CRET in response: False` for `/boom` and `/boom-validation`), and the app's own `unhandled_exception` line still holds only `error_type`, `path` and `request_id`. The `core/errors.py` module docstring still says "The server log gets the exception class and the request id, not the message". That is still false for a real deployment.

**What closing it needs, and who owns each part.** The remaining work spans three file sets:

1. **Core code (S1-T03 bounds, so it can be done in this task):** a stdlib bridge in `core/logging.py`. `configure_logging` routes the root, `uvicorn` and `uvicorn.error` loggers through `structlog.stdlib.ProcessorFormatter` with the same `render_exception` + `redact_sensitive` + JSON chain. Or, as an alternative, an outermost pure-ASGI guard in `core/` that swallows the exception re-raised after `http.response.start` was sent.
2. **`main.py` wiring (S1-T09, which owns `main.py` middleware wiring):** install the guard as the outermost middleware, or call the bridge at app creation.
3. **uvicorn invocation (S1-T12, DevOps, which owns `backend.Dockerfile` and the compose `api` service):** run uvicorn with `log_config=None` (or a JSON `--log-config`) so its default `dictConfig` does not replace the bridge at startup. The same step closes SEC-02 (`--no-access-log`).

If the maintainer does not want the core part in S1-T03, it has to be recorded as a tracked item with an owner (I suggest S1-T09) and a test. The test: a route raising `ValueError("…S3CRET…")` and an internal `ValidationError` with a password input, run under real uvicorn with **stdout and stderr captured**, asserting the marker is absent (proposed TC under TC-SEC-20). Either way it must close **before S1-T06 (authentication) merges**. Severity stays **Medium**, so it does not block S1-T03.

### Status of each finding

| ID | Sev. | Status at `e9d1473` | Evidence (clean export) |
|---|---|---|---|
| SEC-01 | Medium | **Partially fixed.** App `exc_info` is fixed. The uvicorn stderr traceback with message and `input_value` is **open**, and the docstring is still inaccurate (see above) | `log_attack.out` `exc_info-*` all `leak=False`; `uvicorn.stderr` lines 60, 121 |
| SEC-02 | Low | **Open** (outside `core/`; owner S1-T12 uvicorn flags or S1-T09 JSON access middleware) | `uvicorn.stdout`: `"GET /boom?token=S3CRET-VALUE-xyz HTTP/1.1" 500` |
| SEC-03 | Low | **Partially fixed.** Now redacted: `pwd`, `passwd`, `credential(s)`, `csrf`, `private_key`, `dsn`, fullwidth, zero-width (U+200B), soft hyphen (U+00AD), `ſecret` (long s), `bytes` keys, sets and frozensets of pairs, lists of pairs, ASGI header pairs (`(b"cookie", …)` dropped, `(b"x-ok", b"1")` kept). **Still logged verbatim:** `ingest_key`, `anthropic_key` (SR-18 names Anthropic keys), `signing_key`, a bare `key`, `bearer`, `jwt`, `otp`. Cyrillic look-alikes and combining marks (`pássword`) are now a documented limit, which I accept | `log_attack.out`: `[ingest_key] leak=True`, `[anthropic_key] leak=True`, `[signing_key] leak=True`, `[key] leak=True`, `[bearer]/[jwt]/[otp] leak=True`; `[cyrillic-a]`, `[combining] leak=True` (documented) |
| SEC-04 | Low | **Fixed** (a node budget of 2000 per event). A new side effect is reported as SEC-17 | self-ref dict n=5/7/10/50: 0.002–0.003 s, 37–43 KB (was 17.4 MB at n=7); 2,000,000-item list: 0.078 s, 10.9 KB (was 16.9 MB). Strings are still not capped (a 20 MB string gives a 20 MB line, 0.08 s). That is the optional part of the suggestion and stays Info |
| SEC-05 | Low | **Fixed.** Canonical re-encode check plus NUL and surrogate refusal on both encode and decode | `cursor_attack.out`: whitespace JSON, reordered keys, `A`, `\/`, `-0`, NUL, lone surrogate → 400 `"Invalid cursor"` (cause `None`, context suppressed); the encoder refuses NUL and surrogates with `ValueError`; round-trips OK; 1,000,000 chars → 400 in 585 µs. Residual Info: `\u0001`-style control characters are canonical JSON and still accepted (harmless for PostgreSQL `text`) |
| SEC-06 | Low | **Fixed.** fd-based `O_NONBLOCK`, `fstat` + `S_ISREG`, at most 4097 bytes read | `config_attack.out`: FIFO, symlink→FIFO, `/dev/zero`, `/dev/null` and a directory → "is not a regular file" (no hang); 200 MiB sparse and 4097 bytes → "too large"; exactly 4096 → OK; whitespace-only → rejected; max RSS 33 MiB (was 432 MiB). A symlink to a regular file is followed (documented, acceptable). Residual Info: a NUL byte inside the value is accepted |
| SEC-07 | Low | **Partially fixed.** Userinfo passwords are rejected without echo (`postgresql://u:S@h/db`, `redis://:S@h`, even an empty `u:@`), and `hide_input_in_errors=True` keeps the input out of `str(ValidationError)` and the traceback. **Still accepted and printed by `repr(settings)`:** a password in the **query string** (`postgresql://u@h/db?password=S`, `redis://h:6379/0?password=S`, which SQLAlchemy/asyncpg and redis-py both honour) and a libpq keyword DSN (`host=h user=u password=S`) | `[url password in query] OK leak_in_repr=True`, `[redis password in query] OK leak_in_repr=True`, `[libpq keyword DSN] OK leak_in_repr=True`. `exc.errors()` still contains the input by default (`leak_errors_default=True`), as the new `Settings` docstring says (`include_input=False` required) |
| SEC-08 | Low | **Open, accepted limit** (Semgrep rule pending S1-T13). The docstring now lists it | `[event-text] leak=True` |
| SEC-09 | Info | **Open** | `/only-post` GET → 405 with `"type": ".../bad-request"`, `"title": "Bad request"`, `allow: POST` |
| SEC-10 | Info | Open (no change; developer-controlled) | — |
| SEC-11 | Info | Open, accepted | — |
| SEC-12 | Info | Open (S1-T09 trusted-proxy work) | — |
| SEC-13 | Info | Open, no action beyond SR-13 | — |
| SEC-14 | Info | **Open**: `AEGIS_DATABASE_PASSWORD=…` is still silently ignored | `[plain AEGIS_DATABASE_PASSWORD] OK` |
| SEC-15 | Info | **Fixed** (one CRLF or LF stripped) | `crlf value ends with CR: False` |
| SEC-16 | Info | Open (reviewer checklist item) | — |

Other changes I checked (no finding):

- **Request id context:** `bind_contextvars` tokens plus `reset_contextvars` restore the outer binding. On one keep-alive connection, `actor` bound in request 1 is absent from request 2's line, and request 2 gets its own `request_id` (`uvicorn.stdout`). There is no cross-request context leak under uvicorn.
- **Bodyless statuses:** `HTTPException(204, headers={"X-Extra": "1"})` → `204` with no body, `x-request-id` present, and no duplicate header.
- **`render_exception` robustness:** a string `exc_info` is dropped (no crash, no echo). `stack_info=True` passes through as a boolean only (there is no `StackInfoRenderer`). Frame locals never appear. Source lines of the frames do appear, which is acceptable because they are code, not data.
- **`RecursionError` removed from the cursor `except`:** a 180-deep `[[[…]]]` payload inside the 512-character cap → 400. The length cap bounds nesting well below the recursion limit.

### New findings in `e9d1473`

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| **S1-T03-SEC-17** | Low | `core/logging.py` `_Walk` applied to the whole `event_dict` | SR-18 (log usefulness), T-08, T-14 | **The node budget is shared with the record's own fields, so one large value erases `event`, `level`, `timestamp` and `request_id`.** `info("login_failed", attacker_list=list(range(5000)))` with `request_id` bound renders as `{"logger_name": "t", "attacker_list": [... "[truncated]"], "[truncated]": true}`: there is no `event`, `level`, `timestamp` or `request_id` (`[budget-displacement]` in `log_attack.out`). A sensitive key after the cut-off is still not emitted (`[sensitive-after-budget] leak=False`), so this is not a disclosure. It does make a log line uncorrelatable and unfilterable by level, and anyone who can make the app log a large collection controls that | Walk each top-level value with its own budget (or reserve budget for the top level). Or apply `_Walk` to user-supplied values only and add `level`, `timestamp` and context after redaction. At minimum, never truncate the top-level keys `event`, `level`, `timestamp`, `request_id` and `logger_name`. Add a test |

Info notes (no new IDs): the `MAX_SECRET_BYTES` read is a single `os.read`, which on some network or FUSE filesystems can return fewer bytes and would silently shorten a password (fails closed as an authentication error, no disclosure). The ASGI header pairs that are kept render as `"b'x-ok'"` (`repr` of bytes), which is cosmetic.

### Scanner results at `e9d1473`

| Scanner | Command | Exit | Result | Raw artefact (SHA-256) |
|---|---|---|---|---|
| Bandit 1.9.4 | `uv run --frozen bandit -r <export>/apps/api/src -f json -o <scratch>/bandit.json -q` | 0 | 0 issues, 670 LOC (all of `src/`), 0 `#nosec` | `bandit.json` `8fe591cc…8886` |
| pip-audit (installed env) | `uv run --frozen pip-audit -f json -o <scratch>/pip-audit-env.json` | 0 | No known vulnerabilities | `pip-audit-env.json` `d05fd746…1f66` (identical to the earlier runs) |
| pip-audit (lockfile, hash-checked) | `uv export --frozen --all-groups --no-emit-project --format requirements-txt` then `pip-audit -r req-locked.txt --require-hashes --disable-pip` | 0 | No known vulnerabilities | `pip-audit-lock.json` `55b68c13…d0d8` (identical) |
| Gitleaks v8.30.1 (commit range) | `docker run --rm --network none -v "$PWD:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0… git /repo --log-opts=61bbdd6..e9d1473 --redact --no-banner` | 0 | `1 commits scanned.` / `no leaks found` | console only |
| Gitleaks v8.30.1 (working tree) | same image, `dir /repo --redact --no-banner` | 0 | `scanned ~1938437 bytes (1.94 MB)` / `no leaks found` | console only |
| Semgrep, Trivy | — | — | Not run (they arrive with S1-T13) | — |

Attack-run outputs (scratchpad `…/scratchpad/out/`): `log_attack.out` `f12ddc4f…41ca`, `client.out` `9c6e14bb…dc7f3`, `uvicorn.stdout` `9fbab10b…b9cb3`, `uvicorn.stderr` `0a140557…1b75`, `cursor_attack.out` `3f78092b…c7f3`, `config_attack.out` `6290e8a5…3aa3`. The retention gap from earlier rounds still applies: QA or the orchestrator should re-produce and commit them under `qa/reports/sprint-01/evidence/` if they are needed.

### Threat-model proposals (update)

Proposals 1–3 from the initial S1-T03 review stand unchanged. Addition to SR-16 proposal 3: "connection settings must not carry a password in userinfo, **query parameters or keyword DSNs**" (SEC-07 residual). Addition to SR-18: "the redaction size bound must not remove the record's `event`, `level`, `timestamp` and `request_id`" (SEC-17).

### Verdict (S1-T03 at `e9d1473`)

| Task | Verdict | Open ≥ High | Open Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T03** | **No blocking findings** | **0** | **1**: SEC-01, server/stdlib path only (uvicorn stderr traceback with message and `input_value`). Needs the core bridge or guard plus `main.py` and uvicorn wiring; owner to be assigned by the maintainer (suggested: core part in S1-T03 or S1-T09, uvicorn flags in S1-T12). Must close before S1-T06 merges | Low: SEC-02 (open), SEC-03 (partial: `*_key`, `anthropic_key`, `bearer`, `jwt`, `otp`), SEC-07 (partial: query-string and keyword-DSN passwords), SEC-08 (accepted, Semgrep pending), **SEC-17 (new)**. Fixed: SEC-04, SEC-05, SEC-06, SEC-15. Info open: SEC-09 … SEC-14, SEC-16 |

This review approves nothing. Merge stays with the maintainer, and the QA notes are separate.

## S1-T12a — Test data services (hardened postgres/redis, disposable overlay, roles script, `test-db-up`/`test-db-down`)

| Field | Value |
|---|---|
| Branch | `feat/S1-T12a-data-services` |
| Commit | `3037b42` (`3037b42caca6f1b24b3c1886513427e3c5cc85da`). Diff reviewed: `git diff main..3037b42` (4 files, +210/−1) |
| Date (UTC) | 2026-11-22T19:20Z – 19:44Z |
| Environment | Ubuntu 22.04, Linux 6.8.0-149; Docker 29.1.3; Docker Compose 2.40.3; images `postgres:16-alpine@sha256:f2f98726…afb6d` (PostgreSQL 16.16), `redis:7.4-alpine@sha256:7f7d30b7…7fbe` (Redis 7.4.12); ShellCheck 0.11.0 (`koalaman/shellcheck:stable`); Gitleaks v8.30.1 (pinned digest from the Makefile) |
| Method | Clean export (`git archive 3037b42`) into the session scratchpad. Every runtime test ran on **my own throwaway compose projects** (`aegis-sec-t12a`, `-600`, `-inj`, `-fail`, `-disk`, plus `aegis-sec-longsyntax`) with **throwaway secrets generated in the scratchpad**. I did not use project `aegissoc-test`, because QA had a stack running under that name. I did not touch project `aegissoc`, and I did not run `make test-db-up`/`test-db-down`, because `test-db-down` brings down `aegissoc-test`. I never read the real `infrastructure/compose/secrets/`: the Read/`ls` deny rule fired once, as designed. I never printed secret values; leak checks use `grep -cF -f <secret file>`, so the pattern comes from the file and not from argv. All throwaway projects were removed with `down -v` (no `aegis-sec*` containers, volumes or networks remain) |
| Requirements | SR-23, SR-24, SR-27, SR-16; DEPLOYMENT §4, §5; DATABASE_DESIGN §6; SPRINT_01 S1-T04 (roles script spec); protocol §3, §6, §9 |
| Threats | T-20, T-25, T-32, T-09 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, **1 Medium**, 3 Low, 8 Info). The Medium (SEC-01) is not exploitable at `3037b42`. It is a gap in the secret-delivery design, and it has to be resolved, with least privilege, before the persistent stack (`make up`, S1-T12) can run at all.

### File-bounds check (§3) and dependencies

`git diff --name-only main..3037b42` gives `Makefile`, `infrastructure/compose/compose.test.yaml`, `infrastructure/compose/compose.yaml`, `infrastructure/compose/postgres/init/01-roles.sh`. That is exactly the S1-T12a row of the §3 matrix. `compose.yaml` defines **only** `postgres` and `redis`. The Makefile hunk adds only `TEST_*` variables, the `.PHONY` entries and the two recipes. No package manifest or lockfile changed. The only new runtime artefacts are the two official images. Redis 7.4 is RSALv2/SSPLv1 and D-02 is still **Open** (see SEC-10).

### What was verified (no finding)

- **Network (SR-24, T-20):** `app_net` has `internal: true` (`docker network inspect` → `internal=true`). `PortBindings` is `{}` for both services, and `compose config` of the merged files contains no `ports:`. 127.0.0.1:5432 and :6379 are closed on the host. From inside both containers `nc -z 1.1.1.1 443` fails, so there is no egress.
- **Container hardening (SR-23, DEPLOYMENT §5), checked at runtime:** user `70:70` and `999:999` (`id` inside); `ReadonlyRootfs=true`; `CapDrop=[ALL]`, `CapAdd=[]`; `CapEff/CapPrm/CapBnd=0` and `NoNewPrivs: 1` in `/proc/1/status`; `Privileged=false`; memory 512 MiB / 384 MiB; pids 200 / 100; healthchecks present; `/tmp` tmpfs is `noexec,nosuid,nodev`. The postgres UID is 70, not 10001, which DEPLOYMENT §5 allows ("where the image allows").
- **Image pinning:** both references are `application/vnd.oci.image.index.v1+json` multi-arch indexes of `docker.io/library/*`, and they match the current tags `16-alpine` and `7.4-alpine` (`image-digests.txt`).
- **Password handling, 01-roles.sh:** the heredoc is quoted (`<<'SQL'`), so the shell expands nothing. Passwords are read by psql's own backtick `\set` and interpolated with `:'var'` (literal quoting). The plaintext appears in no argv, environment, `docker inspect` or container log. Counts are 0 in `probe-runtime.txt` for: inspect output, `docker logs`, every `/proc/*/cmdline`, and the postmaster's `/proc/1/environ` (the image no longer keeps `POSTGRES_PASSWORD` in PID 1's environment). The stored verifiers are `SCRAM-SHA-256$…` (`password_encryption = scram-sha-256`).
- **Injection via secret content:** I ran with `postgres_owner_password = x'; CREATE ROLE sec_pwned SUPERUSER LOGIN PASSWORD 'p'; --` and `postgres_app_password` containing a backtick command, a backslash, a quote, a colon, a double quote and `$(id)`. Init succeeded, both roles log in with exactly those strings, `sec_pwned` does not exist, and the hostile values do not appear in logs (`probe-injection.txt`). Role and database names are literals, so names cannot be injected.
- **Privilege model (DATABASE_DESIGN §6, SR-27):** `aegis_owner` and `aegis_app` are `LOGIN` with no superuser, createrole, createdb, replication or bypassrls. `aegissoc` and schema `public` are owned by `aegis_owner`. The `public` ACL is `{aegis_owner=UC, =U}`. As `aegis_app`, all of these fail with permission denied: `CREATE TABLE public.*`, `CREATE SCHEMA`, reading `pg_authid`, `CREATE ROLE`, `ALTER ROLE … SUPERUSER`, `GRANT aegis_owner TO aegis_app`, `pg_read_file('/run/secrets/…')` and `COPY … TO PROGRAM` (`probe-pg-app.txt`).
- **Authentication everywhere (SR-27):** `pg_hba` is scram-sha-256 for every local and host line, because `--auth-local` closes the image's default `trust` on the socket. Without a password the connection fails (`fe_sendauth: no password supplied`). A wrong password fails. A TCP replication connection from a peer is refused (no hba entry). Redis without auth answers `NOAUTH`. Redis protected configs cannot be set (`CONFIG SET dir` → `can't set protected config`), and `enable-debug-command` and `enable-module-command` are `no`.
- **Redis secret path:** the password goes through the builtin `printf` into a `0600` file on a `0700` tmpfs owned by uid 999. `redis-server`'s argv is `redis-server *:6379`, and its environment has no password.
- **Project isolation (§6):** both `-p aegissoc-test` and `name: aegissoc-test` are set, and `override` stops a command-line `TEST_COMPOSE` replacement. Volumes and networks get the project prefix (`aegis-sec-t12a_pg_data` and so on in my runs). Data is on tmpfs (`pg_data`: uid 70, 0700; `redis_data`: uid 999, 0700). Without `AEGIS_TEST_SECRETS_DIR` the overlay refuses to render (`:?run via make test-db-up`, exit 1). `down --volumes` works when the secrets directory does not exist (`down-missing-secrets.txt`, exit 0), so the `test-db-down` that `test-db-up` runs first does not fail on a fresh machine. There is no `rm -r`/`rm -rf`: the recipe removes four fixed names, then `rmdir`, and it skips a symlinked directory.
- **Test secrets mode 644:** the files are `0644` inside a directory created with `mkdir -m 700` under `umask 077`. The default parent is `$XDG_RUNTIME_DIR` (`/run/user/1000`, a 0700 tmpfs). Other host users cannot reach the files. In the container, the bind-mounted file is opened directly, so the host directory mode does not apply and uid 70/999 can read it (verified). The secrets are throwaway, so this is acceptable for the disposable DB.
- **ShellCheck** finds nothing in `01-roles.sh` or in the expanded `test-db-up`/`test-db-down` recipes, even at `-S style`.

### Findings

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| **S1-T12a-SEC-01** | **Medium** (not exploitable at `3037b42`; blocks a working persistent stack) | `compose.yaml` `secrets:` (`./secrets/*`) together with `scripts/setup-secrets` (files `0600`, owner = host user) | SR-16, SR-23, SR-27, DEPLOYMENT §2 | **The persistent stack cannot read its own secrets.** Compose (non-swarm) bind-mounts file secrets with their host owner and mode. With `0600` files owned by uid 1000, both services fail at start: postgres `docker-entrypoint.sh: line 21: /run/secrets/postgres_superuser_password: Permission denied`, redis `cat: can't open '/run/secrets/redis_password': Permission denied` (`up-600.txt`, `logs-600.txt`). The long-syntax `uid`/`gid`/`mode` on a file secret is **silently ignored** by Compose 2.40.3: in-container mode `-rw------- 1000 1000`, `Permission denied` (`longsyntax-probe.txt`). The obvious fix, `chmod 644` (or 0444) on the repo secrets, would make the persistent passwords world-readable on the host. Their only protection would then be the directory mode, which copies, sync/backup tools or a re-created directory can silently lose. That would weaken SR-16 and break DEPLOYMENT §2 ("files mode 600") | **Preferred:** keep base mode `0600` and grant a POSIX ACL to the one container UID that needs each file: `setfacl -m u:70:r` on the three `postgres_*` files, `u:999:r` on `redis_password` (and later `u:10001:r` for the api/worker/migrate files). Verified here: with `0600` plus `user:70:r--`, uid 70 reads the file and uid 999 gets `Permission denied` (ext4). `setup-secrets` must then accept `0640+ACL` in its "mode 600" check (today `find -perm 600` would reject it), check the ACL entries, and fail closed where ACLs are unsupported (Docker Desktop bind mounts). **Fallback,** only if the maintainer accepts it: `0644` files with `setup-secrets` and `make up` refusing to run unless the directory is `0700` and owned by the user, on every run. Either way DEPLOYMENT §2 needs an approved text change. `scripts/setup-secrets` is outside the S1-T12 file bounds, so the maintainer has to assign it. Do not add `CAP_CHOWN`/`DAC_OVERRIDE` or root entrypoints to work around this, because that would undo SR-23 |
| **S1-T12a-SEC-02** | Low | `01-roles.sh` (runs once) + postgres `healthcheck` (`pg_isready`) + `restart: unless-stopped` | SR-27, T-20 (integrity of the role model), AC health signal | **A failed first-run init leaves a cluster with no roles and no `aegissoc` database, and it reports healthy.** On a disk-backed throwaway volume with the base `compose.yaml` and an empty `postgres_app_password`, the script exits 1. Docker restarts the container, and the entrypoint logs `Database directory appears to contain a database; Skipping initialization`. The container ends `running restarts=1 health=healthy`, with `aegis roles: 0`, `db aegissoc exists: false` (`probe-partial-init-disk.txt`). `pg_isready` succeeds without authenticating, so `up --wait` and `depends_on: service_healthy` would pass. The script's own empty-secret check works. The trap is the half-initialised volume afterwards. On the tmpfs overlay the volume is remounted empty at every start, so init simply reruns (`probe-partial-init-2.txt`) | Make the healthcheck prove the role model: authenticate as `aegis_app` to `aegissoc` over TCP (`PGPASSWORD="$(cat /run/secrets/postgres_app_password)" psql -h 127.0.0.1 -U aegis_app -d aegissoc -Atc 'select 1'`; the password then lives only in the short-lived healthcheck process, as in the redis healthcheck). Or have `make up` (S1-T12) run a post-start check. Document in DEPLOYMENT §9 that a failed init needs the fresh volume removed (maintainer action, §6) |
| **S1-T12a-SEC-03** | Low | `01-roles.sh` (`CREATE ROLE … PASSWORD :'…'`), server default `log_min_error_statement = error` | SR-16, SR-18, T-25 | **If a password-bearing statement fails, the server log records it in plaintext.** On a throwaway stack, a failing `CREATE ROLE aegis_app LOGIN PASSWORD 'SYNTHETIC-MARKER-T12A-0001'` (role exists) wrote `STATEMENT:  CREATE ROLE aegis_app LOGIN PASSWORD 'SYNTHETIC-MARKER-T12A-0001'` to `docker logs` (`probe-pg-su-redis.txt`). In `01-roles.sh` this is latent, because the statements run once on an empty cluster. The pattern will be copied for rotation or for `aegis_mcp_ro` (D-07) | At the top of the heredoc session add `SET log_min_error_statement = 'panic';` and `SET log_statement = 'none';` (the session runs as superuser, so this is allowed), plus `\set VERBOSITY terse` so psql's own error context does not echo the statement. Apply the same rule to any future password-setting SQL |
| **S1-T12a-SEC-04** | Low | `Makefile` `TEST_SECRETS_DIR := $(or $(XDG_RUNTIME_DIR),/tmp)/aegissoc-test-secrets-$(id -u)`; `test-db-down` cleanup | SR-16, T-25 (local multi-user host) | **Predictable `/tmp` fallback, and cleanup by path with check-then-use.** When `XDG_RUNTIME_DIR` is unset (CI runners, cron, `sudo -i`, ssh without pam_systemd) the path becomes `/tmp/aegissoc-test-secrets-1000`. A pre-created path makes `mkdir` fail, which fails closed (DoS only). But `test-db-down` checks `[ -d ] && [ ! -L ]`, has no ownership check (`-O`), and then runs `rm -- "$DIR/<name>"` by path. A local user who owns that path can swap it for a symlink after the check. The victim's `rm` then follows it and deletes the files with the four secret names in a directory the attacker chooses, for example the persistent `infrastructure/compose/secrets/`. That loses the passwords of the persistent DB, which `setup-secrets` never overwrites. My same-uid simulation of the fragment in the scratchpad did **not** reproduce it in about 9,000 iterations (`race-test-db-down.txt`; the window is microseconds). The finding is therefore analytic. It needs a multi-user host, which is outside the single-developer assumption | Do not fall back to `/tmp`. Use `$XDG_RUNTIME_DIR`, else a user-owned parent such as `$HOME/.cache/aegissoc` (mode 700), else fail. In `test-db-down`, require `[ -O "$DIR" ]` and remove relative to a fixed cwd (`cd -P -- "$DIR" && rm -f -- postgres_superuser_password …; cd / && rmdir -- "$DIR"`), so a later swap cannot redirect the removals. Optionally, `test-db-up` records the `mktemp -d` path it created and `test-db-down` removes only that path |
| S1-T12a-SEC-05 | Info | postgres `pg_hba.conf` (`host all all all scram-sha-256`); superuser secret mounted permanently | DATABASE_DESIGN §6 ("bootstrap only"), T-20 | The superuser `postgres` can log in over TCP from any `app_net` peer with its password (verified, `postgres\|t`). From S1-T12 the api and worker join `app_net`. With a 256-bit random password brute force is not practical, but the superuser does not need network login at all | Add an init step (e.g. `00-hba.sh`) that places `host all postgres all reject` before the catch-all line. Optionally mount `postgres_superuser_password` only for the first run |
| S1-T12a-SEC-06 | Info | `01-roles.sh` | DATABASE_DESIGN §6, SR-35 | `PUBLIC` keeps `CONNECT`+`TEMP` on `aegissoc` (null `datacl`) and `CONNECT` on `postgres`/`template1`. `aegis_app` can connect to `postgres` and `template1` and create temp tables (verified). `statement_timeout` 15 s for `aegis_app` (DATABASE_DESIGN §6) is set nowhere. Only a superuser can set it per role (`aegis_owner` is `NOCREATEROLE`), so the init script is the natural place, but the S1-T04 script spec does not list it | `REVOKE ALL ON DATABASE aegissoc FROM PUBLIC; GRANT CONNECT ON DATABASE aegissoc TO aegis_app;` (TEMP only if needed), `REVOKE CONNECT ON DATABASE postgres FROM PUBLIC;`, `ALTER ROLE aegis_app SET statement_timeout = '15s';`. This is a spec addition, so the maintainer or Opus decides |
| S1-T12a-SEC-07 | Info | redis | SR-27, T-20 | The single `default` user has `~* &* +@all`, so the app can run `FLUSHALL`, `CONFIG SET maxmemory-policy`/`appendonly` and similar | When sessions/queues land (S1-T07), use an ACL file with an app user limited to the needed command categories, minus `@dangerous` and `@admin` |
| S1-T12a-SEC-08 | Info | redis `entrypoint` | SR-27 | No `set -eu` and no non-empty check. It fails closed today only because Redis rejects `requirepass` with no argument (`logs-600.txt`: `FATAL CONFIG FILE ERROR … wrong number of arguments`). A newline inside the secret would inject config directives; the secret source validates its charset | `set -eu`; read into a variable, refuse an empty value or one containing whitespace or a newline, then `printf` |
| S1-T12a-SEC-09 | Info | `compose.test.yaml` tmpfs volume options | SR-23 | The `pg_data`/`redis_data` tmpfs are mounted `rw,nosuid` without `nodev`/`noexec` (`/proc/mounts`) | Add `nodev,noexec` to `o:` |
| S1-T12a-SEC-10 | Info | image choice | D-02 (Open), CLAUDE.md licence rule | Redis 7.4 (RSALv2/SSPLv1) is used while D-02 is still Open in DECISIONS.md. This matches the documented recommendation ("fine for local use") | The maintainer records D-02. The PR licence line names the Redis licence |
| S1-T12a-SEC-11 | Info | `Makefile` `TEST_COMPOSE` | — | `AEGIS_TEST_SECRETS_DIR=$(TEST_SECRETS_DIR)` is unquoted. An `XDG_RUNTIME_DIR` containing spaces or metacharacters would split or be interpreted. That is the user's own environment, so it is not a trust boundary | Quote the value |
| S1-T12a-SEC-12 | Info | protocol §9 vs §3 | SR-23, TC-INF-01 | §9 makes `scripts/check-compose` blocking "T12a onward", but §3 assigns the script to S1-T12. So nothing enforced TC-INF-01 here. I checked the same properties by hand (above) | The maintainer clarifies whether the gate starts at T12. When `check-compose` lands, run it against the merged base + test config as well |

### Scanner results at `3037b42`

| Scanner | Command | Exit | Result | Raw artefact (SHA-256, scratchpad `…/scratchpad/sec/ev/`) |
|---|---|---|---|---|
| Gitleaks v8.30.1 (working tree) | `sg docker -c 'make scan'` | 0 | `scanned ~1975940 bytes` / `no leaks found` | `gitleaks-make-scan.txt` `06548c38…56542ea0` |
| Gitleaks v8.30.1 (commit range) | `docker run --rm --network none -v "$PWD:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0… git /repo --redact --no-banner --log-opts=main..3037b42` | 0 | `1 commits scanned` / `no leaks found` | `gitleaks-git-range.txt` `a431e093…a67565ec` |
| ShellCheck 0.11.0 | `docker run --rm --network none -v …/init:/mnt:ro koalaman/shellcheck:stable -s sh -S style /mnt/01-roles.sh` | 0 | no findings | `shellcheck-01-roles.txt` (empty, `e3b0c442…7852b855`) |
| ShellCheck 0.11.0 (expanded recipes) | `make -n test-db-up; make -n test-db-down` → `recipes.sh`, then the same image `-s sh -S style` | 0 | no findings | `recipes.sh` `da49294c…9425e009`; `shellcheck-recipes.txt` (empty) |
| `docker compose config` | merged base + test, project `aegis-sec-t12a`; base `--no-interpolate -q`; test overlay without `AEGIS_TEST_SECRETS_DIR` | 0 / 0 / 1 (expected) | valid; no `ports`; `internal: true`; refusal message `run via make test-db-up` | `config-test.yaml` `240cd994…fcf8927e` |
| Trivy (fs/image/config), Semgrep, Bandit, pip-audit, pnpm audit | — | — | **Not run.** Trivy and Semgrep arrive with S1-T13. Bandit, pip-audit and pnpm audit do not apply (no Python or JS change) | — |

Runtime probe artefacts (same directory): `probe-runtime.txt` `1e42cc4c…9cac8f41`, `probe-pg-app.txt` `9be3c174…7b02c8fb`, `probe-pg-su-redis.txt` `24097286…30e5931a`, `probe-injection.txt` `3964f512…92b362ab`, `probe-partial-init-disk.txt` `1a97b6c1…7e3bfe21`, `probe-partial-init.txt` `b57a022d…cf9b912d`, `probe-partial-init-2.txt` `a0debfa5…adeefd19`, `up-600.txt` `2db22226…71bf10d9`, `logs-600.txt` `f1a15423…01c614f6`, `longsyntax-probe.txt` `2fded4ab…0d1eb42c`, `up-644.txt` `607b3375…f41205e2`, `down-missing-secrets.txt` `28da9589…6cd11833`, `image-digests.txt` `270760f6…8261878a`, `race-test-db-down.txt` `3041f4a6…a713742d`, `pg-cmdlines.txt` `e0d09a7e…83e541ae`. None of them contains a secret value. They are in the session scratchpad only, so the retention gap noted in earlier rounds applies: QA or the orchestrator should re-produce and commit any that are needed under `qa/reports/sprint-01/evidence/`.

### Threat-model change proposals (for the maintainer; not applied)

1. **T-20 / SR-27:** add "the database health signal must prove the role model (authenticated login as `aegis_app` to `aegissoc`), not just that the server accepts connections" (SEC-02), and "the superuser accepts no network logins" (SEC-05).
2. **SR-16:** "secret files are readable only by the UID that consumes them (base mode 0600 plus a per-UID ACL, or an approved equivalent); world-readable secret files are not allowed in the persistent secrets directory" (SEC-01). Also "SQL that sets a password runs with statement logging suppressed" (SEC-03).
3. **New threat (local host, Low):** a local user who can predict and pre-create temp paths can redirect cleanup of secret files. Mitigation: per-user runtime directories, ownership checks and fd/cwd-relative removal (SEC-04).

### Verdict (S1-T12a at `3037b42`)

| Task | Verdict | Open ≥ High | Open Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T12a** | **No blocking findings** | **0** | **1**: SEC-01 (persistent secrets unreadable by the container UIDs; the fix must stay least-privilege). Must be resolved before the persistent stack is used (`make up`, S1-T12). Owner proposal: `scripts/setup-secrets` + DEPLOYMENT §2 text, which needs maintainer assignment because both are outside the S1-T12 bounds | Low: SEC-02 (half-initialised cluster reports healthy), SEC-03 (password in error-statement log, latent), SEC-04 (`/tmp` fallback and cleanup TOCTOU). Info: SEC-05 … SEC-12 |

This review approves nothing. Merge stays with the maintainer, and the QA note is separate.

## Re-verification at `e153e3a`: S1-T12a (fix cycle 1 for S1-T12a-SEC-01 … SEC-12)

| Field | Value |
|---|---|
| Branch | `feat/S1-T12a-data-services` |
| Commit | `e153e3a` (`e153e3a9ff97b4e7ac56daf3960ec80c6e56164c`). Diff reviewed: `git diff 3037b42..e153e3a` (3 files, +83/−29) |
| Date (UTC) | 2026-11-22T19:52Z – 20:43Z |
| Environment | As in the S1-T12a review above (Docker 29.1.3, Compose 2.40.3, same pinned images, ShellCheck 0.11.0, Gitleaks v8.30.1); host `/bin/sh` is dash |
| Method | Clean export (`git archive e153e3a`) into the session scratchpad (`…/scratchpad/rv/src`, kept pristine for static scans). Runtime attacks ran on a copy (`…/rv/probe`) in which the **only** change is the project name `aegissoc-test` → `aegis-sec-rv` in `Makefile` and `compose.test.yaml` (verified with `diff -r`), with `XDG_RUNTIME_DIR` pointed at a scratchpad 0700 directory, so my recipe runs used their own lock and secrets dir. Further throwaway projects: `aegis-sec-rv-s03`, `-s03c` (control), `-esc`, `-nl`, `-disk`, `-r1`, `-r2`, `-cfg`. All secrets were throwaway files generated in the scratchpad. At the start `docker ps` showed QA's `aegissoc-test` stack up. I never ran the real `make test-db-*` and never used project `aegissoc-test` or `aegissoc`. QA's stack was gone by 20:41Z; the lock file in `/run/user/1000` has mtime 20:36Z, which matches a QA run of the real Makefile, not mine (my lock lives in the scratchpad). Leak checks used `grep -cF -f <secret file>`. All my containers, volumes and networks are removed (0 remaining) |
| Requirements / threats | SR-16, SR-18, SR-23, SR-24, SR-27; T-20, T-25, T-32 |
| Producer | security-reviewer agent |

**Status: No blocking findings.** Nothing is High or above. One Medium (SEC-01) stays open, but it is **deferred** to S1-T12 by maintainer decision and cannot be exploited in S1-T12a. One new Low (SEC-13) and two new Info items were found.

### File-bounds check (§3)

`git diff --name-only 3037b42..e153e3a` gives `Makefile`, `infrastructure/compose/compose.yaml` and `infrastructure/compose/postgres/init/01-roles.sh`. `compose.test.yaml` did not change in the fix, and the whole branch (`main..e153e3a`) touches exactly the four S1-T12a files. The Makefile hunk adds only `TEST_*` variables (`TEST_SECRET_NAMES`, `TEST_GUARD`), a `.PHONY` entry and the recipes `test-db-up`, `test-db-down` and `test-db-env`. `test-db-env` is new, and the maintainer approved it (decision table in `open-findings.md`, QA-S1T12a-002). No other target, script, manifest or lockfile changed. No new image or dependency.

### Status of each finding

| ID | Status at `e153e3a` | Evidence (attack run) |
|---|---|---|
| **SEC-01** (Medium) | **Open, deferred / out of S1-T12a scope.** `secrets:` and `scripts/setup-secrets` are unchanged, as agreed. The maintainer approved the direction (base 0600 plus a per-UID `setfacl`, e.g. `u:70:r` / `u:999:r`). Recorded in `open-findings.md` with owner **devops in S1-T12**, before the first `make up`. The maintainer still has to confirm the bounds extension for `scripts/setup-secrets` and DEPLOYMENT §2 | — |
| **SEC-02** (Low) | **Fixed** (compose). Residual: the DEPLOYMENT §9 recovery note, tracked for S1-T12 | `sec02-partial-init-disk.txt`: disk-backed volume, base `restart: unless-stopped`, empty app secret. `01-roles: missing or empty secret` → restart → `Skipping initialization`. `up --wait` fails (`application not healthy after 1m0s`), then `health=unhealthy failing=23`. Before the fix the same run ended `healthy`. Healthcheck details below |
| **SEC-03** (Low) | **Fixed** for `01-roles.sh` | `sec03-init-failure.txt`: `aegis_app` pre-created by a scratch-only `00-pre.sql`, marker passwords `SYNTHETIC-MARKER-T12A-RV-*`. Init fails with `ERROR: role "aegis_app" already exists`. Marker count in `docker logs` is **0**, and there are 0 `STATEMENT` lines. **Control** `sec03-control.txt` (same run with the three prologue lines removed): marker count **1**, `STATEMENT:  CREATE ROLE aegis_app …` is logged. So the test can detect a leak, and the fix is what prevents it. `sec03-syntax.txt`: a positional syntax error in a password statement under the same prologue. Client output is `ERROR: … at character 63` with no `LINE`/query echo, server log marker count **0** |
| **SEC-04** (Low) | **Fixed.** Residual mode check: new SEC-13 | `sec04-guard.txt`, nine runs, all refuse before any compose call or file operation: XDG unset (up/down/env), empty, symlink, nonexistent (nothing created), owned by root, secrets dir pre-planted as a symlink to a victim dir (down and up; **all 4 victim files survive**), secrets path is a regular file, secrets dir owned by root, and a concurrent run (`flock` held → "lock held"). `down-cleanup.txt`: a stale secrets dir with an unexpected extra file makes `rmdir` fail and the recipe exit non-zero. Nothing is removed recursively. After a manual clean the recipe removes the dir |
| SEC-05 (Info) | **Open** (not in this fix). Superuser TCP login from the container loopback still works (`privileges.txt`) | — |
| SEC-06 (Info) | **Partially fixed.** `aegissoc` datacl is now `{=T/aegis_owner,aegis_owner=CTc/…,aegis_app=c/…}` and `postgres` is `{=T/postgres,postgres=CTc/postgres}`. `aegis_app` and `aegis_owner` → `postgres`: `permission denied … User does not have CONNECT privilege`. **Still open:** PUBLIC keeps `CONNECT` on `template1` (both roles connect). There they cannot create tables (`permission denied for schema public`) or temp tables (`permission denied to create temporary tables`). PUBLIC keeps `TEMP` on `aegissoc` (`aegis_app` creates a temp table). `statement_timeout` is left to S1-T04, which the commit says explicitly | `privileges.txt` |
| SEC-07 (Info) | Open (S1-T07) | — |
| SEC-08 (Info) | **Partially fixed.** `set -eu` and the empty check work: an empty secret gives `redis: empty password secret`, exit 1. `pw` is not exported (count 0 in `/proc/1/environ`). Still open: a newline in the secret injects config. A crafted throwaway secret `synthpw<LF>enable-debug-command yes` gave `CONFIG GET enable-debug-command` → `yes`. Precondition: write access to the secret file | `sec08-redis.txt` |
| SEC-09 (Info) | **Partially fixed.** `/tmp` (both services) and `/run/postgresql` are now `nosuid,nodev,noexec`. The `pg_data`/`redis_data` tmpfs volumes are still `rw,nosuid` (`compose.test.yaml` unchanged) | `runtime.txt`, `procscan.txt`, `config-test.yaml` lines 106/113 |
| SEC-10 (Info) | Accepted by the maintainer (D-02 revisit before v0.5.0) | — |
| SEC-11 (Info) | **Fixed.** `AEGIS_TEST_SECRETS_DIR="$sd"` and `cd -- "$(CURDIR)"` are quoted. Runs from a repo path with spaces (`Área de Trabalho`) succeed | `up.txt` |
| SEC-12 (Info) | Open with the maintainer (gate timing). I checked the TC-INF-01 properties by hand again: no `ports`/`published`, `internal: true`, `cap_drop: [ALL]` and `no-new-privileges` on both services, `read_only` | `compose-config.txt` |

### Focus checks (no finding unless stated)

- **SEC-02 healthcheck: password hygiene.** `/tmp/hc.pgpass` is `-rw------- 70 70` on the `noexec,nosuid,nodev` tmpfs. The healthcheck runs as uid 70. `printf` is a builtin, so the password is never in an argv. I scanned `/proc/*/cmdline` and `/proc/*/environ` inside the container 1,351 times over 15 s, which covers 3 healthcheck runs (their `sh -c`, `psql` and `grep -qx 1` processes were captured): **0 hits**. A host `ps -eo args` scan of 355 snapshots in 12 s: **0 hits**. `docker inspect` (including `.State.Health` logs), and `docker logs` of both services: 0 hits for any of the four secrets (`runtime.txt`, `procscan.txt`). `PGPASSFILE` holds only the path.
- **pgpass escaping.** I used an app password with every pgpass metacharacter: `syn:th\etic*pw:\:end\`. It produced a single pgpass line, and the container became `healthy`, so the login succeeded with the escaped value (`sec02-escaping.txt`). A password with an embedded newline fails closed: the stack stays unhealthy with `password authentication failed`, and neither half of the value appears in the health log. Generated secrets are base64url, so neither case arises in practice.
- **New Info S1-T12a-SEC-14:** the healthcheck leaves a plaintext copy of the app password in `/tmp/hc.pgpass` for the container's lifetime. Readers are the same as for `/run/secrets/postgres_app_password` (uid 70 only), so this adds no new reader. It is one more copy if a later change widens access to `/tmp`. Optional: `rm -f /tmp/hc.pgpass` at the end of the check, or keep the file and say so in DEPLOYMENT §5.
- **`make test-db-env`** prints IPs, ports, user names and secret **file paths** only. Each of the four secret values appears **0** times in its output (`env.txt`). The recipe lines are `@`-silenced and contain no value, so `make -n` would show none either. The host reaches the container IPs, and `127.0.0.1:5432/6379` stay closed. The network is `internal: true`. Docker's isolation rules for internal networks drop forwarded traffic from other hosts. I checked that from the rules, not from a second machine.
- **CONNECT lockdown: any new privilege path?** None. `GRANT CONNECT … TO aegis_owner, aegis_app` adds nothing the owner did not already have. As `aegis_app`, `GRANT CONNECT ON DATABASE postgres TO aegis_app` gives `WARNING: no privileges were granted`. `aegis_app` is a member of itself only, `has_database_privilege(aegissoc, CREATE)` = f, and `public` is still `{aegis_owner=UC, =U}`. The remaining gaps (`template1` CONNECT, PUBLIC TEMP) are listed under SEC-06.
- **SEC-04 TOCTOU review of `TEST_GUARD`.** The checks run on the runtime dir (`-d`, not `-L`, `-O`) and then on `sn` relative to the cwd. Between check and use, an attacker would need write access to the runtime dir or its parent. `/run/user` is root-owned, and `/run/user/$UID` is 0700 by pam_systemd. The second `cd -- "$rt"` re-resolves the same path under the same condition. `rm -f -- "$sn/$n"` would still follow `sn` if `sn` were swapped after the check, so the fix depends on the runtime dir being private. That condition is not checked, which is **SEC-13** below.
- **ShellCheck SC3067 (`test -O` is not POSIX):** 6 warnings, all in the guard. dash (`SHELL := /bin/sh` here), bash and busybox ash all implement `-O`, and runs 5 and 8 prove that it refuses on dash. Note for portability: in a shell without `-O`, `[ ! -O "$rt" ]` returns 2, which the `||` chain treats as false, so the check would **fail open**. No finding today. If portability matters, compare `$(id -u)` with `stat`, or switch the recipes to `SHELL := /bin/bash`.
- **New Info S1-T12a-SEC-15 (operational):** when `XDG_RUNTIME_DIR` is unset, all three recipes refuse, and that includes `test-db-down`, so a stack started in another session cannot be torn down from a shell without it (manual: `docker compose -p aegissoc-test down -v`). This will hit CI (S1-T13) if the runner does not set the variable. Fail-closed is the right default. S1-T13 should export a runner-owned 0700 directory.
- **Lock file** `.aegissoc-test.lock` is created with the caller's umask (`0664`, group `docker` on this host). It is always empty, so no impact.

### New findings in `e153e3a`

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| **S1-T12a-SEC-13** | Low | `Makefile` `TEST_GUARD` | SR-16, T-25 (local multi-user host) | The guard checks that `XDG_RUNTIME_DIR` is a real directory owned by the caller, but not that it is unwritable by group or other. If it is writable by another user (a non-default misconfiguration), that user can (a) plant `.aegissoc-test.lock` as a symlink, so `exec 9> .aegissoc-test.lock` truncates any file the victim can write, and (b) swap `aegissoc-test-secrets` for a symlink after the check, so the four `rm -f` follow it (the SEC-04 attack again). Same-uid simulation on a 0777 non-sticky runtime dir: the guard accepted it, and a planted lock symlink truncated the victim file from 25 to 0 bytes (`sec04-residual-mode.txt`). `fs.protected_symlinks=1` does not help, because it only covers sticky world-writable dirs | Add to `TEST_GUARD`: `if [ -n "$(find "$rt" -maxdepth 0 -perm /022)" ]; then echo 'test-db: XDG_RUNTIME_DIR is writable by others; refusing' >&2; exit 1; fi`. Optionally open the lock with `set -C` (noclobber) or check that it is not a symlink before `exec 9>` |
| S1-T12a-SEC-14 | Info | `compose.yaml` postgres healthcheck | SR-16 | The app password stays in `/tmp/hc.pgpass` (0600, uid 70, tmpfs) for the container's lifetime. It adds no reader | Optional `rm -f` after `psql`, or document it |
| S1-T12a-SEC-15 | Info | `Makefile` test-db recipes | — (operational) | With no `XDG_RUNTIME_DIR`, `test-db-down` refuses too, which matters for CI and for shells without pam_systemd | S1-T13: export a runner-owned 0700 dir; DEPLOYMENT/README: give the manual teardown command |

### Scanner results at `e153e3a`

| Scanner | Command | Exit | Result | Raw artefact (scratchpad `…/scratchpad/rv/ev/`, SHA-256 prefix…suffix) |
|---|---|---|---|---|
| Gitleaks v8.30.1 (commit range) | `docker run --rm --network none -v "$REPO:/repo:ro" ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0… git /repo --redact --no-banner --log-opts=main..e153e3a` | 0 | `2 commits scanned` / `no leaks found` | `gitleaks-git-range.txt` `52614456…3b66556a` |
| Gitleaks v8.30.1 (clean export) | same image, `dir /repo` on the `git archive e153e3a` tree | 0 | `scanned ~1391015 bytes` / `no leaks found` | `gitleaks-export.txt` `7bba0a96…63b6a3f8` |
| Gitleaks v8.30.1 (working tree) | `make scan` | 0 | `scanned ~2045046 bytes` / `no leaks found` | `gitleaks-make-scan.txt` `f91df3bc…a0c91a1b` |
| ShellCheck 0.11.0 (`koalaman/shellcheck:stable`) | `-s sh -S style` on `01-roles.sh`; on `make -n` expansions of `test-db-up`/`-down`/`-env`; and on the postgres healthcheck and redis entrypoint scripts taken from `compose config --format json` | 1 | `01-roles.sh`, healthcheck and entrypoint: clean. Recipes: 6 × SC3067 (`test -O` not POSIX), assessed above, no finding | `shellcheck.txt` `8cb722cd…8d9e1d2b`; inputs in `…/rv/sc/` |
| `docker compose config` | merged base + test (project `aegis-sec-rv-cfg`); base `--no-interpolate -q`; overlay without `AEGIS_TEST_SECRETS_DIR` | 0 / 0 / 1 (expected) | valid; 0 `ports`/`published`; `internal: true`; refusal `run via make test-db-up` | `compose-config.txt` `1455b45d…44ecd546`, `config-test.yaml` `9903a76c…839d94f3` |
| Trivy, Semgrep, Bandit, pip-audit, pnpm audit | — | — | **Not run.** Same reason as at `3037b42` (S1-T13; no Python or JS change) | — |

Runtime artefacts (same directory): `up.txt` `0c2e5d81…`, `env.txt` `fbd988ae…`, `runtime.txt` `dda7d21b…`, `procscan.txt` `2c7a25ca…`, `privileges.txt` `b4639947…`, `sec02-escaping.txt` `ae6c9666…`, `sec02-partial-init-disk.txt` `92b468e9…`, `sec03-init-failure.txt` `928046aa…`, `sec03-control.txt` `398205a3…`, `sec03-syntax.txt` `39c3687e…`, `sec04-guard.txt` `614855da…`, `sec04-residual-mode.txt` `209dd261…`, `sec08-redis.txt` `03806757…`, `down-cleanup.txt` `a1f46240…`. None of them contains a generated secret. They do contain the **deliberately crafted synthetic** test values (marker strings and the newline/injection probes), because they are the subject of the test. They live only in the scratchpad (the retention gap noted in earlier rounds applies).

### Threat-model proposals (update)

Proposals 1–3 of the S1-T12a review stand. Addition to proposal 3 (local host): "per-user runtime directories must be checked for ownership **and** for not being group- or other-writable before any file in them is opened or removed" (SEC-13).

### Verdict (S1-T12a at `e153e3a`)

| Task | Verdict | Open ≥ High | Open Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T12a** | **No blocking findings: nothing blocks the merge of S1-T12a from the security side** | **0** | **1**: SEC-01, **deferred** to S1-T12 (owner devops, maintainer-approved ACL direction). It is not exploitable in S1-T12a and blocks only the first `make up` of the persistent stack | Low: **SEC-13 (new)**. Fixed: SEC-02 (doc residual), SEC-03, SEC-04, SEC-11. Partially fixed: SEC-06, SEC-08, SEC-09. Info open: SEC-05, SEC-07, SEC-10 (accepted), SEC-12, **SEC-14, SEC-15 (new)** |

This review approves nothing. Merge stays with the maintainer, and the QA note is separate.

## S1-T04: Database layer (async engine and session, migration `0001_platform`, owner-password setting)

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | `a7614f4`. Diff reviewed: `git diff main..a7614f4` (17 files, +1708/−5; 4 commits `5fa91a1`, `270c48d`, `63d13b4`, `a7614f4`) |
| Date (UTC) | 2026-11-22T21:00Z to 21:25Z |
| Environment | Ubuntu 22.04, Linux 6.8.0-149; Docker 29.1.3; Compose 2.40.3; PostgreSQL 16.16 (`postgres:16-alpine@sha256:f2f98726…afb6d`); Python 3.12.16, venv from `uv sync --frozen` (offline) in the export; Bandit 1.9.4; pip-audit 2.10.1; Gitleaks v8.30.1 (Makefile digest); ShellCheck (`koalaman/shellcheck:stable`) |
| Method | Clean export (`git archive a7614f4`) into the session scratchpad. The **only** change to the copy: `aegissoc-test` became `aegis-sec-t04` in `Makefile` (project, secrets dir name, lock name) and `compose.test.yaml` (`name:`). I used my own `XDG_RUNTIME_DIR` (a 0700 scratchpad dir), so I had my own lock and throwaway secrets. QA's `aegissoc-test` stack was running the whole time. I never touched it (`docker ps` before, during and after) and never touched project `aegissoc`. Migrations ran **only** against my `aegis-sec-t04` DB. I never read the real `infrastructure/compose/secrets/`. Probes never print passwords. Leak checks use `grep -cF "$(cat <throwaway file>)"`. Teardown: `make test-db-down` in the copy, and no `aegis-sec-*` container, volume or network is left |
| Requirements | SR-16, SR-17, SR-18, SR-24, SR-27; DATABASE_DESIGN §2.1, §5, §6; protocol §3 (row S1-T04), §6; AC-PLAT-08; B-5 |
| Threats | T-21 (audit tampering), T-25 (secret leakage), T-20 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, **1 Medium**, 3 Low, 6 Info).

I recommend fixing SEC-01 **in `0001_platform` before merge**. Once the revision is applied to the persistent DB, changing it costs a new migration. It is not High because it needs the `aegis_app` credential and it cannot change or remove existing rows.

**Process note (transparency):** my first commit-range Gitleaks run bind-mounted `$PWD/.gitleaks.toml`, which does not exist in the repo. Docker created an empty root-owned **directory** `.gitleaks.toml` in the real working tree. I removed it at once with `rmdir`. It was empty, and no `rm -r` was used. `git status` afterwards shows only QA's untracked `qa/api/db_s1t04/`, which is not mine. No file content changed.

### File-bounds check (§3) and dependencies

`git diff --name-only main..a7614f4` lists:
- `core/db.py`, `migrations/env.py`, `migrations/script.py.mako`, `migrations/versions/0001_platform.py`;
- `platform/auth/models.py`, `platform/audit/models.py`;
- 9 test files under `apps/api/tests/{unit,integration}`;
- `core/config.py` (the maintainer-approved `database_owner_password_file` setting only: field, private attr, loader branch, property);
- `Makefile` (the `.PHONY` entry and the `test-db-migrate-cycle` target only).

All are inside the S1-T04 row plus the two approved extensions. `apps/api/pyproject.toml` and `apps/api/uv.lock` are unchanged (`git diff --quiet` → 0), so no dependency was added. No new shell script.

### Migration cycle (protocol §6) on my own DB

`make test-db-migrate-cycle` in the copy exited 0: **48 passed**, then teardown ran (`migrate-cycle.txt`). That covers upgrade → assert → downgrade base → assert gone → upgrade → assert, TC-SEC-19, and the refusal to run without the owner password.

### What was verified (no finding)

- **Ownership and roles:**
  - `aegis_owner` owns `users`, `audit_log`, `audit_log_id_seq`, `alembic_version`, both functions, schema `public` and DB `aegissoc`.
  - Both roles are `NOSUPERUSER NOCREATEROLE NOCREATEDB NOBYPASSRLS` with no role memberships.
  - Owner cannot `CREATE ROLE`, `ALTER ROLE aegis_app …` (also `IN DATABASE`), or `SET session_replication_role` (`owner-probes.txt`).
  - Schema `public` ACL is `{aegis_owner=UC, =U}`. `pg_default_acl` is empty, so future objects get no implicit grants and fail closed.
- **`aegis_app`, direct tampering, all `42501`:**
  - `UPDATE`, `DELETE`, `TRUNCATE` on `audit_log`; `DELETE` and `TRUNCATE` on `users`.
  - `INSERT … ON CONFLICT DO UPDATE`, `SELECT … FOR UPDATE`, `FOR KEY SHARE`, `MERGE … DELETE`, `UPDATE … FROM users`, writable-CTE `DELETE`, `LOCK … ACCESS EXCLUSIVE` on `audit_log`.
  - `COPY … FROM PROGRAM`, `pg_read_file`, `lo_import`, `pg_terminate_backend` of owner sessions (`probe-app-1.txt`).
- **`aegis_app`, bypass of the triggers and DDL, all refused:**
  - `CREATE TABLE`, `CREATE FUNCTION` or `CREATE OR REPLACE` of either function in `public`; `CREATE SCHEMA`; `DROP TRIGGER`; `DROP FUNCTION … CASCADE`.
  - `ALTER TABLE … DISABLE TRIGGER` and `ENABLE REPLICA TRIGGER`; `CREATE RULE`; enabling RLS; `COMMENT`; `ALTER FUNCTION … RESET search_path` / `SECURITY INVOKER`.
  - `INHERITS (audit_log)` (`must be owner`), temp `PARTITION OF` (`42809`), `ATTACH PARTITION`, temp FK to `audit_log` (`42P16`).
  - `SET session_replication_role`, `SET ROLE aegis_owner`, `SET SESSION AUTHORIZATION`, `GRANT aegis_owner TO aegis_app`, `CREATE EXTENSION`, `DROP EXTENSION citext`, read or update of `alembic_version`.
  - `GRANT DELETE ON audit_log TO aegis_app` returns `WARNING: no privileges were granted`, and `has_table_privilege(…,'DELETE')` stays `false` (`probe-app-2.txt`).
- **Trigger defence in depth:** both triggers are `tgenabled = 'A'` (ALWAYS). The QA test that grants `UPDATE/DELETE/TRUNCATE` to `aegis_app` by mistake shows the triggers still refuse. The guard uses `current_user` (a keyword, not a GUC), `SET search_path = pg_catalog, pg_temp`, `EXECUTE` revoked from PUBLIC.
- **Purge function (SECURITY DEFINER):**
  - Refused: cutoffs `now()-89d` (also after `SET TimeZone='Etc/GMT-14'` and `SET IntervalStyle`), `NULL` (`22004`), `'infinity'`, `'now'`.
  - Accepted: `-infinity` (a no-op, still writes a summary row) and exactly `now()-90d`.
  - Shadowing has no effect: `CREATE FUNCTION pg_temp.now()` returning `infinity`, a temp table `audit_log`, and `SET LOCAL search_path = pg_temp, public` before the call. Reasons: `pg_catalog` is searched implicitly first, every relation and function is schema-qualified, functions and operators are never looked up in `pg_temp`, and each operator (`>`, `-`, `<`, `+`, `IN` on timestamptz/interval/bigint) has an exact match in `pg_catalog`.
  - No dynamic SQL, no caller-supplied identifier. The summary `details` is built with `jsonb_build_object` from typed values, so it cannot be injected. `invoked_by` is `session_user` (`aegis_app`), which cannot be spoofed.
  - TOCTOU: `now()` is the transaction start, so a long transaction makes the floor stricter, never looser. The cutoff is an immutable parameter.
  - Counts are correct (12,001 deleted plus one summary row), and two concurrent purges finished without error (`probe-app-2/3.txt`).
- **Migration entry points:**
  - Offline mode raises `RuntimeError`.
  - A missing owner file raises `ValueError` naming the setting.
  - A wrong owner password gives `password authentication failed for user "aegis_owner"`. The 180-line traceback has 0 occurrences of either password (`wrong-owner-password.txt`).
  - Forcing the role to `aegis_app` (SEC-02 vector) fails closed with `permission denied for table alembic_version`, before the in-migration `_GUARD` is even reached (`user-override.txt`, 0 password occurrences). The `_GUARD` itself also stops the superuser.
- **Owner-password setting (SR-16/SR-18):**
  - With a password containing `@ : / % ? # & =` and a space, there are no leaks in `repr(settings)`, `str`, `model_dump()`, `model_dump_json()`, `repr`/`str` of the owner and app `URL`, `repr(engine)` or `str(engine.url)`.
  - The `URL` object carries the exact password with no re-parsing, so special characters are safe.
  - An `AEGIS_DATABASE_OWNER_PASSWORD` env var is ignored, because the private attr cannot be set from the environment.
  - Error messages name the file, never its content, and `from None` cuts the chain. The password reaches asyncpg as a keyword argument: it is not in argv, the env or `alembic.ini`. `env.py` does not call `fileConfig`, so SQLAlchemy engine logging stays off.
- **`ALTER ROLE aegis_app SET statement_timeout = 0` is allowed** for the app on itself, as for any non-superuser GUC. It has no effect on engine connections, because startup-packet `server_settings` (source "client") take priority over role settings. It is consistent with HC-3 point 5.
- **citext:** a trusted extension created by `aegis_owner` (extension owner `aegis_owner`). Its 47 member functions are owned by the bootstrap superuser, are plain C/SQL, are not SECURITY DEFINER, and have the default PUBLIC `EXECUTE`. `aegis_app` cannot drop or alter it. The `::text` cast in the username CHECK correctly avoids citext's case-insensitive regex (QA test `Upper.Case` rejected).
- **Pool and timeouts:** `pool_size=10`, `max_overflow=0`, `pool_timeout=10`, `pre_ping`, `statement_timeout=15000` per connection, all bounded. Session dependency: commit on success, rollback on any exception (QA test).
- **Makefile target:** ShellCheck is clean on the expanded recipe. `eval` only receives lines matching `^AEGIS_TEST_[A-Z_]+=[A-Za-z0-9_./:-]+$`, so no shell metacharacter can reach it. Teardown runs from `trap … EXIT`.

### Findings

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| **S1-T04-SEC-01** | **Medium** | `0001_platform`: `audit_log.id` (`GENERATED ALWAYS AS IDENTITY`), `occurred_at` (`DEFAULT now()`), `GRANT SELECT, INSERT` | SR-17, T-21, THREAT_MODEL A6 ("must be tamper-evident"), DATABASE_DESIGN §2.1 ("id … monotonic ordering") | **`aegis_app` chooses `id` and `occurred_at` of the rows it inserts.** `INSERT … OVERRIDING SYSTEM VALUE` is allowed to anyone with `INSERT`, and `occurred_at` is a plain default. Verified (`probe-app-1/2.txt`): (a) a backdated row (2 years), a future row (`9999-01-01`, never purged) and a negative id are all accepted. (b) **Gap filling:** after a rolled-back insert left id 13 unused, a forged `user.role.change` row with `id=13` and `occurred_at` 1 ms before the real row 14 was accepted. By id and by time it is indistinguishable from a genuine earlier event. (c) **Squatting:** inserting ids `last_value+1 … +5` makes every later legitimate insert fail with `23505 duplicate key`, until the sequence passes the range. That includes the purge's own summary insert, so **the purge fails and retention stops**. (d) A forged `audit.retention.purge` summary row (`actor_label='aegis_purge_audit_before'`) is accepted. Existing rows stay immutable, but forged history is no longer detectable, and audit writes can be denied | In `0001_platform`, add a row-level `BEFORE INSERT` trigger `audit_log_stamp` (ENABLE ALWAYS, function `SET search_path = pg_catalog, pg_temp`, `EXECUTE` revoked from PUBLIC). Unless `current_user = 'aegis_owner'`, it sets `NEW.id := pg_catalog.nextval('public.audit_log_id_seq'::regclass)` and `NEW.occurred_at := pg_catalog.now()` (or `clock_timestamp()`), and raises when `NEW.action = 'audit.retention.purge'`. The value of an explicit override is discarded, so squatting and gap filling become impossible. The cost is that each app insert consumes two sequence values. That is cosmetic, or it can be avoided by rejecting rows where `NEW.id <> currval(seq)`. Tests to add (TC-SEC-19 extension): `OVERRIDING SYSTEM VALUE` id and an explicit `occurred_at` are ignored; a forged purge-summary row is refused; the purge still writes its own summary. Update the `models.py` docstring accordingly |
| S1-T04-SEC-02 | Low | `core/config.py` `_no_password_in_url`; `core/db.py` `build_app_url`, `build_owner_url` (`make_url(...).set(...)`) | SR-16, SR-18 (extends S1-T03-SEC-07) | **URL query parameters override the role and the credential.** SQLAlchemy's asyncpg dialect merges `url.query` into the connect kwargs after username and password. With `AEGIS_DATABASE_URL=…/aegissoc?user=evil&password=zz` the validator passes, because it only checks the userinfo. The owner URL then connects as `user='evil'` with the password `zz` from the URL (`leak2.py` output: kwargs `{'user': 'evil', 'password': 'zz'}`). `?passfile=` and `?host=` are also honoured. Consequences: a password in a plain env var (SR-16), shown by `repr(settings)`, and `env.py`'s "connects as aegis_owner" invariant broken. It fails closed for a non-owner role (`alembic_version` denied, `_GUARD`), and it needs control of the configuration | In the validator, reject the query keys `user`, `password`, `passfile`, `sslpassword` (case-insensitive) with a message that does not echo the value. Better, use an allow-list (e.g. `ssl`, `sslmode`, `application_name`, `connect_timeout`). As defence in depth, `build_*_url` calls `url.difference_update_query(["user", "password", "passfile"])`. Unit tests for both |
| S1-T04-SEC-03 | Low | `0001_platform.downgrade()` | protocol §6, SR-17, T-21 | **`alembic downgrade base` silently destroys the whole audit trail and all users.** Verified on my DB: 100 audit rows, `downgrade base` exit 0, then after `upgrade head` 0 rows (`owner-probes.txt`). `DROP TABLE` fires no row trigger, so this is the one-command owner path around SR-17. The only control is procedural (§6 forbids downgrade on the persistent DB without approval). `data_loss: none` is accurate for `upgrade` only. `DROP EXTENSION IF EXISTS citext` also drops an extension that `CREATE EXTENSION IF NOT EXISTS` may not have created | In `downgrade()`, refuse (`RAISE EXCEPTION`) when `public.audit_log` or `public.users` holds any row, unless `alembic -x allow_data_loss=yes downgrade …` is given (`context.get_x_argument(as_dictionary=True)`). The disposable cycle runs on empty tables, so it stays green. In the docstring, state `data_loss: none (upgrade); downgrade: refuses on non-empty tables`. Optional: drop `citext` only when no other object depends on it (no `IF EXISTS` masking) |
| S1-T04-SEC-04 | Low | `Makefile` `test-db-migrate-cycle`; `tests/integration/conftest.py` (`pytest.skip` when a variable is missing) | protocol §6 (cycle is a gate), TC-SEC-19 | **The validation gate fails open.** If any of the five `AEGIS_TEST_PG_*` values does not match the `eval` filter, the line is dropped silently. That happens when the runtime dir path contains a space or a non-ASCII character, as the repo path here does (`Área de Trabalho`). Every integration test then **skips**, and pytest exits **0**. Verified: without `AEGIS_TEST_PG_OWNER_PASSWORD_FILE`, `48 skipped`, `pytest_exit=0`. The filter itself dropped a path with a space. CI or QA could then record a passing migration cycle that ran nothing. Also, the `trap` is installed only after `test-db-up` returns, so a `test-db-up` that fails after starting containers leaves them running (tmpfs, throwaway: Info) | The target exports `AEGIS_TEST_REQUIRE_DB=1`, and the `pg` fixture calls `pytest.fail` (not `skip`) when that is set and a variable is missing. Alternatively, the recipe checks that all five variables are non-empty before `uv run pytest`. Install the `trap` before `test-db-up`. QA should add a negative test (a missing variable makes the target exit non-zero) |
| S1-T04-SEC-05 | Info | `aegis_purge_audit_before` (one statement, one transaction) + 15 s `statement_timeout` | DATABASE_DESIGN §4, SR-17 (retention runs) | The batch loop does not commit between batches, so batching limits nothing but per-statement work. Measured: 400,000 rows purged in 3.2 s (`probe-app-3.txt`). A backlog above roughly 1.5 to 2 M rows cannot be purged in one call under the app's 15 s timeout, and the call rolls back completely, including the summary row. A compromised app can also keep the loop running by inserting backdated rows concurrently; that is self-DoS and is removed by SEC-01. Concurrent purges may deadlock (one errors) | For the retention worker task: call it with stepwise cutoffs (oldest day first), or `SET LOCAL statement_timeout` for the job transaction. Optionally add a `max_rows` argument, capped server-side |
| S1-T04-SEC-06 | Info | DB `aegissoc` ACL `=T/aegis_owner`; `template1` `=c/postgres` | DATABASE_DESIGN §6, SR-27 (S1-T12a-SEC-06 residual) | PUBLIC keeps `TEMP` on `aegissoc`, so `aegis_app` creates temp tables and functions. `aegis_app` can still connect to `template1`. `REVOKE CONNECT ON DATABASE template1` by the owner is a silent no-op (datacl unchanged), because it needs the superuser. `statement_timeout`: the per-connection choice is sound (owner is `NOCREATEROLE`, and `ALTER ROLE` was denied). Note that `ALTER DATABASE aegissoc SET statement_timeout = '15s'` **is** allowed to the owner (verified) and would cover connections not made through `build_engine` | **TEMP:** recommended. Add `REVOKE TEMP ON DATABASE aegissoc FROM PUBLIC` to `0001_platform` (verified the owner can; nothing in the app needs temp objects). It removes the `pg_temp` shadowing class and temp-file disk use by the app. **template1:** `01-roles.sh` (superuser) in the next S1-T12 touch. **Timeout:** optional `ALTER DATABASE … SET statement_timeout` as a server-side default, with `env.py` issuing `SET statement_timeout = 0` for long DDL. Maintainer decides |
| S1-T04-SEC-07 | Info | `audit_log.details jsonb` (no size or content limit) | SR-17 ("details never contains secrets"), SR-18 | Accepted: `repeat('A', 50 MiB)` in `details` (0.7 s, 600 KB after TOAST compression). Whether secrets get into `details` is decided entirely by the writer | **S1-T08:** pass `details` through the S1-T03 redaction denylist and a size cap (e.g. 8 KiB serialised) before insert. Test that a `password`/`token` key is redacted. Optional DB backstop: `CHECK (pg_column_size(details) <= 65536)` |
| S1-T04-SEC-08 | Info | `GRANT USAGE ON ALL SEQUENCES IN SCHEMA public TO aegis_app` | least privilege | It is not needed for identity inserts: with `USAGE` revoked, an app insert still succeeded (`probe-app-2.txt`). It lets the app burn ids with `nextval()`, which creates the gaps SEC-01(b) exploits. `ALL SEQUENCES` is also broader than intended | Grant by name only where required. If the SEC-01 trigger calls `nextval` as invoker, keep `USAGE` on `public.audit_log_id_seq` only. Otherwise drop the grant |
| S1-T04-SEC-09 | Info | `core/config.py` `database_owner_password_file` (optional for every process) | SR-16, DATABASE_DESIGN §6 | Any process that is given `AEGIS_DATABASE_OWNER_PASSWORD_FILE` loads the owner password into memory, including a mis-deployed api or worker. Nothing fails closed on that mistake | **S1-T12:** compose gives the owner secret to `postgres` (init) and `migrate` only. `check-compose` asserts that `api`/`worker` neither mount it nor set the variable. Optionally, the api/worker entrypoint refuses to start when `settings.database_owner_password is not None` |
| S1-T04-SEC-10 | Info | `aegis_app` `UPDATE` on `users` | — | `LOCK TABLE public.users IN ACCESS EXCLUSIVE MODE` is allowed to the app, because PG grants it with `UPDATE`. That is inherent to the grant and needs the app credential | None now. Covered by the pool and statement timeouts |

### HC-3: opinion on each point of the privilege model (for the maintainer; I approve nothing)

1. **`aegis_owner` owns everything; only the migrate job holds its password.** **Sound; I support it.** Verified: every object, the schema and the DB are owner-owned. The owner is not superuser and cannot create or alter roles or set `session_replication_role`, so a stolen owner password stays inside `aegissoc`. `env.py` forces the username to `aegis_owner` (but see SEC-02), and a non-owner fails closed twice: on `alembic_version` and on `_GUARD`. Condition: the "only the migrate job" half is not enforced yet. It becomes real only with S1-T12 compose and `check-compose` (SEC-09).
2. **`aegis_app` DML without DDL/TRUNCATE; `audit_log` SELECT+INSERT only.** **Sound; I support it,** with one gap. Grants are exactly `aegis_app=ar` on `audit_log` and SELECT/INSERT/UPDATE on `users`. No DELETE on `users` is stricter than DATABASE_DESIGN §6 ("DELETE on module tables"), and it is justified by deactivation (the doc text should note the exception). There is no CREATE anywhere, and the 40+ bypass probes above were all refused. The gap: INSERT includes control over `id` and `occurred_at` (SEC-01), and `USAGE ON ALL SEQUENCES` is broader than needed (SEC-08).
3. **Triggers blocking anyone but `aegis_owner`; the owner can UPDATE/DELETE directly.** **Acceptable, and the right design.** The table owner can `ALTER TABLE … DISABLE TRIGGER ALL` or `DROP TABLE` (both verified), so no trigger can bind the owner. Excluding the owner from the trigger would add friction, not protection, and would break the purge path. The residual risk is real: **a compromised owner credential means full, undetectable audit tampering**, and `alembic downgrade base` does it in one command (SEC-03). Mitigations, in order:
   - (a) credential isolation: owner secret only for `postgres` init and `migrate` (SEC-09);
   - (b) the downgrade refusal of SEC-03;
   - (c) owner activity logged off-DB, e.g. `ALTER ROLE aegis_owner SET log_statement = 'all'` in `01-roles.sh` (superuser), with the logs shipped by Fluent Bit later;
   - (d) longer term, tamper evidence that does not depend on the DB: a hash chain over `audit_log` rows, or a periodic export to append-only storage.

   (c) and (d) are threat-model proposals below, not Sprint 1 requirements.
4. **Purge function SECURITY DEFINER, `search_path = public, pg_temp`, REVOKE FROM PUBLIC then EXECUTE to `aegis_app`, 90-day floor.** **Sound; I support it.** Every attack class I tried had no effect: search_path, `pg_temp`, function, table and operator shadowing; NULL, infinity and text-coercion arguments; TimeZone and IntervalStyle; the TOCTOU window. The floor does not depend on `retention_policies`. The residual is inherent: a compromised app can purge everything older than 90 days, regardless of policy. It is recorded by an owner-written summary row that the app cannot remove. It is weakened today by SEC-01(c)/(d): the app can stop the purge or forge summary rows, and the SEC-01 fix closes both. `public, pg_temp` without an explicit `pg_catalog` is safe because `pg_catalog` is implicitly first. Writing `pg_catalog, public, pg_temp` would make that explicit, but it is cosmetic.
5. **`statement_timeout` 15 s per connection from the engine, not at role level; not a security boundary.** **Agree with the reasoning and the label.** `ALTER ROLE` needs CREATEROLE (verified denied to the owner). The app can override it (`SET`, or `ALTER ROLE` on itself, which loses to startup-packet settings for engine connections). It is an availability and safety default. Optional server-side default: `ALTER DATABASE … SET` (SEC-06).

### Scanner results at `a7614f4`

| Scanner | Command | Exit | Result | Raw artefact (scratchpad `…/scratchpad/t04/evidence/`, SHA-256 prefix…suffix) |
|---|---|---|---|---|
| Bandit 1.9.4 (src) | `bandit -c pyproject.toml -r src` (export venv) | 0 | No issues; 1,067 LOC; 0 `#nosec` | `bandit.txt` `ada93ece…b3e1d916` |
| Bandit 1.9.4 (tests) | `bandit -q -s B101 -r tests` | 1 | 5 Low, all test-only and expected: B404/B603 (fixed-argv `subprocess` in `pgtools.py`), B608 (`_count` f-string with constant `where` from the tests, `noqa: S608`), B105/B106 (synthetic `'$argon2id$synthetic'`, `'plain-text-in-env'`) | `bandit-tests.txt` `cf3f7a43…78265977` |
| pip-audit 2.10.1 (env) | `pip-audit --local` | 0 | No known vulnerabilities (`aegissoc` 0.0.0 skipped, not on PyPI) | `pip-audit-env.txt` `c0c7d417…1e76fd38` |
| pip-audit 2.10.1 (lock) | `uv export --frozen --no-emit-project` → `pip-audit -r … --no-deps --disable-pip` | 0 | No known vulnerabilities | `pip-audit-lock.txt` `79d30422…3ca07e1e`; `req-lock.txt` `ec973e3a…df962ba7` |
| Gitleaks v8.30.1 (tree) | `make scan` in the export (`--network none`, ro) | 0 | `no leaks found` | `gitleaks-dir.txt` `9907449a…1864288a` |
| Gitleaks v8.30.1 (range) | `docker run --rm --network none -v "$PWD/.git:/repo/.git:ro" … git /repo --log-opts=main..a7614f4 --redact` | 0 | `4 commits scanned`, `no leaks found` | `gitleaks-range.txt` `699d3815…cf7594a7` |
| ShellCheck | expanded `test-db-migrate-cycle` recipe, `-s sh` | 0 | no findings (no new `.sh` files in the diff) | `migrate-cycle.sh` `cf08a541…9879ee3d`; `shellcheck.txt` (empty) |
| Semgrep, Trivy (fs/image/config), pnpm audit | — | — | **Not run.** Semgrep and Trivy arrive with S1-T13. pnpm audit does not apply (no JS change) | — |

Probe artefacts: `migrate-cycle.txt` `7a4d4293…fee70432`, `probe-app-1.txt` `580ac644…636dcb86`, `probe-app-2.txt` `e2a78219…02f32ea0`, `probe-app-3.txt` `200ae6a6…4aebec85`, `owner-probes.txt` `34af408c…203d6f3c`, `wrong-owner-password.txt` `8f57f7e4…12bf3d76`, `user-override.txt` `e0210d61…e80a6331`. Probe scripts are in `…/scratchpad/t04/attack/`.

`probe-app-1.txt` ends in a traceback because my own script continued after the squat and hit it (SEC-01c). `probe-app-2.txt` ends with `No space left on device` from my 1.5 M-row insert on the 256 MB tmpfs. That was my load test, not a product finding, and the DB was recreated for `probe-app-3.txt`. None of the artefacts contains a secret value. They are in the session scratchpad only, so the retention gap noted in earlier rounds applies.

### Threat-model change proposals (for the maintainer; not applied)

1. **T-21:** add "forged or backdated audit rows by the application role", with the mitigation "the database assigns `id` and `occurred_at`; non-owners cannot write purge-summary rows" (SEC-01). Add TC-SEC-19 cases for it.
2. **T-21 residual (new line or note):** "compromise of the `aegis_owner` credential allows complete audit tampering (owner bypasses triggers, DROP/downgrade)". Mitigations: owner secret only in init and migrate (SEC-09), downgrade refusal (SEC-03), owner statement logging off-DB, and later off-DB tamper evidence (hash chain or export).
3. **SR-16:** "connection URLs carry no credential or role in userinfo **or query parameters**" (SEC-02, together with S1-T03-SEC-07).
4. **Protocol §6:** "the migration-cycle target fails, not skips, when the disposable DB is not configured" (SEC-04).

### Verdict (S1-T04 at `a7614f4`)

| Task | Verdict | Open ≥ High | Open Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T04** | **No blocking findings** | **0** | **1**: SEC-01 (app controls `id`/`occurred_at`: undetectable backdated forgeries, PK squatting that also stops the purge). Recommended fix in `0001_platform` before merge, while the revision has not been applied anywhere persistent | Low: SEC-02 (query-string `user`/`password` override), SEC-03 (unguarded destructive downgrade), SEC-04 (migration-cycle gate fails open). Info: SEC-05 … SEC-10 |

HC-3 opinion: points 1, 2, 4 and 5 are sound as designed. Point 3 is acceptable with the residual and mitigations stated above. Point 2 should be tightened by SEC-01 and SEC-08. This review approves nothing. HC-3 and the merge stay with the maintainer, and the QA note is separate.

## Re-verification at `3f85acc`: S1-T04 (fix cycle 1 for S1-T04-SEC-01 … SEC-10)

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | `3f85acc`. Fix diff reviewed: `git diff a7614f4..3f85acc` (14 files, +625/−24; 4 commits `d3f8d41`, `5ecd46f`, `f82c86e`, `3f85acc`) |
| Date (UTC) | 2026-11-22T21:45Z to 22:10Z |
| Environment | As in the S1-T04 section: PostgreSQL 16.16, Python 3.12.16 (export venv from `uv sync --frozen --offline`), FastAPI 0.165.0, SQLAlchemy 2.1.9, asyncpg 0.32.0; Bandit 1.9.4; pip-audit 2.10.1; Gitleaks v8.30.1 (Makefile digest); ShellCheck `koalaman/shellcheck:stable` |
| Method | Clean `git archive 3f85acc` export in the session scratchpad (`…/scratchpad/t04r/repo`). The **only** change: `aegissoc-test` → `aegis-sec-t04` in `Makefile` and `compose.test.yaml`. Own `XDG_RUNTIME_DIR` (0700 scratchpad dirs, so own lock and throwaway secrets). QA's `aegissoc-test` stack ran throughout and was never touched (`docker ps` before, during and after; it is on 172.18.0.0/16, mine on 172.19.0.0/16, and I checked the container IP before every probe). Project `aegissoc` and the real `infrastructure/compose/secrets/` were never touched or read. No `rm -r`. **No bind mount of a non-existent path**: I checked that `.gitleaks.toml` does not exist (it does not, in the repo or the export) and did not mount it. `git status` of the real tree afterwards shows no stray file. A second export (`repo-neg`) with one extra name in `CYCLE_VARS` was used only for the SEC-04 negative probe. Teardown: 0 `aegis-sec-*` containers, volumes or networks left; the throwaway secrets dirs are removed |
| Requirements / threats | SR-16, SR-17, SR-18, SR-27; DATABASE_DESIGN §2.1, §6; protocol §3, §6; AC-PLAT-08; B-5 / T-21, T-25, T-20 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, 0 Medium; open: 3 Low, Info items listed below).

SEC-01 (the Medium) is **fixed**. Nothing in this cycle blocks the merge of S1-T04. I do recommend two small changes in `0001_platform` **before its first apply to the persistent DB**, because after that they cost a new migration: SEC-11 (use `clock_timestamp()` in the insert guard) and optionally SEC-13 (lock before the emptiness check).

### File-bounds check (§3) and dependencies

`git diff --name-only main..3f85acc` lists 18 paths: `core/db.py`, `migrations/{env.py, script.py.mako, versions/0001_platform.py}`, `platform/{auth,audit}/models.py`, 10 test files under `apps/api/tests/`, `core/config.py`, `Makefile`. `git diff --quiet main..3f85acc -- apps/api/pyproject.toml apps/api/uv.lock` → 0: **no dependency change**. No new shell script.

- `Makefile`: the change stays inside the `test-db-migrate-cycle` target plus its new `override CYCLE_VARS` list.
- `core/config.py`: **process note.** Commit `5ecd46f` changes the URL validator (`_FORBIDDEN_URL_PARAMS`, `parse_qsl`). That is the SEC-02 fix I recommended, but it goes beyond the maintainer-approved extension (the `database_owner_password_file` setting). The orchestrator or maintainer needs to acknowledge it (compare QA-S1T04-006). This is about scope only, not security.
- `core/db.py`: `session_depends` imports `fastapi`. That adds a web-framework import to `core.db` (an existing dependency). Whether import-linter contracts allow `core` → `fastapi` is a QA/architecture question, not a security one.

### Status of each finding

| ID | Was | Status at `3f85acc` | Attack-run evidence |
|---|---|---|---|
| **S1-T04-SEC-01** | Medium | **Fixed.** Every route I tried now gets a server-assigned `id` and `occurred_at`. The app can no longer forge rows into gaps, squat ids or write the exact purge action. Residual: SEC-11 (new, Low) | `sec01-probes.txt`, `session-probes.txt` (details below) |
| S1-T04-SEC-02 | Low | **Partially fixed, still Low.** Query-string keys are rejected case-insensitively and after percent-decoding (`USER`, `%75ser`, `u%73er`, `Password`, `host`, `options`, a duplicated key), and the error does not echo the value. **Bypass: the fragment parser differential.** The validator uses `urlsplit`, while the consumer uses SQLAlchemy `make_url`, whose regex does not treat `#` as a delimiter. `…/aegissoc#?password=<pw>&database=aegissoc` passes the validator. SQLAlchemy then hands `password` and `database` to asyncpg, the engine **connected as `aegis_app` to `aegissoc` with the password from the URL** and no password file, and `repr(settings)` contains the password. `…#?user=aegis_owner&database=aegissoc` overrides the role the same way (it failed only for lack of the owner password). Also: a deny-list leaves other asyncpg kwargs reachable (`ssl=disable`, `direct_tls`, `command_timeout`, `timeout`, `server_settings`, `krbsrvname`, `target_session_attrs`). With `?dsn=postgresql://evil:zz@other/db`, the two parsers disagree on the **host** (validator `db`, SQLAlchemy `other`) and on the password. Keys with `\x00`, a leading space or `İ` reach asyncpg but fail closed (unknown kwarg). `build_*_url` still does not call `difference_update_query` | `sec02-url.txt`, `sec02-fragment.txt` (0 occurrences of the password) |
| S1-T04-SEC-03 | Low | **Fixed** for the reported case. Residual race: SEC-13 (new, Info) | `sec03-downgrade.txt`, `sec03-race.txt` |
| S1-T04-SEC-04 | Low | **Fixed** | `migrate-cycle.txt`, `sec04-*.txt` |
| S1-T04-SEC-05 | Info | Unchanged (retention worker task) | — |
| S1-T04-SEC-06 | Info | **TEMP part fixed.** `datacl` is `{aegis_owner=CTc/aegis_owner,aegis_app=c/aegis_owner}`, and `CREATE TEMP TABLE`, `TEMP VIEW` and `pg_temp.now()` are all refused with `42501`. That removes the whole `pg_temp` shadowing class. `downgrade` does not restore TEMP, which is harmless (stricter). `template1` CONNECT is still open (superuser fix in S1-T12; `CREATE TEMP` there is denied to the app) | `sec01-probes.txt`, `misc-probes.txt` |
| S1-T04-SEC-07 | Info | Unchanged (S1-T08) | — |
| S1-T04-SEC-08 | Info | **Fixed.** `REVOKE ALL … FROM PUBLIC` and `GRANT USAGE` on `public.audit_log_id_seq` only, which is the only sequence in `public`. The sequence ACL is `{aegis_owner=rwU/aegis_owner,aegis_app=U/aegis_owner}`. App: USAGE true, SELECT false, UPDATE false. `setval`, `ALTER SEQUENCE … RESTART/MAXVALUE` and `ALTER TABLE … ALTER id RESTART` are all refused. The new `nextval` privilege is assessed below and is not a usable DoS | `sec01-probes.txt` |
| S1-T04-SEC-09 | Info | Unchanged (S1-T12) | — |
| S1-T04-SEC-10 | Info | Unchanged (inherent) | — |

### SEC-01 in detail: the `audit_log_insert_guard` trigger

**Forgery routes (as `aegis_app`), all neutralised:**
- **Plain `INSERT`:**
  - An explicit `occurred_at = '9999-01-01'` is replaced by `now()`.
  - `OVERRIDING SYSTEM VALUE` with a forged id and `occurred_at = 2000-01-01` is stored with a fresh id and the current time.
  - `OVERRIDING USER VALUE` with `id = -5` and 1999 is stored the same way.
- **`INSERT … SELECT`** squatting six future ids (`last_value+1 … +6`): the six rows got fresh ids, and the **next legitimate insert succeeded** (previously `23505`).
- **`ON CONFLICT (id) DO NOTHING`** on an existing id: the id is overridden before the conflict check, so the row is stored under a new id. **`ON CONFLICT DO UPDATE`** is refused (`42501`, no UPDATE privilege).
- **`COPY … FROM STDIN`** with `id` and `occurred_at` columns: the row trigger fires and both values are replaced. `COPY` of the reserved action is refused with `42501`.
- **Gap filling:** an id burned with `nextval()` cannot be claimed afterwards. The insert with `OVERRIDING SYSTEM VALUE id=<hole>` was stored as `<hole>+1`.
- **Reserved action:** exactly `audit.retention.purge` is refused with `42501`, also with `actor_label='aegis_purge_audit_before'`. Look-alikes are accepted (SEC-14, Info).
- **Views, rules, partitions, inheritance, own triggers:** `CREATE VIEW` in `public`, `CREATE TEMP VIEW`, `CREATE RULE`, `CREATE TABLE … INHERITS`, `CREATE OPERATOR` and `CREATE SCHEMA` are all refused. So is a second `BEFORE INSERT` trigger that would sort after the guard (`zz_…`): `42501`, since the app lacks the TRIGGER privilege. No schema exists where `aegis_app` has CREATE, and it has neither TEMP nor CREATE on the DB. So there is no object through which it could route an insert.

**Disabling or replacing the guard: all refused.** `DISABLE TRIGGER`, `ENABLE REPLICA TRIGGER`, `DROP TRIGGER`, `CREATE OR REPLACE FUNCTION`, `ALTER FUNCTION … SET search_path` / `OWNER TO`, and `SET session_replication_role`. All three triggers are `tgenabled = 'A'`.

**Trigger ordering:** `audit_log_insert_guard` is the only `BEFORE INSERT` trigger. `audit_log_immutable` (UPDATE/DELETE) and `audit_log_no_truncate` (TRUNCATE) fire on other events, so they cannot interact. UPDATE, DELETE and TRUNCATE by the app are still `42501`.

**SECURITY INVOKER and `search_path = pg_catalog, pg_temp`: the right choice.**
- Invoker rights are needed for the `current_user = 'aegis_owner'` test. Under DEFINER, `current_user` would always be the owner.
- Invoker rights are also why USAGE on the sequence is needed.
- `nextval`, `now` and the `regclass` cast are schema-qualified to `pg_catalog`, and the sequence name is qualified (`public.audit_log_id_seq`).
- Operators (`name = unknown`, `text = text`) resolve in `pg_catalog`, which is first. Functions and operators are never looked up in `pg_temp` anyway, and the app can no longer create anything in `pg_temp` (TEMP revoked).
- A `SET LOCAL search_path = pg_temp, public` before the insert had no effect.
- `current_user` is a keyword. The only definer function owned by `aegis_owner` is the purge (`proconfig search_path=public, pg_temp`). So the app can reach `current_user = aegis_owner` only through the purge.
- `EXECUTE` on the guard is owner-only (`{aegis_owner=X}`). Triggers do not need the caller's `EXECUTE`.
- If the owner role were ever renamed, the guard fails closed: the purge's summary insert would be refused.

**Purge still works and stays correct.** I seeded 25 rows 200 days old, then called `aegis_purge_audit_before(now()-91d)` as the app. It returned 25, left 0 old rows, and wrote a summary row (`actor_type system`, `actor_label aegis_purge_audit_before`, server-assigned id and time). `now()-89d` is still refused (`22023`). The owner path keeps explicit values (`OVERRIDING SYSTEM VALUE id=900000000, occurred_at=2004` is honoured as the owner). That is intended: the owner is trusted and unbound by design (HC-3 point 3).

**Ids are no longer contiguous.**
- Each app insert consumes two sequence values: the identity default, then the trigger's `nextval`. Consecutive single-row inserts step by 2, and a 7-row ORM batch got ids `…78, 80, …, 90`.
- Ordering is still **monotonic in insertion order**, which is what DATABASE_DESIGN §2.1 asks ("monotonic ordering"). Commit order was never guaranteed by an identity column.
- I found nothing that relies on contiguity. `grep` for contiguous, gapless, "no gaps" and "sequential id" in `docs/` and `SECURITY.md` finds only an unrelated AI-output criterion.
- Purge and pagination are by `occurred_at` and `id` ranges, not counts.
- Gaps were already normal (rollbacks), and they are now harmless because they cannot be filled.
- SQLAlchemy batch inserts still map ids correctly: the objects' ids matched the DB rows after `flush()`.

**`nextval` as a new privilege: not a usable DoS.**
- The sequence is `bigint`, `seqmax = 2^63−1`, no CYCLE, cache 1.
- Measured burn rate: 1.64 M `nextval`/s in one session. Exhausting the range takes about 178,000 years per session, or about 1,780 years with 100 parallel sessions. Each session is also capped by the 15 s statement timeout and the pool.
- Burning values only creates gaps, which can no longer be exploited. The app cannot `setval` (no UPDATE) and cannot read `last_value` (no SELECT).
- `currval`/`lastval` reveal only values the session itself obtained. It can `SELECT` `audit_log` anyway.

**ORM / RETURNING.** `RETURNING id, occurred_at` returns the trigger-modified values. But an ORM object whose `occurred_at` was set client-side keeps the client value in memory after `flush()` (SEC-15, Info).

### Focus checks on the other fixes

- **SEC-03, downgrade guard (`AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE`):**
  - The comparison is `os.environ.get(...) != "1"`: exact string, no parsing. `true`, `yes`, ` 1`, `1 ` and `01` are all refused (rc 1, tables intact), so the opt-in is hard to trigger by accident.
  - The check is constant SQL with no interpolation, so it has no injection surface. It tests `EXISTS` rows in `public.users` **or** `public.audit_log`. Both the audit-only case (9 rows) and the users-only case (1 user) were refused.
  - Empty tables without the variable: downgrade proceeds. With `=1`: tables, functions and triggers are dropped, and `alembic_version` is emptied. Downgrade at base again: rc 0. `upgrade head` afterwards: rc 0.
  - The refusal message names the variable, not data. No output contained the owner password (0 occurrences).
  - The harness strips every other `AEGIS_*` variable and sets the opt-in only when `allow_destructive=True`.
  - Choosing an env var over `-x` is acceptable, but an env var can leak into a long-lived container environment. Proposal for S1-T12: `check-compose` asserts that no service sets it.
  - Residual: the check-then-drop race (SEC-13).
- **SEC-02, `session_depends` (commit before response):**
  - With `scope="function"`, a commit that fails at flush time (CHECK violation) returns **500** with the body `Internal Server Error`: no SQL, no constraint name, no parameter marker.
  - Contrast: the same route with a bare `Depends(session_dependency(...))` returns **200 `{"status":"ok"}`** for work that was never stored. So the docstring warning is accurate, and `session_depends` is the only safe form. Proposal for QA/S1-T05+: a lint or test that forbids a bare `Depends(get_session)`.
  - Cancellation: throwing `CancelledError` into the dependency at the `yield` rolls back (a flushed user row was not committed, 0 rows).
  - Error text: SQLAlchemy `DBAPIError` messages carry the bound parameters (SEC-12, new, Low).
- **SEC-04, fail-closed Makefile target:**
  - Full cycle with a runtime dir containing a space and `Área`: 58 passed, `test-db-migrate-cycle: OK`. This used to drop the variable silently.
  - Full cycle with the runtime dir ``rt $(touch PWNED) `touch PWNED2` ;x' "q" &``: 58 passed, and 0 `PWNED*` files anywhere. There is no `eval`. Values are only `export "$k=$v"`, the `sed` pattern uses fixed names from an `override` list (not overridable on the command line), and the replacement is empty.
  - Negative copy with an extra required name: `AEGIS_TEST_PG_NOPE missing from test-db-env output; aborting`, make exit 2, and teardown ran.
  - Lock held by another run: `test-db-up` fails, the trap's `test-db-down` also refuses (lock), make exit 2, and my running stack was **not** torn down. Since the trap is now installed before `test-db-up`, it cannot destroy another run's stack through the lock.
  - Fixture: `AEGIS_REQUIRE_DB=1` with no `AEGIS_TEST_PG_*` gives `58 errors`, exit 1. Without it, the developer default (`58 skipped`) is unchanged.
  - Summary-line logic, tested with the exact `case` patterns:
    - pass: `N passed`, `N passed, M warnings`, `passed + xpassed`;
    - fail: `skipped`, `failed`, `errors`, `deselected`, `xfailed`, `no tests ran`, `xpassed` only.
  - `rc` is preserved through the trap (`rc=$?; … || rc=1; exit $rc`).
  - ShellCheck is clean on the expanded recipe.
  - Residual (Info, pre-existing design): the lock is held per sub-make, not for the whole cycle, so a concurrent `test-db-up` in the same runtime dir could replace the DB mid-run. That fails the run (closed), it does not pass it.
- **`ck_users_email_not_empty`:** `''` is rejected (`23514`). `' '` and `'\t'` are accepted. Format validation belongs in the app (S1-T06/T07), so this is not a finding.
- **Migration cycle:** `make test-db-migrate-cycle` (copy) → **58 passed**, then teardown.

### New findings in `3f85acc`

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T04-SEC-11 | Low | `0001_platform` `audit_log_insert_guard`: `NEW.occurred_at := pg_catalog.now()` | SR-17, T-21 (residual of SEC-01) | `now()` is the **transaction start time**. A connection that opens a transaction and inserts later gets rows stamped with the earlier time, and nothing bounds the transaction age: `idle_in_transaction_session_timeout = 0`, no `transaction_timeout`, and `statement_timeout` does not apply while idle. Verified: in a transaction 3 s old, `clock_timestamp() - occurred_at = 3.005 s`. Session A begins, B inserts and commits 1.2 s later, then A inserts: **A has the higher id (…44 vs …42) but the earlier `occurred_at`**. A compromised app can therefore backdate rows to any moment at which it held a transaction open, up to hours or days. It cannot reach arbitrary past times or fill old gaps. The inversion against id order is detectable, but only if someone checks | In the guard: `NEW.occurred_at := pg_catalog.clock_timestamp()` (or `statement_timestamp()`, which is bounded by the statement). Defence in depth: add `idle_in_transaction_session_timeout` (e.g. `60000`) to the engine's `server_settings`, next to `statement_timeout`. Test: in a transaction older than N s, `occurred_at` is within 1 s of `clock_timestamp()`. Do it before the first persistent apply (it is a migration change) |
| S1-T04-SEC-12 | Low | `core/db.py` `build_engine` (no `hide_parameters=True`; present since `270c48d`, missed in my first pass) | SR-18, T-25 | SQLAlchemy `DBAPIError` text includes `[parameters: (…)]` with every bound value. Verified with a synthetic marker in `password_hash`: `str(IntegrityError)` contains it (`params-leak.txt`). Wherever the exception text is logged (uvicorn's re-raised traceback, see S1-T03-SEC-01, or any future `logger.exception`/`str(e)`), password hashes, emails and later session or API-key hashes reach the logs. The 500 response itself is clean | `create_async_engine(…, hide_parameters=True)` (and the same for the migration engine in `env.py`). Unit test: a constraint violation's `str(exc)` does not contain a bound marker |
| S1-T04-SEC-13 | Info | `0001_platform.downgrade()` emptiness check | protocol §6, SR-17 | **Check-then-drop race.** The `EXISTS` check runs under READ COMMITTED and does not see rows that are inserted but not yet committed. The `DROP TRIGGER` then waits for the app's lock and proceeds after the commit. Verified (`sec03-race.txt`): the app inserted a row without committing; `alembic downgrade base` (no opt-in) was still waiting after 6 s; the app committed; downgrade rc 0; `audit_log` **absent, committed row destroyed**. Needs an operator to downgrade while the app is writing, which §6 already forbids | Before the check, `LOCK TABLE public.users, public.audit_log IN ACCESS EXCLUSIVE MODE` (same transaction). The check then sees every committed row, and nothing new can arrive. Optionally `SET LOCAL lock_timeout = '5s'` so it fails fast instead of queueing |
| S1-T04-SEC-14 | Info | insert guard (exact-match reserved action); `audit_log.action` (no format CHECK) | SR-17, T-21 | `Audit.Retention.Purge`, `audit.retention.purge␠`, `…​`, a leading space and a trailing tab are accepted together with `actor_label='aegis_purge_audit_before'`, `target_type='audit_log'` and a `deleted_count` detail. A reader who displays rows loosely (case-folded, trimmed, rendered) could take one for a real purge record. Genuine summaries remain distinguishable by the exact action | DB `CHECK (action ~ '^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$')` (ASCII lowercase dotted). In the guard, also refuse `actor_label = 'aegis_purge_audit_before'` and the `audit.retention.` prefix for non-owners. Can go with SEC-11 into `0001` before the first persistent apply, or into S1-T08 |
| S1-T04-SEC-15 | Info | `platform/audit/models.py` (`id`, `occurred_at` settable on the ORM object) | SR-17 | The DB value is authoritative, but an `AuditLog` object built with `occurred_at=…` keeps the client value in memory after `flush()` (`session-probes.txt`: in-memory 2000-01-01, DB the current time). If S1-T08 echoes the object (API response, log line, event), it shows a time that was never stored | S1-T08: the audit writer never sets `id`/`occurred_at`. Optionally `mapped_column(..., init=False)` or `eager_defaults=True` plus `session.refresh()`. Unit test: the writer has no such parameters |

### HC-3: re-assessment with the new trigger (for the maintainer; I approve nothing)

**Plain answer: the privilege model you are asked to approve is sound.** With the insert guard, the narrowed sequence grant and TEMP revoked, `aegis_app` can append audit rows but can no longer choose their id or their time outside its own open transaction (SEC-11). It cannot block other writers or the purge, cannot write the exact purge record, and cannot create any object in `aegissoc`. Point by point:

1. **Owner owns everything; only migrate holds its password.** Unchanged: sound. Condition: enforcement of "only migrate" arrives with S1-T12 (SEC-09).
2. **App DML only; `audit_log` SELECT+INSERT.** **Now sound without the earlier gap.** INSERT no longer implies control of `id`/`occurred_at`. Sequence rights are USAGE on one sequence. TEMP is revoked, and no schema grants CREATE. The residual is inherent to being the writer: the app chooses actor, action, target and details of the rows it adds. Smaller residuals are SEC-11 (transaction-start time), SEC-14 (look-alike actions) and SEC-12 (parameters in error text).
3. **Triggers bind everyone but the owner; the owner is unbound.** Unchanged: acceptable and the right design. The downgrade guard adds friction against an accidental one-command wipe (with the SEC-13 race). It does not protect against a compromised owner, who can still `DISABLE TRIGGER`, `DROP` or `DELETE`. Mitigations as before: credential isolation, owner statement logging, off-DB tamper evidence.
4. **Purge (SECURITY DEFINER, 90-day floor).** **Sound, and strengthened.** It still deletes exactly the rows older than the cutoff and writes its summary. Squatting can no longer make the summary insert fail, and the exact summary row can no longer be forged. The app cannot backdate rows into the purge window any more, except within SEC-11. Residual (inherent): a compromised app can purge everything older than 90 days, and that is recorded.
5. **`statement_timeout` per connection, not a security boundary.** Unchanged: agree. Adding `idle_in_transaction_session_timeout` to the same `server_settings` would also bound SEC-11.

Residual risk list for the decision: owner-credential compromise (full tampering; outside the DB model), SEC-11, SEC-12, SEC-02 (fragment bypass, needs configuration control), SEC-13, SEC-14, SEC-15, and the existing SEC-05/07/09 and `template1` CONNECT.

### Scanner results at `3f85acc`

| Scanner | Command | Exit | Result | Raw artefact (scratchpad `…/scratchpad/t04r/evidence/`, SHA-256 prefix…suffix) |
|---|---|---|---|---|
| Bandit 1.9.4 (src) | `bandit -c pyproject.toml -r src` | 0 | No issues; 1,176 LOC; 0 `#nosec` | `bandit.txt` `257fd209…14734514` |
| Bandit 1.9.4 (tests) | `bandit -q -s B101 -r tests` | 1 | 18 Low, 1 Medium/Low-confidence, all test-only and expected. B608 is the `_count` f-string with constant `where` (unchanged). B404/B603 are fixed-argv `subprocess`, including the new `test_integration_fail_closed.py`. B105/B106 are synthetic literals (`owner-pw-synthetic`, `/nonexistent/owner`, …) | `bandit-tests.txt` `570b382f…9a26dc9c` |
| pip-audit 2.10.1 (env) | `uv pip freeze` of the export venv → `pip-audit -r … --no-deps --disable-pip` | 0 | No known vulnerabilities (79 packages) | `pip-audit-env.txt` `79d30422…3ca07e1e`; `req-env.txt` `b3edea53…6060037a` |
| pip-audit 2.10.1 (lock) | `uv export --frozen --no-emit-project` → `pip-audit -r … --no-deps --disable-pip` | 0 | No known vulnerabilities | `pip-audit-lock.txt` `79d30422…3ca07e1e`; `req-lock.txt` `694be8e3…e2473c55` |
| Gitleaks v8.30.1 (tree) | `make scan` in the export (`--network none`, ro) | 0 | `no leaks found` | `gitleaks-dir.txt` `119fd9eb…1f336b1f` |
| Gitleaks v8.30.1 (range) | `docker run --rm --network none -v "$PWD/.git:/repo/.git:ro" … git /repo --log-opts=main..3f85acc --redact` (no config mount: `.gitleaks.toml` does not exist) | 0 | `8 commits scanned`, `no leaks found` | `gitleaks-range.txt` `a1464ca1…80e7c5d1` |
| ShellCheck | expanded `test-db-migrate-cycle` recipe, `-s sh` | 0 | no findings | `migrate-cycle-recipe.sh` `f28098dc…098d4454`; `shellcheck.txt` (empty) |
| Semgrep, Trivy, pnpm audit | — | — | **Not run.** Semgrep and Trivy arrive with S1-T13. pnpm audit does not apply | — |

Probe artefacts:
- `migrate-cycle.txt` `eae10321…0c03abb6`
- `sec01-probes.txt` `a7b5fec3…6876f476`
- `session-probes.txt` `6143ccc1…d43dbee5`
- `params-leak.txt` `0799a8b4…1f02bc68` (synthetic marker only)
- `sec02-url.txt` `d6e84419…907f67a7`
- `sec02-fragment.txt` `6b051812…e0de1dd9`
- `sec03-downgrade.txt` `3a5b1383…34df17fb` (its first "users-only" line is a failure of my helper, not of the product; the corrected run follows in the same file)
- `sec03-race.txt` `6d271176…d052cfe7`
- `sec04-lock-held.txt` `fdf4bb7a…9633f430`
- `sec04-missing-var.txt` `276d0b5b…e36a91c2` (the `exit=0` there is grep's status in my pipe; make reported `Erro 1`, exit 2)
- `sec04-require-db.txt` `6c5fd5a2…0aa6edcb`
- `sec04-nasty-path.txt` `af8b0698…5ce7502b`
- `sec04-summary-logic.txt` `175ff162…8719da81`
- `misc-probes.txt` `1f56719e…fe17dfdb`

Scripts are in `…/scratchpad/t04r/attack/`. No artefact contains a password; every password check was a `grep -cF` count, and all counts are 0. The artefacts live in the session scratchpad only, so the retention gap noted in earlier rounds applies.

### Threat-model proposals (update; not applied)

1. **T-21:** proposal 1 of the S1-T04 section is now implemented. Add the residual "an application role can stamp rows with the start time of a transaction it holds open" and the mitigation (`clock_timestamp()`, idle-in-transaction timeout) (SEC-11).
2. **SR-16:** extend proposal 3 to "the URL is validated with the same parser that consumes it" (SEC-02 fragment differential).
3. **SR-18:** "database errors never carry bound parameters into logs (`hide_parameters`)" (SEC-12).

### Verdict (S1-T04 at `3f85acc`)

| Task | Verdict | Open ≥ High | Open Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T04** | **No blocking findings** | **0** | **0** (SEC-01 fixed) | Low: SEC-02 (partially fixed: `#` fragment bypass), SEC-11 (transaction-start `occurred_at`), SEC-12 (`hide_parameters`). Info: SEC-05, -06 (template1 only), -07, -09, -10, -13, -14, -15. Fixed: SEC-01, -03, -04, -08, and SEC-06 (TEMP part) |

**Nothing blocks the merge of S1-T04 from the security side.** Recommended before the first apply to the persistent DB (cheap now, a new migration later): SEC-11, and optionally SEC-13 and SEC-14, in `0001_platform`. SEC-02 and SEC-12 can follow in a core touch-up before Sprint 1 closes. The `core/config.py` validator change needs the orchestrator's or maintainer's bounds acknowledgement. This review approves nothing. HC-3 and the merge stay with the maintainer, and the QA note is separate.

## Re-verification at `8f4221f`: S1-T04 (fix cycle 2 for S1-T04-SEC-02, -11, -12, -13, -14)

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | `8f4221f`. Fix diff reviewed: `git diff 3f85acc 8f4221f` (14 files, +290/−68; 1 commit) |
| Date (UTC) | 2026-11-23T23:55Z to 2026-11-24T00:15Z |
| Environment | PostgreSQL 16.16 (`en_US.utf8`, UTF8), Python 3.12, venv from `uv sync --frozen --offline` in the export, SQLAlchemy 2.1.9, asyncpg 0.32.0; Bandit 1.9.4; pip-audit 2.10.1 (`uvx`); Gitleaks v8.30.1 (Makefile digest) |
| Method | Clean `git archive 8f4221f` export in my own scratchpad dir (`…/scratchpad/sec8f/repo`). The **only** change: `aegissoc-test` → `aegis-sec-t04` in `Makefile` and `compose.test.yaml`. Own `XDG_RUNTIME_DIR` (0700), so I had my own lock and throwaway secrets. QA's `aegissoc-test` stack (172.18.0.0/16) ran throughout. I never touched it, never ran a `test-db-*` target against it, and checked my container IP (172.19.0.3) before the probes. I never touched project `aegissoc` or the real `infrastructure/compose/secrets/`. No `rm -r`, and I mounted no non-existent path. Teardown: `make test-db-down` in the copy, after which no `aegis-sec-*` container, volume or network is left. Probes print no password: leak checks are boolean `in` tests against the throwaway files, and markers are synthetic |
| Requirements / threats | SR-16, SR-17, SR-18; DATABASE_DESIGN §2.1, §6; protocol §6; AC-PLAT-08 / T-21, T-25 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, 0 Medium). Open: 2 Low (SEC-12 residual, **SEC-16 new**) and Info items.

**Plain answer:** the URL bypass (SEC-02) is closed. Audit timestamps now use the wall clock (SEC-11). The downgrade race is gone (SEC-13). Look-alike reserved actions can no longer be stored (SEC-14). Two gaps remain:
- **SEC-12 (partial).** `hide_parameters` removes the bound values from SQLAlchemy's message. But PostgreSQL's own `DETAIL: Failing row contains (…)` still carries the whole row, **including `password_hash`**, in every formatted traceback. That is exactly what uvicorn prints (S1-T03-SEC-01).
- **SEC-16 (new, Low).** The purge summary row is stamped with the **caller's transaction start**. So a compromised app can still backdate the one row that is supposed to be trustworthy.

Neither blocks the merge. I recommend the one-line SEC-16 fix in `0001_platform` before its first persistent apply.

### File-bounds check (§3) and dependencies

The diff touches `Makefile` (the `test-db-migrate-cycle` trap only), `core/config.py`, `core/db.py`, `0001_platform.py`, `platform/{audit,auth}/models.py` and 8 test files. `git diff --quiet main..8f4221f -- apps/api/pyproject.toml apps/api/uv.lock` → 0, so **no dependency change**. `sqlalchemy.engine.make_url` is an existing dependency. **Process note (unchanged from `3f85acc`):** the `core/config.py` validator rewrite goes beyond the maintainer-approved extension. It needs the orchestrator's or maintainer's bounds acknowledgement. This is about scope only, not security.

### Status of each finding

| ID | Was | Status at `8f4221f` | Attack-run evidence |
|---|---|---|---|
| **S1-T04-SEC-02** | Low (partial) | **Fixed.** Details below | `sec02-url.txt`, `sec02-redis-fuzz.txt` |
| **S1-T04-SEC-11** | Low | **Fixed for the app path.** The trigger uses `pg_catalog.clock_timestamp()`. The engine sets `idle_in_transaction_session_timeout = 30s`. Residual on the owner path: SEC-16 (new) | `sec11-probes.txt`, `sec12-engine.txt` |
| **S1-T04-SEC-12** | Low | **Partially fixed, still Low.** `hide_parameters=True` works: `[SQL parameters hidden due to hide_parameters=True]`, and no marker appears in `str(exc)` or `repr(exc)` for CHECK, NOT NULL or UNIQUE violations. **Residual:** `traceback.format_exception(exc)`, which is what uvicorn and `logging.exception` print, includes the chained `asyncpg` exception with PostgreSQL's `DETAIL`. For a CHECK or NOT NULL violation on `users` that is `Failing row contains (<id>, <username>, x, null, <password_hash>, …)`, so the synthetic `password_hash` marker was present. A UNIQUE violation prints `Key (email)=(<email>) already exists`. `exc.orig.__cause__.detail` and `.as_dict()` carry the same. `migrations/env.py` still has no `hide_parameters`. That is Info only: migrations bind no data, and the downgrade check has no parameters | `sec12-engine.txt`, `sec12-detail.txt` (markers replaced by `<MARKER>` in the printed line) |
| S1-T04-SEC-13 | Info | **Fixed.** Details below | `sec13-downgrade.txt` |
| S1-T04-SEC-14 | Info | **Fixed for look-alikes of the exact action; prefix residual stays Info.** Details below | `db-probes-1.txt` |
| S1-T04-SEC-05, -07, -09, -10, -15 | Info | Unchanged (owners as before) | — |

### SEC-02 in detail: URL allow-list (all attacks via `Settings()` from the environment, then `build_engine` → `dialect.create_connect_args`)

- **Fragments and control characters: all rejected.**
  - The `#` variants were all rejected: `#?user=`, `?ssl=require#&password=`, `#` alone, and the redis `#&password=`.
  - Control characters were rejected: `\n`, `\r` and `\x7f`. ` ` and `\x85` were rejected too (through the allow-list, because the value is not one of the allowed modes).
  - Percent-encoded `%23` and `%0a` are decoded and fail the allow-list.
  - NUL cannot be carried by an environment variable.
- **Forbidden keys: all rejected.** These were `?dsn=postgresql://evil:…@other/x`, `?user=aegis_owner`, `?password=<m>`, `?password=` and `?user=` (blank values are judged on the raw keys), plus `host`, `database`, `options`, `server_settings`, `sslmode`, `direct_tls`, `command_timeout`, `application_name` and `x`.
  - Separator tricks were rejected as well: `&&password=`, `;password=` and `=require`.
  - Every error message was free of the marker.
- **Percent-encoding:** `%75ser=` was rejected. `%73sl=require` and `ssl=%72equire` are **accepted** and reach asyncpg as `ssl='require'`. That is harmless, because the key decodes to exactly `ssl` in both parsers. But the comment in `core/config.py` ("`%73sl` is not `ssl` and is rejected") is wrong (Info, documentation only). Values with decoded padding (`require%20`, `%20require`, `require+`) were rejected.
- **Case and Unicode:** `SSL=`, `REQUIRE`, `Require`, `ſsl` and a Cyrillic `е` in `require` were all rejected. The comparison is exact.
- **SSL allow-list:** `disable`, `allow`, `prefer`, `true` and duplicate keys (`ssl=require&ssl=disable`, and `ssl=require&ssl=require`, which becomes a tuple in `make_url`) were all rejected. Only `require`, `verify-ca` and `verify-full` are accepted.
  - Info: `?ssl` and `?ssl=` are accepted as a no-op (`make_url` drops the blank value, so asyncpg gets no `ssl` and uses its default, `prefer`). The same applies to a URL without a query, which is the pre-existing design for the internal network. An operator could misread `?ssl` as "TLS on".
- **Parser differentials:** the validator now judges **both** parsers' views. Raw `urlsplit` keys must be in the allow-list **and** every `make_url` key and value must be allowed. Disagreements can therefore only cause over-rejection.
  - `aegis_app?ssl=require@h/db?password=<m>` (`make_url` reads the first `?` as part of the username): rejected.
  - `…/db?ssl=require?password=<m>`: rejected.
  - The password is judged by `make_url`, the parser the consumer uses. Userinfo password forms were all rejected: `:<m>@`, `:@`, `x:<m>@h` and `a@b:<m>@h`.
  - Redis (the consumer will be redis-py, which uses `urlparse`): I fuzzed 1,213,615 userinfo strings for "`make_url` sees no password but `urlparse` does, with no query". **0 hits.** The redis query takes nothing (`?db=3`, `?password=`, `?ssl_cert_reqs=none` rejected, and `unix://…?password=` rejected).
- **Info, operator-error only (no ID):**
  - A percent-encoded colon in the username (`aegis_app%3A<m>@h`) is accepted. `make_url` decodes it into the **username** `aegis_app:<m>`, so it would reach the server's auth-failure log as a user name. That is a configuration mistake, not a bypass: the server receives no password from it.
  - There is no scheme allow-list (`postgresql://` and `sqlite+aiosqlite://` pass the validator). Both fail closed at `build_engine` (no driver), but an explicit `drivername == 'postgresql+asyncpg'` check would be cleaner.
  - `build_*_url` still lacks `difference_update_query`. The allow-list makes this moot.

### SEC-11 and SEC-12 timeouts in detail

- **App inserts get the wall clock.** In a transaction 3 s old, `occurred_at − now() = 3.007 s` and `clock_timestamp() − occurred_at = 0.0002 s`.
- **Id order now equals time order.** Session A begins, B inserts 1.2 s later, then A inserts: A has the higher id **and** the later time. The earlier inversion is gone.
- **Other routes:** a 5-row `INSERT … SELECT` got 5 distinct, non-decreasing stamps. `SET timezone` changes only how times are displayed.
- **Timeouts through the real `build_engine`:** `SHOW statement_timeout` → `15s` and `SHOW idle_in_transaction_session_timeout` → `30s`. A connection idle in a transaction for 32 s was **terminated** (the next statement failed: the connection was closed).
- **Not a boundary.** `aegis_app` can `SET idle_in_transaction_session_timeout = 0` and `SET statement_timeout = 0` (both allowed, as HC-3 point 5 already states). A compromised app can also keep a transaction alive with short statements. With `clock_timestamp()` that no longer backdates app rows, so the timeout is only lock and pool hygiene. It does matter for SEC-16.
- Info (no ID): a row is stamped when it is inserted but becomes visible at commit. A future exporter that pages by `occurred_at > last_seen` could miss rows from long transactions. It should page by `id`, or overlap its windows.

### SEC-13, SEC-14 and the new downgrade code in detail

- **SEC-13, check-then-drop race: fixed.**
  - Setup: the app inserted a row without committing, then `alembic downgrade base` ran without the opt-in.
  - After 3 s the downgrade was still waiting. It held `AccessExclusiveLock` on `users` (granted) and waited for it on `audit_log`, all in the same migration transaction.
  - The app then committed. The downgrade **refused** (rc 1): the refusal names the variable, echoes no row value and contains no owner password. `audit_log` was intact (1 row).
  - Info residual (no ID): there is no `lock_timeout`. While the downgrade queues, every new reader of the locked tables blocks. My third-party `SELECT` on `users` (the login path) hit its own 2 s `statement_timeout`. This is operator-only (protocol §6 forbids downgrading under load). `SET LOCAL lock_timeout = '5s'` before the `LOCK` would make it fail fast.
- **TEMPORARY re-grant in `downgrade`: safe.**
  - `datacl` at head: `{aegis_owner=CTc/aegis_owner,aegis_app=c/aegis_owner}`.
  - At base, after a destructive downgrade: `…,=T/aegis_owner`. This is exactly the pre-upgrade state, since `01-roles.sh` revokes CONNECT but not TEMP from PUBLIC.
  - Re-upgrade revokes it again. A **new** app session then gets `42501` on `CREATE TEMP`, and so does a long-lived session opened at base.
  - The grant uses `format('%I', current_database())`, so there is no injection or wrong-database risk. It runs as the database owner, and only on the destructive path (after the refusal check).
  - A session that created a `pg_temp.audit_log` while at base keeps it after the re-upgrade. That only shadows **unqualified** names **in its own session**. The qualified insert and the purge (schema-qualified, `search_path = public, pg_temp`) still hit `public` (verified).
  - Info: if S1-T12 later revokes TEMP in `01-roles.sh` (S1-T12a-SEC-06), this unconditional `GRANT … TO PUBLIC` would make base **wider** than the init state. When that happens, make the downgrade restore the recorded prior ACL or drop the grant.
- **SEC-14, action format CHECK: fixed for look-alikes.** The stored constraint is `CHECK (action ~ '^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$' AND length(action) <= 100)`. The `\.` is a literal dot under `standard_conforming_strings`, and the ORM model's string is identical.
  - **Reserved action (refused by the guard, `42501`):** the exact action, `\n`, `\r\n`, `\t`, leading and trailing space, `Audit.Retention.Purge` and `AUDIT.RETENTION.PURGE`.
  - **Refused by the CHECK (`23514`):**
    - trailing newline: PostgreSQL `$` is end-of-string only, so `auth.login.success\n` is also refused;
    - zero-width space (leading or trailing), NBSP, `\x0b`, `\x0c`;
    - look-alike characters: Cyrillic `а`/`е`, `é`, full-width `ａ`/`．`, Kelvin `K`, `ſ`. `[a-z]` is code-point based, not collation based, under `en_US.utf8`;
    - malformed names: `..`, a leading or trailing `.`, `/`, `-`, `:`, `auth.Login`, a leading digit or `_`, a single segment (`login`), the empty string, and 101 characters (100 is accepted).
  - The owner is bound by the CHECK too.
  - The purge still writes its summary (`audit.retention.purge` matches the pattern).
  - **The CHECK breaks none of the planned names.** Every name in SPRINT_01 S1-T06/T07/T08 and SECURITY SR-17 was stored: `auth.login.success`, `auth.login.failure`, `auth.login.throttled`, `auth.login.repeated_failures`, `auth.logout`, `auth.password.change`, `user.create`, `user.update`, `user.role_change`, `user.role.change`, `user.deactivate`, `user.throttle_reset`, `session.refresh`, `incident.transition`.
  - Constraint for later sprints: names must stay lower-case ASCII, dotted, with underscores, so no hyphen or camelCase.
  - **Residual (Info, stays under SEC-14):** prefix look-alikes are accepted together with `actor_label='aegis_purge_audit_before'`, `target_type='audit_log'` and a `deleted_count` detail: `audit.retention.purge_summary`, `audit.retention.purged`, `audit.retention.purge.v2`, `audit.retention.run`, `audit.retention_purge`. The suggestion stands: the guard refuses the `audit.retention.` prefix and that `actor_label` for non-owners (S1-T08 or `0001`).
  - The CHECK error's `DETAIL` contains the failing row. That is covered by the SEC-12 residual.
- **`ck_users_email_not_empty` (`!~ '^\s*$'`):** `''`, space, tab, newline, EM SPACE and IDEOGRAPHIC SPACE are refused. **NBSP (`\xa0`), ZWSP and BOM are accepted.** That is Info: format validation belongs in the app (S1-T06/T07), so it is not a finding. The comment "`\s` covers space, tab, newline..." is accurate.

### New findings in `8f4221f`

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T04-SEC-16 | Low | `0001_platform` `aegis_purge_audit_before`: the summary `INSERT` relies on the `occurred_at` default `now()` and runs as the owner, so the insert guard returns early and does not override it | SR-17, T-21 (residual of SEC-11 on the owner path) | The purge is `SECURITY DEFINER` but runs **in the caller's transaction**, so `now()` is the start of the *app's* transaction. Verified (`sec11-probes.txt`): the app opened a transaction, waited 3 s and called the purge. The summary row had `occurred_at − now() = 0` and `clock_timestamp() − occurred_at = 3.015 s`. The app can keep a transaction open without limit (`SET idle_in_transaction_session_timeout = 0` is allowed, or it can keep issuing short statements). So a compromised app can make **the one trusted purge record** show a time hours or days earlier than the real deletion, for example before an incident window. `deleted_count` and `cutoff` stay correct. The 90-day floor also uses the stale `now()`, which is *stricter*, not looser. The inversion against id order is detectable, but only if someone checks | In the purge `INSERT`, add `occurred_at` with `pg_catalog.clock_timestamp()`. Keep `now()` (or `LEAST(now(), clock_timestamp())`) for the floor. Optionally, refuse when `clock_timestamp() - now() > interval '1 minute'`. Integration test: purge called in a transaction ≥ 2 s old writes a summary within 1 s of `clock_timestamp()`. Do it before the first persistent apply of `0001` (afterwards it needs a new migration) |

The SEC-12 residual (PostgreSQL `DETAIL` in chained tracebacks) stays under SEC-12. The fix belongs with S1-T03-SEC-01 (uvicorn re-raise) and the S1-T08/T09 error handling:
- a `DBAPIError` is logged as type + `sqlstate` + constraint name only, never with its chain or `detail`;
- a TC-SEC-20 extension checks that a `users` CHECK violation carrying a `password_hash` marker leaves no trace on stdout or stderr under real uvicorn.

The database cannot suppress the row detail while `aegis_app` has `SELECT` on `password_hash`, and it needs that `SELECT` for login.

### Scanner results at `8f4221f`

| Scanner | Command | Exit | Result | Raw artefact (scratchpad `…/scratchpad/sec8f/ev/`, SHA-256 prefix…suffix) |
|---|---|---|---|---|
| Bandit 1.9.4 (src) | `bandit -c pyproject.toml -r src` | 0 | No issues identified; 1,218 LOC; 0 `#nosec` | `bandit.txt` `51326994…f4736e80` |
| Bandit 1.9.4 (tests) | `bandit -q -s B101 -r tests` | 1 | Test-only and expected: B105/B106 on synthetic literals, B404/B603/B607 on fixed-argv `subprocess`. That includes the new `test_makefile_cycle_signals.py`, where `make` is found on PATH (partial path, B607). B608 is the unchanged constant-`where` `_count` | `bandit-tests.txt` `ce27148c…2ca86eab` |
| pip-audit 2.10.1 (env) | `uv pip freeze` → `pip-audit -r … --no-deps --disable-pip` | 0 | No known vulnerabilities (the only skip is the local editable project) | `pip-audit-env.txt` `3c4de62b…aee6f588`; `req-env.txt` `d619668d…25a03fb5` |
| pip-audit 2.10.1 (lock) | `uv export --frozen --no-emit-project --no-hashes` → same | 0 | No known vulnerabilities | `pip-audit-lock.txt` `79d30422…3ca07e1e`; `req-lock.txt` `5067464a…fdd4cb87` |
| Gitleaks v8.30.1 (tree) | `dir /repo --redact` on a clean `git archive 8f4221f` (`--network none`, ro) | 0 | no leaks found | `gitleaks-dir.txt` `34e9700f…ce3d895d` |
| Gitleaks v8.30.1 (range) | `git /repo --log-opts=3f85acc..8f4221f` and `main..8f4221f` (9 commits), `.git` ro, no config mount | 0 / 0 | no leaks found | `gitleaks-range.txt` `dcf88016…9e08f44e`; `gitleaks-range-main.txt` `78dd04f9…129c64bc` |
| Gitleaks v8.30.1 (uncommitted `qa/` + `docs/`) | `dir` on the working tree's `qa/` and `docs/` (ro) | 1 | **1 finding, a false positive in QA's untracked file**: `generic-api-key` on `qa/api/db_s1t04/test_qa_insert_guard.py:184`. It is a synthetic marker string assigned to a variable whose name contains `secret` (literal not reproduced here, so this note does not trip the same rule; see the raw artefact). Not a secret, but `make scan` and CI will fail if it is committed as is. The QA owner should rename the variable or use a non-key-shaped marker. I do not grant or write allow-list entries | `gitleaks-worktree-qa-docs.txt` `7693abc2…69a34441` |
| Unit suite (export) | `pytest tests/unit -q --no-cov` | 0 | 360 passed (includes the new signal-teardown test) | `unit.txt` `39ba4f67…bf297468` |
| Migration cycle (own DB) | `make test-db-migrate-cycle` (copy, project `aegis-sec-t04`) | 0 | **58 passed**, `test-db-migrate-cycle: OK`, teardown ran | `migrate-cycle.txt` `72a70d30…a142d0d7` |
| Semgrep, Trivy, pnpm audit | — | — | **Not run**: they arrive with S1-T13; pnpm does not apply | — |

Probe artefacts:
- `sec02-url.txt` `a417f3a0…48cbdacd`
- `sec02-redis-fuzz.txt` `76478bff…613fda83`
- `db-probes-1.txt` `a64216b5…6758a97a` (schema, SEC-14, email)
- `sec11-probes.txt` `445740d8…ad676825`
- `sec12-engine.txt` `a2651fbe…961c87ac`
- `sec12-detail.txt` `722ed2da…14875bb5`
- `sec13-downgrade.txt` `339987f4…9e28310d`

Scripts are in `…/scratchpad/sec8f/attack/`. No artefact contains a password or a real value. The artefacts live in the session scratchpad only, so the retention gap noted in earlier rounds applies.

### Threat-model proposals (update; not applied)

1. **T-21:** drop the "transaction-start time" residual for app rows (fixed). Add SEC-16: "a `SECURITY DEFINER` writer inherits the caller's transaction time; trusted rows written by owner functions must stamp `clock_timestamp()` explicitly".
2. **SR-18 / T-25:** extend proposal 3 of `3f85acc`. `hide_parameters` is not enough, because the server's `DETAIL` (failing row, duplicate key) travels in the exception chain. So "database exceptions are logged by type, SQLSTATE and constraint name only".
3. **SR-17 (naming):** record the action-name grammar `^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$`, at most 100 characters, as a constraint on every later task that adds an audit action.

### Verdict (S1-T04 at `8f4221f`)

| Task | Verdict | Open ≥ High | Open Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T04** | **No blocking findings** | **0** | **0** | Low: **SEC-12** (partial: PostgreSQL `DETAIL` in chained tracebacks, due with S1-T03-SEC-01 at the merge of S1-T06) and **SEC-16 (new**: purge summary stamped with the caller's transaction start). Info: SEC-05, -07, -09, -10, -14 (prefix residual), -15, plus the notes above (`%73sl` comment, `?ssl` no-op, no scheme check, no `lock_timeout`, conditional TEMP re-grant, NBSP/ZWSP emails, `env.py` without `hide_parameters`). Fixed: SEC-01, -02, -03, -04, -08, -11, -13, and SEC-06 (TEMP part) |

**Nothing blocks the merge of S1-T04 from the security side.** I recommend SEC-16 (a one-column change to the purge `INSERT` plus a test) in `0001_platform` **before its first apply to the persistent DB**, while it is still free. The SEC-12 residual is a logging-path fix and stays tied to S1-T03-SEC-01. Two items are outside my role:
- the `core/config.py` bounds acknowledgement, for the orchestrator or maintainer;
- the Gitleaks false positive in QA's untracked file, for the QA owner.

This review approves nothing. HC-3 and the merge stay with the maintainer, and the QA note is separate.

## Re-verification at `79f8e1f`: S1-T04 (fix cycle 3: S1-T04-SEC-16, `?ssl` no-op, cycle teardown)

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | `79f8e1f`. Fix diff reviewed: `git diff 8f4221f 79f8e1f` (5 files, +110/−7; commits `682d6bf`, `79f8e1f`) |
| Date (UTC) | 2026-11-24T01:00Z to 2026-11-24T01:30Z |
| Environment | PostgreSQL 16 (disposable, tmpfs), Python 3.12, venv from `uv sync --frozen --offline` in the export, SQLAlchemy 2.1.9, asyncpg 0.32.0, pydantic 2.14; Bandit 1.9.4; pip-audit 2.10.1 (`uvx`); Gitleaks v8.30.1 (Makefile digest, `--network none`) |
| Method | Clean `git archive 79f8e1f` export in my scratchpad (`…/scratchpad/sec79/repo`). The **only** change: `aegissoc-test` → `aegis-sec-79f` in `Makefile` and `compose.test.yaml`. Own `XDG_RUNTIME_DIR` (`…/sec79/xdg`, 0700), so my own lock and throwaway secrets. QA's stack (project `aegissoc-qa6`, 172.19.0.0/16) ran throughout; I never touched it. My probe script refuses any host outside 172.18.0.0/16 (my container IP was 172.18.0.3). Every signal test sent signals only to the process group of a `setsid` run I started. Each leftover stack of mine was removed with `make test-db-down` in my copy; at the end no `aegis-sec-79f` container, volume or network exists and the secrets dir is gone. No `rm -r`. No password printed: markers are synthetic and leak checks are boolean |
| Requirements / threats | SR-16, SR-17, SR-18; DATABASE_DESIGN §2.1, §6; protocol §6; AC-PLAT-08 / T-21, T-25 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, 0 Medium). SEC-16 is **fixed**. The `?ssl` no-op is **fixed**. SEC-12 residual is **unchanged** (not touched by this diff). **New: S1-T04-SEC-17 (Low)**, the cycle teardown is still not signal-robust. It is pre-existing (reproduced identically at `8f4221f`), and the `79f8e1f` trap change does not close it.

### File-bounds check and dependencies

The diff touches `Makefile` (one line, the `test-db-migrate-cycle` EXIT trap), `core/config.py` (`_check_url`), `0001_platform.py` (the purge `INSERT` only) and two test files. `pyproject.toml` and `uv.lock` are unchanged, so there is **no dependency change**. `pg_get_functiondef` on my DB confirms that the floor, the null check, the batch loop and the function header did not change. Only the summary `INSERT` changed.

### Status of each finding

| ID | Was | Status at `79f8e1f` | Evidence |
|---|---|---|---|
| **S1-T04-SEC-16** | Low | **Fixed.** Details below | `sec16-probes.txt` |
| S1-T04-SEC-02 (Info notes) | Fixed, Info notes | **`?ssl` / `?ssl=` no-op: fixed.** **`%73sl` comment: corrected** (it now says the key is accepted). Still open, Info only: no driver-scheme allow-list | `validator.txt`, `validator-echo.txt` |
| S1-T04-SEC-12 | Low (partial) | **Unchanged, still Low.** `core/db.py` and the logging path are not in this diff. The residual (PostgreSQL `DETAIL` in chained tracebacks) stays tied to S1-T03-SEC-01 | — |
| S1-T04-SEC-04 (cycle fail-closed) | Fixed | The fail-closed behaviour still holds: the full cycle passes, 65 tests. **But see the new SEC-17** about teardown under signals | `migrate-cycle.txt` |
| S1-T04-SEC-05, -07, -09, -10, -13 (Info), -14 (prefix residual), -15 | Info | Unchanged | — |

### SEC-16 in detail: purge summary timestamp (my DB, at head)

- **Function metadata:**
  - `prosecdef = true`;
  - `proconfig = {search_path=public, pg_temp}` (the pin is unchanged);
  - owner `aegis_owner`;
  - ACL `{aegis_owner=X, aegis_app=X}` (no PUBLIC).
  - `pg_catalog.clock_timestamp()` is schema-qualified, so `public` or `pg_temp` cannot shadow it. The app cannot create a function in `public` (`42501`) or a temp object (`42501`).
- **Long or held transactions, app and owner.** "Δnow" is `occurred_at − now()`; "lag" is `clock_timestamp() − occurred_at`.

  | Caller | Transaction held | Δnow | Lag | `invoked_by` |
  |---|---|---|---|---|
  | `aegis_app` | 0 s | 0.005 s | 0.0017 s | `aegis_app` |
  | `aegis_app` | 3 s | 3.004 s | 0.0004 s | `aegis_app` |
  | `aegis_owner` | 0 s | 0.003 s | 0.0014 s | `aegis_owner` |
  | `aegis_owner` | 3 s | 3.004 s | 0.0003 s | `aegis_owner` |

  So the summary row is stamped with the wall clock at purge time, not with the caller's transaction start. At `8f4221f` the same probe was 3.015 s behind.
- **Multiple purges and interleaving.**
  - Two purges in one transaction, 1 s apart: distinct stamps, 1.002 s apart, and the later id has the later time.
  - A second app session inserted a row while my transaction was 2 s old, then I called the purge. The purge row has the highest id **and** the latest time, so id order equals time order.
- **Batches.** I seeded 12,001 rows 200 days old (owner insert) plus 3 rows 10 days old, then called the purge from a 2 s-old app transaction.
  - It returned 12,001, which spans 3 batches of 5,000.
  - What remains: exactly 1 summary row (`deleted_count = 12001`) and the 3 recent rows.
  - The summary's age after commit was 0.006 s. A transaction-start stamp would have been 2 s or more.
- **Purge floor: no regression.**
  - Refused with `22023`: an 89-day cutoff, 90 days minus 1 s, `infinity`, an owner 89-day cutoff, and an 89-day cutoff after `SET timezone`.
  - Accepted: exactly 90 days.
  - NULL is refused with `22004`.
  - In a 2 s-old transaction, `clock_timestamp() − 90 days` is **refused**. The floor still uses the transaction-start `now()`, which is the stricter direction. That is correct.
- **Reserved action and tampering: no regression.**
  - The app's `audit.retention.purge`, ` audit.retention.purge` and `AUDIT.RETENTION.PURGE` are refused (`42501`).
  - An app-supplied `occurred_at = 2000-01-01` is overridden (the stored year is 2026).
  - App `UPDATE` and `DELETE` of the summary row are refused (`42501`).
  - `SET search_path = pg_temp, public` before the purge changes nothing (the summary is fresh: 0.002 s).
- **Residual (Info, no ID).** The row is stamped at the end of the delete loop but becomes visible only at commit. A caller can delay that commit, and the deletions become visible at the same moment. This is inherent and harmless: the record never claims an earlier time than the real deletion. As before, an exporter should page by `id`.
- The new integration test `test_purge_summary_row_is_not_backdated_by_a_long_transaction` (2 s hold, `lag < 1.5`) would fail against the `8f4221f` function. The threshold is not flaky, because the lag is measured after commit from a separate connection.
- **Timing note:** the fix landed in `0001_platform` before any persistent apply. As recommended, no new migration is needed.

### Validator in detail (`_check_url` at `79f8e1f`)

**The change.** Every raw `parse_qsl(urlsplit(v).query, keep_blank_values=True)` pair must now have an allowed key **and** an allowed value. The `make_url` check is unchanged.

**`database_url` cases**

- **Blank or valueless keys: all rejected.**
  - `?ssl`, `?ssl=`, `?ssl=&ssl=require`, `?ssl=require&ssl=`;
  - `?ssl=require&=` (an empty key), `?=require`, `?ssl==require`, `?ssl=require=`.
- **Encoded forms.**
  - Accepted, and asyncpg receives exactly the allowed mode: `%73sl=require`, `ssl=%72equire`, `%73%73l=require` and `ss%6C=verify-full`. Both parsers decode these identically, and the updated comment now says so.
  - Rejected: `ssl%3Drequire`, `ssl%3D=require`, `ssl=require%26password%3D<M>`, `ssl=require%00`, `%20` padding, and `+` padding (`+` decodes to a space in both parsers).
- **Duplicate keys and other separators: rejected.** `ssl=require&ssl=disable`, `ssl=require&ssl=require` and `ssl=require;ssl=disable` (Python 3.12 splits on `&` only, so the value fails).
- **Case and modes: rejected.** `SSL=require` is rejected, and so are `disable`, `prefer`, `allow`, `true` and `0`. Accepted: `require`, `verify-ca`, `verify-full`.
- **Accepted as harmless.** Empty segments (`?ssl=require&`, `?&ssl=require`, `?ssl=require&&`) are accepted, and asyncpg gets `ssl='require'`. With no `ssl` at all, only `?`, `?&` and `?&&` pass. That is the same as a URL without a query (the internal-network default).

**Parser differentials**

- `make_url` and `urlsplit` disagree about `?` in userinfo and in the path. Each such URL is now judged by both parsers, so a disagreement can only make the validator reject more:
  - `aegis_app?ssl=require@h/db` is rejected: `urlsplit` sees the value `require@h/db`, which is not allowed. At `8f4221f` this URL was rejected only through `make_url`.
  - Also rejected: `aegis_app?ssl@h/db?ssl=require`, `…/db?ssl=require@x`, `…/d?b`, `…/db?ssl=re?quire` and `?ssl=require?password=<M>`.
- `?ssl=require&host=evil` is rejected.
- **Fuzz.** I tried 252,719 query strings: every combination of up to 3 tokens from 23 tokens, plus 240,000 random draws (120,000 each of 4 and 5 tokens). The tokens include `%73`, `%3D`, `%26`, `+`, `%20`, `%00`, `?`, `#`, `;` and `S`.
  - 39 were accepted.
  - **0 bad.** Every accepted string either yields asyncpg `ssl` in the allow-list with no other connect argument, or is a pure-separator no-op.

**`redis_url` cases**

- Rejected: `?ssl`, `?ssl=require`, `?=`, `?db=3`, `?password=<M>` and `redis://:<M>@…`.
- Accepted as harmless no-ops: `?` and `?&` (redis-py's `parse_qsl` sees nothing).

**No value echo**

- All rejection messages are fixed text: "query string is restricted to an allow-list (allowed keys: ssl)" or "must not contain a password". No marker appears in `str(e)` or `repr(e)` of the `ValidationError`, or in `e.errors(include_input=False)` / `e.json(include_input=False)`.
- `e.errors()` **with** the default `include_input=True` does contain the submitted URL. That is unchanged from `8f4221f` (verified there too), and the `Settings` docstring already requires `include_input=False`. It is Info and already covered by SR-18 / SEC-12 proposal 2.

**Info, no ID (not changed by this diff)**

- `postgresql+asyncpg://aegis_app@h,evil/db?ssl=require` is accepted, and asyncpg receives `host='h,evil'` (multi-host). Host selection is the operator's configuration by design, so this is not a bypass of the query allow-list.
- When the URL carries no `ssl`, asyncpg falls back to the process environment: `PGSSLMODE`, `PGSSLROOTCERT`, `PGPASSWORD`, `PGPASSFILE`/`~/.pgpass` and `PGSERVICEFILE` (`asyncpg/connect_utils.py`, lines 601–705). With the password-file design, `PGPASSWORD`/`.pgpass` matters only when no `*_PASSWORD_FILE` is set (the `ci` env). Proposal for S1-T12 `check-compose`: no service sets `PG*` variables.
- There is still no driver-scheme allow-list (unchanged; it fails closed at `build_engine`).

### Makefile trap change in detail

**The change.** At the start of the EXIT handler the shell runs `trap "" INT TERM HUP`. It then runs `$(MAKE) -C "$(CURDIR)" test-db-down`, and `rc` is preserved.

- **Injection.** The handler body is make-expanded `$(MAKE)` and `$(CURDIR)` inside a single-quoted trap string. The new `trap "" …` uses double quotes inside the single quotes, which is correct and adds no expansion. Pre-existing Info, operator-only: a checkout path containing `'` would break the quoting. A space and `Á` (this repo) work.
- **Lock.** Unchanged. `test-db-up`, `test-db-env` and `test-db-down` each take `flock -n` separately.
- **Normal and single-signal runs.**
  - The full cycle passes (65 passed, `test-db-migrate-cycle: OK`) and tears down.
  - A single SIGINT to the run's process group right after the containers became healthy: teardown ran, exit 2, and no container, volume, network or secrets dir was left.
- **The new SEC-17 (below) reproduces at `79f8e1f`.**
  - A **single** SIGHUP, or a **single** SIGTERM, delivered while `test-db-env` runs left the stack **up**. The containers stayed `healthy` with their throwaway secrets dir in place.
  - **One** extra SIGINT during teardown (`Stopping` printed) also left it up: compose reported `Error while Stopping`, and the teardown `make` failed with `Erro 130`.
  - A burst of INT, TERM and HUP made compose report `got 3 SIGTERM/SIGINTs, forcefully exiting`.
  - The single-TERM case is **identical at `8f4221f`** (`sig-8f-TERM.summary` has the same hash as `sig-single-TERM.summary`), so this is pre-existing and not a regression.

### New findings in `79f8e1f`

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T04-SEC-17 | Low | `Makefile` `test-db-migrate-cycle` EXIT handler and `TEST_GUARD` (`flock -n`) | Protocol §6 ("always torn down"), SR-24 hygiene; T-21 n/a | The teardown can still leave the disposable stack running, in two reproduced ways. **(a) Lock self-collision.** A single INT, TERM or HUP to the foreground process group while `test-db-up` or `test-db-env` runs kills the sub-make, but its `docker` child, which inherited lock fd 9, is still exiting. The EXIT handler's `test-db-down` then hits `flock -n`, prints "another make test-db-* run is in progress (lock held)", exits 1 and removes nothing. Reproduced with one HUP and with one TERM at `79f8e1f`, and identically at `8f4221f`. **(b) Compose is not shielded.** `trap ""` makes the shell and the child `make` ignore the signals, but `docker compose` is a Go program, and Go's `signal.Notify` re-enables ignored INT and TERM. So one more Ctrl-C during teardown (the terminal sends it to the whole foreground group) cancels `compose down`, and the stack stays up. That is exactly the "repeat signals" case the commit message says it hardens. **Impact:** containers stay up on a tmpfs volume with throwaway credentials in the user's 0700 runtime dir, with no published port. The next `test-db-up` removes them, and nothing persistent is exposed. So it is Low, not blocking | In the EXIT handler: (1) take the lock **blocking with a timeout** for the teardown (`flock -w 60`, for example through an internal variable that `TEST_GUARD` honours), or hold one lock for the whole cycle and let the sub-targets skip relocking; (2) run the teardown outside the terminal's process group so terminal signals cannot reach compose (`setsid -w $(MAKE) … test-db-down`, util-linux, already a de-facto dependency via `flock`); (3) retry `test-db-down` once on failure, and if it still fails print a clear "stack may still be running: run make test-db-down" on stderr. Test: a scripted run that sends one TERM during `test-db-env` and one INT during `Stopping` asserts that no `aegissoc-test` container, volume or network remains. Owner: implementer, S1-T04 follow-up or S1-T12 (the Makefile is in S1-T12 bounds too) |

QA notes (Info, outside my write scope; for the QA owner):
- Bandit on the untracked `qa/api/db_s1t04/` flags `qa/api/db_s1t04/test_qa_url_validator.py:259`. It writes a fixed-name file `qa-default-pw` under `$TMPDIR` or `/tmp` (B108, `noqa`'d). In a shared `/tmp`, a pre-planted symlink could redirect the write. Prefer `tmp_path`.
- `pickle` (B403) is only `dumps` of a repr, so it is harmless.
- The Gitleaks false positive from the last round in `test_qa_insert_guard.py` is **gone**: QA renamed it. But my own `8f4221f` section quoted that literal and now tripped the same rule (`docs/security/reviews/sprint-01.md:1209`). I reworded my sentence so the literal is not reproduced. The re-scan of `qa/` + `docs/` is clean.

### Scanner results at `79f8e1f`

| Scanner | Command | Exit | Result | Raw artefact (scratchpad `…/scratchpad/sec79/ev/`, SHA-256 prefix…suffix) |
|---|---|---|---|---|
| Bandit 1.9.4 (src) | `bandit -c pyproject.toml -r src` | 0 | No issues identified; 1,223 LOC; 0 `#nosec` | `bandit.txt` `3fa9a2e0…dfdf359d` |
| Bandit 1.9.4 (tests) | `bandit -q -s B101 -r tests` | 1 | Test-only and expected: B105/B106 on synthetic literals, B404/B603/B607 on fixed-argv `subprocess`, B608 constant `_count`. Same set as `8f4221f` | `bandit-tests.txt` `a945264e…fa238cf7` |
| Bandit 1.9.4 (untracked `qa/api/db_s1t04/`) | `bandit -q -s B101 -r qa/api/db_s1t04` (working tree) | 1 | Test-only: B404/B603/B607 subprocess, B105/B106 synthetic, B311 `random` in a fuzz, B112, B403 (`pickle.dumps` only), B108 ×2 (one is a DB-side `COPY … TO '/tmp/…'` expected to fail; one is the fixed `/tmp` name noted above) | `bandit-qa.txt` `9a271c9c…b6eb4d74` |
| pip-audit 2.10.1 (env) | `uv pip freeze` → `pip-audit -r … --no-deps --disable-pip` | 0 | No known vulnerabilities | `pip-audit-env.txt` `79d30422…3ca07e1e`; `req-env.txt` `b3edea53…6060037a` |
| pip-audit 2.10.1 (lock) | `uv export --frozen --no-emit-project --no-hashes` → same | 0 | No known vulnerabilities | `pip-audit-lock.txt` `79d30422…3ca07e1e`; `req-lock.txt` `5067464a…fdd4cb87` (same as `8f4221f`) |
| Gitleaks v8.30.1 (tree) | `dir /repo --redact` on a clean `git archive 79f8e1f` | 0 | no leaks found | `gitleaks-dir.txt` `cb42951c…0997c422` |
| Gitleaks v8.30.1 (range) | `git /repo --log-opts=8f4221f..79f8e1f` and `main..79f8e1f`, ro | 0 / 0 | no leaks found | `gitleaks-range-8f4221f.txt` `da73315c…1a217ba5`; `gitleaks-range-main.txt` `86653c7a…013e2715` |
| Gitleaks v8.30.1 (working tree `qa/` + `docs/`, including all untracked QA evidence) | `dir` on `qa/` and `docs/` (ro) | 1, then 0 | First run: 1 `generic-api-key` hit in **my own** previous note (line 1209, quoting QA's old literal); none in `qa/`. After my rewording: **no leaks found** | `gitleaks-worktree-qa-docs.txt` `8a1dbf57…bdcea2c7`; `gitleaks-worktree-qa-docs-after.txt` `8ca1b3a6…f7330606` |
| Unit suite (export) | `pytest tests/unit -q --no-cov` | 0 | 363 passed | `unit.txt` `67306863…6cfe2309` |
| Migration cycle (own DB) | `make test-db-migrate-cycle` (copy, project `aegis-sec-79f`) | 0 | **65 passed**, `test-db-migrate-cycle: OK`, teardown ran | `migrate-cycle.txt` `6dbda568…9302552f` |
| Semgrep, Trivy, pnpm audit | — | — | **Not run**: they arrive with S1-T13; pnpm does not apply | — |

Probe artefacts:
- `sec16-probes.txt` `34aa3ba4…1d77ae51`
- `validator.txt` `449d961b…26b87a9a`
- `validator-echo.txt` `41b7a43f…b382a9ef`
- signal runs:
  - `sigstorm-pytest.log` `9cc965b2…a8aa0d4f` and `.summary` `5234ec09…9b51b926`
  - `sig-int1.log` `a13de708…6dd1b4c8` and `.summary` `935c56aa…dc463997`
  - `sig-single-INT.summary` `e45a4fc9…81c14866`
  - `sig-single-HUP.log` `3d916d85…2be0cd62` and `.summary` `5d7476ac…44a3cc1e`
  - `sig-single-TERM.summary` and `sig-8f-TERM.summary`, both `a92497a1…a1fe8932`

Scripts are in `…/scratchpad/sec79/attack/` (`sec16.py`, `validator.py`, `echo.py`, `sigstorm.sh`, `sig2.sh`). No artefact contains a password. The artefacts live in the session scratchpad only, so the retention gap from earlier rounds applies.

### Threat-model proposals (update; not applied)

1. **T-21:** the SEC-16 note proposed at `8f4221f` can now read as a satisfied control: "trusted rows written by owner functions stamp `clock_timestamp()` explicitly (done for `aegis_purge_audit_before`)".
2. **Protocol §6 / DEVSECOPS:** "always torn down" should be stated as best effort under SIGKILL and repeated terminal signals until SEC-17 is fixed, with the manual `make test-db-down` as the documented recovery.
3. **S1-T12 `check-compose`:** no service environment sets `PG*` (asyncpg environment fallbacks) or `AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE` (the latter is an existing proposal).

### Verdict (S1-T04 at `79f8e1f`)

| Task | Verdict | Open ≥ High | Open Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T04** | **No blocking findings** | **0** | **0** | Low: **SEC-12** (partial, unchanged: PostgreSQL `DETAIL` in chained tracebacks, due with S1-T03-SEC-01 at the merge of S1-T06) and **SEC-17 (new**, pre-existing: cycle teardown not signal-robust). Info: SEC-05, -07, -09, -10, -14 (prefix residual), -15, plus the notes above (no scheme check, `PG*` environment fallbacks, multi-host string, `errors()` with input, no `lock_timeout`, conditional TEMP re-grant, NBSP/ZWSP emails). Fixed: SEC-01, -02 (incl. the `?ssl` no-op), -03, -04, -08, -11, -13, **-16**, and SEC-06 (TEMP part) |

**Nothing blocks the merge of S1-T04 from the security side.** SEC-16 is fixed in `0001_platform` before any persistent apply, and the validator change is strictly tighter with no regressions. SEC-17 is a test-harness hygiene defect with no persistent exposure. I recommend fixing it in the next Makefile touch (S1-T04 follow-up or S1-T12), but it need not hold the merge. The `core/config.py` bounds acknowledgement from earlier rounds is still with the orchestrator or maintainer. This review approves nothing. HC-3 and the merge stay with the maintainer, and the QA note is separate.

## Re-verification at `0505c07`: S1-T04 (fix for S1-T04-SEC-17, cycle teardown)

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | `0505c07`. Fix diff reviewed: `git diff 79f8e1f 0505c07` (1 commit, 1 file: `Makefile`, +4/−2) |
| Date (UTC) | 2026-11-24T01:50Z to 2026-11-24T02:35Z |
| Environment | GNU Make 4.3, dash `/bin/sh`, util-linux 2.37.2 (`flock`, `setsid`), Docker Compose 2.40.3, PostgreSQL 16 (disposable, tmpfs), Python 3.12, venv from `uv sync --frozen --offline` in the export; Bandit 1.9.4; Gitleaks v8.30.1 (Makefile digest, `--network none`) |
| Method | Clean `git archive 0505c07` export in my scratchpad (`…/scratchpad/sec05/repo`). The **only** change: `aegissoc-test` → `aegis-sec-05` in `Makefile` and `compose.test.yaml` (project, secrets dir name, lock name, two comments). Own `XDG_RUNTIME_DIR` (`…/sec05/xdg`, 0700), so my own lock and throwaway secrets. The control runs used my `79f8e1f` copy from the last round (project `aegis-sec-79f`, own XDG). Signals went only to the process group of a run I started in its own session (with INT and QUIT reset to default, see the harness note), or to a pty I created. I never touched QA's stack or processes. Each leftover of mine was removed with `make test-db-down` in my copy. At the end no `aegis-sec-05` or `aegis-sec-79f` container, volume or network exists and both secrets dirs are gone. No `rm -r`. No password printed |
| Requirements / threats | Protocol §6 ("always torn down"); AC-PLAT-08; SR-24 hygiene; S1-T04-SEC-17 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, 0 Medium). **S1-T04-SEC-17 is fixed**: both reproduced causes are closed, and the exact scenario that reproduced the bug at `79f8e1f` (same harness, re-run as a control) is clean at `0505c07`. **New: S1-T04-SEC-18 (Low)**, a side effect of the new teardown wait: a second cycle that fails fast on the lock now waits and then tears down the **first** run's stack. At `79f8e1f` it did not.

### File-bounds check and dependencies

`git diff --name-only 79f8e1f 0505c07` lists only `Makefile`. Inside it, exactly two places changed: the `flock` line in `TEST_GUARD` (`-n` → `-w "$${AEGIS_TEST_LOCK_WAIT:-0}"`) and the `test-db-migrate-cycle` EXIT handler (`down()` helper with `AEGIS_TEST_LOCK_WAIT=20 setsid -w`, one retry, final hint). No source, test, compose, CI, scanner or dependency change. The working-tree `Makefile` equals the commit.

### Signal attacks on the real recipe (my copy, `0505c07`)

Harness note: a `bash … &` job inherits `SIG_IGN` for INT and QUIT, and a non-interactive shell cannot re-trap a signal that was ignored on entry. My first matrix therefore did not exercise INT (it ran with INT ignored, raw output kept as `matrix-v1-INTignored.txt`). It was also triggered too early, because `pgrep -f test-db-env` matches the recipe shell's own argv. The results below are from the corrected harness (`sig3.sh`): the run is started through a launcher that resets INT/QUIT to default (run `SigIgn` = `0x1001000`, which is PIPE and XFSZ only). Phases are detected by the sub-make's exact argv (`make … -s test-db-env`, `uv run pytest`).

| # | Phase hit | Signals to the run's process group | Exit | Left (containers / volumes / networks / secrets dir) |
|---|---|---|---|---|
| 1–3 | `test-db-up` (secrets written, before compose) | one INT / one TERM / one HUP | 130 / 143 / 129 | 0 / 0 / 0 / no (each) |
| 4–5 | `test-db-up` during `compose up --wait` | one INT / one HUP | 130 / 129 | 0 / 0 / 0 / no |
| 6–8 | `test-db-env` (the SEC-17 (a) case) | one INT / one TERM / one HUP | 130 / 143 / 129 | 0 / 0 / 0 / no |
| 9–11 | `pytest` (3 s in) **plus 3 more of the same signal during teardown** | INT+3 INT / TERM+3 TERM / HUP+3 HUP | 130 / 143 / 129 | 0 / 0 / 0 / no |
| 12 | `test-db-env` TERM, then 3 INT during `Stopping` (the test proposed in SEC-17) | TERM + 3 INT | 130 | 0 / 0 / 0 / no |
| 13 | `test-db-env` burst INT, TERM, HUP, then 5 INT during teardown | 3 + 5 | 130 | 0 / 0 / 0 / no |
| 14–15 | Natural teardown after a passing run (`OK` printed) | 3 INT / 5 TERM during `Stopping` | 130 / 143 | 0 / 0 / 0 / no; the 65 tests had passed |
| 16–24 | `test-db-env`, repeated 3× each with TERM, HUP and INT, then 3 INT during teardown | 9 runs | non-zero | **9/9 clean** |

- **Control at `79f8e1f`, same harness** (`ctl79.txt`): `test-db-env` + one TERM → **stack left** (2 containers, 2 volumes, 1 network, secrets dir), with "lock held" from the EXIT handler. The SEC-17 test (TERM, then 3 INT during teardown) → **stack left**, same message. At `0505c07` the same cases are clean. So the harness reproduces the old defect, and the fix closes it.
- **Cause (a), lock self-collision: closed.** The EXIT handler's `test-db-down` now waits up to 20 s for the interrupted sub-make's `docker` child to release fd 9. No run printed "lock held" or "teardown failed".
- **Cause (b), compose not shielded: closed.** The teardown `make` runs in its own session. Signals to the run's group (rows 9–15, up to 5 extra signals) never reached `compose down`. No "Error while Stopping" and no "forcefully exiting". The exit status still reflects the interruption (130/143/129) even when the tests had passed, so the run fails closed.
- **Real terminal hang-up** (`ptyclose.py`, the run on a fresh pty, then the master is closed) at `compose up --wait`, at `test-db-env`, during `pytest` and during `Stopping`: **4/4 clean**. The trace (`pty-mon-trace.txt`) shows that only the session leader (`make`) gets the HUP. The cycle runs on until a write to the dead tty fails under `set -e`, then the EXIT handler tears down. That is slower (about 27 s) but complete. An interactive shell that forwards SIGHUP to its jobs is the group-signal case in the table.
- **SIGKILL to the run's group during `Stopping`** (`e4b.txt`): the run dies with 137. The teardown `make` (sid = its own pid, ppid becomes 1) survives and finishes. Nothing is left. This orphaning is intended and bounded. SIGKILL **before** the handler runs still leaves the stack; that is inherent.

### Lock behaviour and `AEGIS_TEST_LOCK_WAIT`

- **Default stays fail-fast** (`extra.txt` E1): with a foreign holder on the lock, `make test-db-up` and `make test-db-down` refuse in 6 ms with "lock held".
- **Bounded under a foreign holder** (E2): a holder takes the lock during `pytest` and keeps it for 60 s. The run finishes 58 s after the holder took the lock (rest of pytest + 2 × 20 s). It prints "lock held" twice and then "teardown failed; run make test-db-down", exits non-zero, and **does not touch the stack while someone else holds the lock**. No loop, no hang. The retry is a fixed `down || down`.
- **Value handling** (`flock -w "$VAR" 9`, so always exactly one argv word; locale `pt_BR.UTF-8`; a holder kept the lock throughout):
  - Unset, empty, `0`, `-0` → immediate refusal.
  - Shell metacharacters (`0;id`, `$(id)`, a backtick `id`), option-like (`-n`, `-w 0`, `--`, `-E`), `abc`, `2.5` (locale decimal), `1 ` → `flock` usage error, exit 64.
  - `-1`, `inf`, `nan`, `99999999999999999999` → timer error, exit 71.
  - All of these **fail closed**, with the misleading text "lock held". Nothing executes, because the value never reaches a shell parser.
  - Accepted, and they wait: `1,5` (locale decimal, 1.5 s), ` 1` (1 s), `0x5`, `86400`, `1e6`, `1e9`, `4294967296` (stopped by my 3 s `timeout`). So a large value makes the user's **own** `make test-db-*` block, but only while another process holds the lock. That is Info: whoever controls the environment already controls `PATH`.
- **The teardown's `20` is caller-overridable** (part of SEC-18). A shell prefix assignment loses to a make command-line variable inherited through `MAKEFLAGS`.
  - Mock and real recipe: `make test-db-migrate-cycle AEGIS_TEST_LOCK_WAIT=0`, or `MAKEFLAGS='AEGIS_TEST_LOCK_WAIT=0'`, makes the teardown sub-make see `0`. The real run (E3) tears down with no wait: "lock held" ×2, then "teardown failed", stack left. That reopens SEC-17 (a).
  - `…=1e9` makes the teardown wait up to about 31 years per attempt if the lock is held.
  - A plain exported `AEGIS_TEST_LOCK_WAIT` does **not** override it (verified: the sub-make sees `20`).
  - Passing the value as a sub-make **argument** (`$(MAKE) … AEGIS_TEST_LOCK_WAIT=20 test-db-down`) wins over both forms (verified with the mock).
- **Symlink, lock file and TOCTOU.** Lock creation (`exec 9> .aegis…lock`, cwd-relative inside the owner-checked runtime dir) is unchanged. The checks on the runtime dir and the secrets dir still run **before** the lock is taken, so the wait widens the check-to-use window from milliseconds to up to 20 s. That matters only when the runtime dir is writable by others. That is exactly the existing **S1-T12a-SEC-13** (no group/other-write check), and its fix also covers this. No new symlink issue.

### Cross-run isolation (two cycles of my own copy, same project, same XDG, same lock)

| Commit | Run A starts while run B is in … | A | B | Who removed B's stack |
|---|---|---|---|---|
| `0505c07` | `test-db-up` (compose creating/waiting) | `test-db-up`: "lock held"; then its EXIT teardown **waits, gets the lock when B's `test-db-up` ends, and removes B's stack** ("removed … secrets") | **fails** ("lock held" on its next step), rc 2 | **A's teardown (new behaviour)** |
| `79f8e1f` | `test-db-up` | "lock held" twice (up and teardown both fail fast), rc 2 | **passes**, 65 passed, rc 0 | nobody |
| `0505c07` | `pytest` (lock free) | `test-db-up` takes the lock, runs `down --volumes` first and recreates; A passes | fails: 4 failed, 60 errors | A's `test-db-up` (**pre-existing**) |
| `79f8e1f` | `pytest` | `test-db-up` takes the lock, wipes and recreates; the two runs then interfere and A also fails in pytest, rc 2 | fails: 5 failed, 56 errors | A's `test-db-up` (**pre-existing**) |

(`cross.txt`, `cross-pytest.txt`; the first `pytest` row of `cross.txt` was triggered too early, for the same argv reason, and was re-run.) The E3b probe shows the same effect against a leftover stack: a run whose `test-db-up` was refused later removed a stack it had not created. In every case the victim run **fails closed**: no false pass, nothing persistent, only throwaway credentials on tmpfs. So this is Low.

### New findings in `0505c07`

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T04-SEC-18 | Low | `Makefile` `test-db-migrate-cycle` EXIT handler (`AEGIS_TEST_LOCK_WAIT=20 setsid -w … test-db-down`, run unconditionally) | Protocol §6; the cycle must never tear down a stack it did not start (review brief); SR-24 hygiene; regression introduced by the SEC-17 fix | **(1)** The EXIT handler tears down even when this run's own `test-db-up` was refused on the lock. With the new 20 s wait, it then takes the lock as soon as the other run's `test-db-up` ends and removes **that** run's stack. The other run fails. Reproduced at `0505c07`; at `79f8e1f` the same race left the first run passing. **(2)** The `20` is a shell prefix assignment, so `make test-db-migrate-cycle AEGIS_TEST_LOCK_WAIT=0` (or `MAKEFLAGS`) brings the fail-fast teardown and SEC-17 (a) back, and a huge value makes the teardown wait for as long as a foreign holder keeps the lock. Related pre-existing behaviour, same root cause (per-sub-target locking): a cycle started during another run's `pytest` wipes that stack in its `test-db-up` (`down --volumes`), at both commits. Impact: a disposable same-user stack is lost, and the victim fails closed. Low | (a) Take one lock for the **whole cycle** **before** installing the EXIT trap. For example, open the lock file on another fd and `flock -n` it, so that a second cycle exits before it can ever tear anything down. The sub-targets need a way to skip relocking: either an internal guard variable passed only as a sub-make argument, or let them accept an fd the parent already holds. (b) Or, minimally, set `owned=1` only after this run's `test-db-up` returned 0, and skip the teardown when `owned` is not set (`test-db-up` itself cleans up its own partial state). (c) Pass the wait as a sub-make argument (`$(MAKE) … AEGIS_TEST_LOCK_WAIT=20 test-db-down`), which beats `MAKEFLAGS` and the command line (verified), or use a non-overridable internal name. (d) Optionally validate the user-facing value (`case $$v in ''|*[!0-9]*) …`, cap it at, say, 600) so that an error does not print "lock held". Test: start cycle B, start cycle A while B is in `test-db-up`, assert B passes and A fails with "lock held" and removes nothing; and `make test-db-migrate-cycle AEGIS_TEST_LOCK_WAIT=0` plus the TERM-at-`test-db-env` case still leaves nothing. Owner: implementer, the same Makefile follow-up or S1-T12 |

Info, no ID: the "lock held" text is printed for every `flock` failure, including the usage errors (64) and the timer errors (71) above. It should distinguish them.

### Scanner results at `0505c07`

| Scanner | Command | Exit | Result | Raw artefact (scratchpad `…/scratchpad/sec05/ev/`, SHA-256 prefix…suffix) |
|---|---|---|---|---|
| Bandit 1.9.4 (src) | `bandit -c pyproject.toml -r src` on a clean `git archive 0505c07` | 0 | No issues identified; 1,223 LOC; 0 `#nosec` (no Python changed) | `bandit.txt` `121da8f1…402d9f2c` |
| Gitleaks v8.30.1 (tree) | `dir /repo --redact` on a clean `git archive 0505c07` (ro, `--network none`) | 0 | no leaks found | `gitleaks-dir.txt` `4abc92d1…922ab1d5` |
| Gitleaks v8.30.1 (range) | `git /repo --log-opts=79f8e1f..0505c07` and `main..0505c07` (ro) | 0 / 0 | no leaks found (1 commit; 12 commits) | `gitleaks-range.txt` `22a13775…b19799c5`; `gitleaks-range-main.txt` `f707bd48…4b681bfa` |
| Migration cycle (own DB) | `make test-db-migrate-cycle` (copy, project `aegis-sec-05`) | 0 | **65 passed**, `test-db-migrate-cycle: OK`, torn down, nothing left | `migrate-cycle.txt` `144886e8…f16dc676` |
| Secret hygiene in all my logs | grep for 43-char base64url tokens and `password` contexts | — | Only paths and test names (false positives); no secret value | — |
| pip-audit, Semgrep, Trivy, pnpm audit | — | — | **Not run**: no dependency change (pip-audit unchanged from `79f8e1f`); Semgrep and Trivy arrive with S1-T13; pnpm does not apply | — |

Probe artefacts (same directory):
- signal matrices: `matrix3.txt` `d790cfea…b9dc26e6`, `repeats.txt` `aaaa3072…d0a5921e`, `matrix-v1-INTignored.txt` `e70804dc…c13484cf` (invalid INT runs, kept)
- control at `79f8e1f`: `ctl79.txt` `05b3c48c…bb1b7e8d`
- lock probes: `extra.txt` `0e678da9…9e8a5828`
- SIGKILL: `e4b.txt` `91731d24…b081ef9a`
- pty hang-up: `pty.txt` `58a58993…0c06fafd`, `pty-mon-trace.txt` `075fb62a…9f9d5101`
- cross-run: `cross.txt` `e3356fc7…de22703e`, `cross-pytest.txt` `f9bed3d3…8692c736`

Scripts in `…/sec05/attack/`:
- `sig3.sh` `6933a107…8f7a8ccb`
- `matrix3.sh` `7f7cb4f8…cd578b2d`
- `sig3-ctl79.sh` `6aa01a6f…b1ce7d40`
- `extra.sh` `ffca578f…3f7e081d`
- `e4.sh` `11c79fc3…7f75fc2d`
- `cross.sh` `58ccb69d…6216a94f`
- `ptyclose.py` `05b90155…18826cba`

The artefacts live in the session scratchpad only, so the retention gap from earlier rounds applies.

### Threat-model proposals (update; not applied)

1. **Protocol §6 / DEVSECOPS:** proposal 2 from `79f8e1f` can be narrowed. "Always torn down" now holds under repeated terminal signals and hang-up. It still does not hold under SIGKILL before the handler runs, or for concurrent cycles on the same project until SEC-18 is fixed. `make test-db-down` stays the documented recovery.
2. **QA harness note** (for TC authors): signal tests must not start the run as a plain `&` job (INT is then ignored), and phase detection must not use `pgrep -f <target>`, which matches the recipe shell's argv.

### Verdict (S1-T04 at `0505c07`)

| Task | Verdict | Open ≥ High | Open Medium | Open Low / Info |
|---|---|---|---|---|
| **S1-T04** | **No blocking findings** | **0** | **0** | Low: **SEC-12** (partial, unchanged, due with S1-T03-SEC-01 at the merge of S1-T06) and **SEC-18 (new**: the teardown wait removes a concurrent run's stack; the `20` can be overridden from the make command line). Info: SEC-05, -07, -09, -10, -14 (prefix residual), -15, the notes carried from `79f8e1f`, and the "lock held" message on `flock` usage errors. Fixed: SEC-01, -02, -03, -04, -08, -11, -13, -16, **-17**, and SEC-06 (TEMP part) |

**Nothing blocks the merge of S1-T04 from the security side.** SEC-17 is fixed and verified by attack, including a control that still reproduces at `79f8e1f`. SEC-18 is a Low harness-isolation regression with no persistent exposure, and the victim run always fails closed. I recommend fixing it in the next Makefile touch, before Sprint 1 closes, with a whole-cycle lock taken before the trap and the wait passed as a sub-make argument. It need not hold the merge. This review approves nothing. HC-3 and the merge stay with the maintainer.

## Re-verification at `2ac47f3`: S1-T04

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | `2ac47f3`. Diff reviewed: `git diff 0505c07..2ac47f3` (1 commit, 2 files: `Makefile` +11/−3, `apps/api/tests/unit/tooling/test_makefile_cycle_signals.py` +50) |
| Date (UTC) | 2026-11-24T02:30Z to 2026-11-24T02:45Z |
| Environment | GNU Make 4.3, dash `/bin/sh`, util-linux 2.37.2 (`flock`, `setsid`), GNU coreutils 8.32 (`mktemp`), GNU grep 3.7, Docker Compose 2.40.3, PostgreSQL 16 (disposable, tmpfs), Bandit 1.9.4, Gitleaks v8.30.1 (Makefile digest, `--network none`) |
| Method | Clean `git archive 2ac47f3` export in my scratchpad (`…/scratchpad/r2ac/wt Área`, path with a space and non-ASCII). The **only** change: `aegissoc-test` → `aegissoc-sec2ac` in `Makefile` and `compose.test.yaml` (project, secrets dir name, lock name, comments). Own `XDG_RUNTIME_DIR` (`…/r2ac/xdg2`, 0700), so my own lock and secrets, and own `TMPDIR`. Logic attacks used the real recipe with `MAKE=` pointing at a logging fake (`…/r2ac/fakemake`, `run.sh`), the same technique as the new unit tests. I never touched QA's stack (`aegissoc-qa8`) or the `aegissoc-test` project. At the end no `aegissoc-sec2ac` container, volume or network exists, the secrets dir is gone and no `tmp.*` file is left. No `rm -r`. No password printed |
| Requirements / threats | Protocol §6 ("always torn down"); AC-PLAT-08; SR-24 hygiene; S1-T04-SEC-17, S1-T04-SEC-18; QA-S1T04-022, -023 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, 0 Medium). **SEC-18 part (1) is fixed for the reproduced case.** A second cycle refused on the lock now removes nothing, and the first run passes. Part (d), the value validation, is fixed. **SEC-18 stays open (Low), narrowed.** Part (2), where the command line or `MAKEFLAGS` overrides the teardown's `20`, is unchanged. The per-target lock root cause can still be reached in two ways when a non-default `AEGIS_TEST_LOCK_WAIT` is set (R1 and R2 below). SEC-17 stays fixed. New: three Info items. No new Low or higher.

### File-bounds check

`git diff --name-only 0505c07 2ac47f3` lists only `Makefile` and the unit test. The Makefile changes are the two `TEST_GUARD` lines (`lw=` plus the `case` check, and `flock -w "$$lw"`) and the start of the `test-db-migrate-cycle` recipe (`mktemp`, `skip`, `rm -f` in the EXIT handler, stderr capture and `grep`). No source, compose, CI, scanner or dependency change.

### Attacks and results

| # | Attack | Result |
|---|---|---|
| A1 | Real race (copy): cycle B, then cycle A started while B's containers were `health: starting` | A: "lock held", "another run holds the lock; not tearing its stack down", rc 2. **B passes** (65 passed, rc 0). Nothing left. At `0505c07` A removed B's stack (SEC-18 (1)): **closed** |
| A2 | Real baseline cycle (copy) | 65 passed, rc 0. Containers, volumes, network and secrets dir removed. Temp file removed |
| A3 | Spoof the skip (fake): lock text on up's **stdout**; lock text on stderr with up rc 0; `make --trace`, `-d`, `--debug=j`, `-n` (does make echo the recipe, which contains the text, to stderr?) | No skip in any case. Only stderr is captured, the check is gated on up rc ≠ 0, and make's trace and dry-run output go to stdout (0 matches on stderr). The text is a fixed string from `TEST_GUARD`. Compose stderr carries only the fixed project's names, so a false positive after the stack exists needs a hostile Docker daemon (out of scope) |
| A4 | Inverse (fake): up fails for another reason ("boom") | Teardown runs once (log shows `test-db-down LW=20`). Correct, because a partial up must be cleaned |
| A5 | `mktemp`: mode and name; `TMPDIR` nonexistent; `TMPDIR` read-only; `TMPDIR` with a space and `$(id)` | File `-rw------- tmp.XXXXXXXXXX` (random name, `O_EXCL`). With a missing or read-only `TMPDIR`, `mktemp` fails and `set -e` exits **before** the trap and before any sub-make (log empty, nothing created). A weird `TMPDIR` is quoted and nothing is executed. The temp file is removed in every path except SIGKILL |
| A6 | Signals during up (fake, own session): INT, TERM, HUP, KILL | INT/TERM/HUP: exit 130/143/129, teardown once, temp file removed. KILL: no handler (expected), the `0600` temp file is left in `TMPDIR` (I-1) |
| A7 | Content of the temp file | Only `test-db-up` stderr: compose progress lines (project, container, volume and network names) and make error lines. The "throwaway secrets in …" line goes to stdout. No password, token or secret file content (checked in A2's output) |
| A8 | `AEGIS_TEST_LOCK_WAIT` fuzz, real `TEST_GUARD` (`make test-db-env`, own XDG, no stack): `""`, `0`, `0009`, `08`, `09`, `9999`, `10000`, `00000`, `-1`, `+5`, `" 5"`, `"5 "`, `1e3`, `0x10`, `1.5`, `1\n2`, `5\n`, Arabic-Indic `٣`, fullwidth `１`/`０`, `²`, `ⅷ`, `$(id)`, backticks, `*`, `?`, `[0-9]`, under `C.UTF-8` and `pt_BR.UTF-8`; also as a make command-line variable (`'1;id'`) | Accepted: empty (defaults to 0), and 1 to 4 ASCII digits. Everything else is refused with the new message before `flock`, nothing executes (dash matches bytes, so multibyte digits never match `[0-9]`). `00000` is refused for length, which is consistent with "0-9999". With a foreign holder, `0`, `0003`, `08` wait 0.008 s, 3.008 s and 8.008 s (leading zeros are not read as octal). The maximum is a 9999 s self-imposed wait, not a security issue |
| A9 | SEC-18 (2) re-test: `make test-db-migrate-cycle AEGIS_TEST_LOCK_WAIT=0`; and `MAKEFLAGS='AEGIS_TEST_LOCK_WAIT=0'` with the `20` prefix against a held lock (copy) | **Unchanged.** The teardown sub-make receives `AEGIS_TEST_LOCK_WAIT=0` in `MAKEFLAGS`, and the guarded target fails in 0.008 s instead of waiting 20 s. That reopens SEC-17 (a) for a caller who sets it |
| R1 | Real (copy): cycle B running; cycle A with `AEGIS_TEST_LOCK_WAIT=30` started during B's up, then **one INT to A while its up waits on the lock** | A's EXIT handler runs, because a signal skips the grep path. It waits up to 20 s, takes the lock when B's up ends, and **removes B's stack** ("removed … secrets"). B then fails on "lock held" at `test-db-env`, rc 2. Nothing left. **SEC-18 (1) residual** |
| R2 | Real (copy): the same, with no signal (A just waits 30 s) | A's up gets the lock after B's up and its pre-clean `down --volumes` **wipes B's stack**. Then B's teardown wipes A's stack, so A fails at `test-db-env`. Both fail closed, nothing left. This is the pre-existing per-target lock root cause from SEC-18. It is now reachable with a documented, validated variable |
| A10 | `set -eu` and trap ordering; hostile environment | `ef` and `skip` are assigned before the trap and `up` before it is used, so `set -u` is safe in the handler. `ef`, `skip` and `up` cannot be injected from the environment because the recipe assigns them. Every expansion is quoted. `grep -q` with a fixed ASCII pattern does not depend on the locale (GNU grep 3.7 ignores `GREP_OPTIONS`). Edge case (I-3): when the cycle's stderr is **closed** (`2>&-`), `cat … >&2` fails, `set -e` exits, `skip` is still 0, and the handler tears down after a lock refusal (fake log shows `test-db-down`) |

### New findings (all Info, no ID required)

| # | Severity | Location | Reference | Finding | Suggestion |
|---|---|---|---|---|---|
| I-1 | Info | `Makefile` `test-db-migrate-cycle`, `ef="$$(mktemp)"` | SEC-04 policy ("no /tmp fallback"), SR-24 hygiene | The temp file goes to `$TMPDIR` or `/tmp`, not the validated runtime dir. It is `0600` with a random name, and its content is not secret. It is left behind on SIGKILL. The path is opened a second time by `2>"$$ef"`. In a sticky `/tmp` that is safe. If the user points `TMPDIR` at a shared directory that is not sticky, another user could swap in a symlink between `mktemp` and the redirect | `mktemp -p "$${XDG_RUNTIME_DIR:?}"` (that dir is already the trust anchor), or drop the file once a whole-cycle lock exists |
| I-2 | Info | same, `2>"$$ef" … cat` | Usability and diagnostics | Compose progress during `up --wait` (up to 120 s) is no longer live. When a signal arrives during up, the captured stderr is never printed, because the handler deletes it without a `cat` | Print the file in the EXIT handler before `rm`, or `tee` it |
| I-3 | Info | same, `cat -- "$$ef" >&2` under `set -e` | SEC-18 (1) | If stderr is closed, `cat` fails before the `grep`, and the handler then tears down after a lock refusal | Run the `grep` and set `skip` **before** `cat`, and use `cat … >&2 \|\| :` |

### SEC-18 status (proposed update for its row in `open-findings.md`; I did not edit that row)

Partially fixed at `2ac47f3`. (1) The reproduced case (a refused cycle removes the other run's stack) is closed, verified by A1. Residual: R1 (a signal while up waits) and R2 (a waited-for up wipes the other run), both only when `AEGIS_TEST_LOCK_WAIT` > 0. (2) The command-line or `MAKEFLAGS` override of the teardown's `20` is unchanged (A9). (d) Validation is done (A8). The remaining fix is the one already proposed: one lock for the whole cycle, taken before the EXIT trap, and the wait passed as a sub-make argument (`$(MAKE) … AEGIS_TEST_LOCK_WAIT=20 test-db-down`). That also removes the need for the grep and the temp file (I-1, I-3).

### Scanners (raw output)

```
$ gitleaks git range 0505c07..2ac47f3   (--redact --no-banner, --network none, repo read-only)
INF 1 commits scanned.
INF scanned ~2449 bytes (2.45 KB) in 74ms
INF no leaks found
exit=0
$ gitleaks dir clean export of 2ac47f3 (git archive)
INF scanned ~1806021 bytes (1.81 MB) in 1.07s
INF no leaks found
exit=0
$ bandit -q -r src            (export, apps/api)
(no output) exit=0
$ bandit -r src tests/unit/tooling/test_makefile_cycle_signals.py -f json
SEVERITY.HIGH 0, MEDIUM 0, LOW 11 (B404/B603/B607 subprocess and B101 assert, all in the test file; src clean)
$ pytest tests/unit/tooling/test_makefile_cycle_signals.py   (export)
5 passed in 0.39s
```

Artefacts: `…/scratchpad/r2ac/gitleaks.txt`, `bandit.txt`, `bandit.json`, `E1.txt` (baseline), `E2-A.txt`/`E2-B.txt` (A1), `E4b-A.txt`/`E4b-B.txt` (R1), `E4-A.txt`/`E4-B.txt` (R2), `log.*` (fake runs). The scratchpad is session-scoped. If these artefacts must be kept, the orchestrator should copy them into `qa/reports/sprint-01/evidence/`.

### Threat-model change proposals

None new. The proposal from `0505c07` stands: "always torn down" does not hold under SIGKILL, or for concurrent cycles with a non-zero `AEGIS_TEST_LOCK_WAIT`, until the whole-cycle lock exists.

### Verdict

| Task | Status | Critical/High | Medium | Open Low/Info |
|---|---|---|---|---|
| **S1-T04** | **No blocking findings** | **0** | **0** | Low: SEC-12 (partial, unchanged), **SEC-18 (narrowed**: R1/R2 with a non-default wait; command-line override of the `20`). Info: I-1, I-2, I-3 above, plus the items carried from earlier rounds. Fixed: SEC-17 (still holds), SEC-18 (1) reproduced case, SEC-18 (d) |

**Nothing blocks the merge of S1-T04 from the security side.** QA-S1T04-022 and -023 are fixed as described, and nothing else changed in the diff. The SEC-18 residual is test-harness isolation on a disposable, same-user stack. It needs a non-default variable or a command-line override, and the victim always fails closed. Fix it with the whole-cycle lock in the next Makefile touch (before Sprint 1 closes). This review approves nothing. HC-3 and the merge stay with the maintainer.

## Addendum 2026-11-24: re-verification at `504116f`: S1-T04

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | `504116f`. Diff reviewed: `git diff 2ac47f3 504116f` (1 commit, 2 files: `Makefile` +20/−20, `apps/api/tests/unit/tooling/test_makefile_cycle_signals.py` +44/−24) |
| Date (UTC) | 2026-11-25T00:25Z to 2026-11-25T00:45Z (2026-11-24 local) |
| Environment | GNU Make 4.3, dash `/bin/sh`, util-linux 2.37.2 (`flock`, `setsid`), Python 3.12, Bandit 1.9.4 (repo venv), Gitleaks v8.30.1 (Makefile digest, `--network none`, repo read-only) |
| Method | Static review of the diff, then probes on a clean `git archive 504116f` copy in my scratchpad, where the only change is the rename `aegissoc-test` → `aegissoc-sec504` (project, secrets dir, lock, comments; diff in EV-S01-T04-066). Own `XDG_RUNTIME_DIR` (0700), and a fake `docker` and `uv` on `PATH` that log their argv, whether fd 9 is open and the value of `AEGIS_CYCLE_LOCK`. **No real container, no live DB, no real lock and no real secrets dir were touched.** I never set `AEGIS_CYCLE_LOCK` on a real run. The QA agent's stack and the `aegissoc-test` lock were not used. No `rm -r`. No password printed |
| Requirements / threats | Protocol §6 ("always torn down"); AC-PLAT-08; SR-24 hygiene; SR-16/SR-17 only as context (no DB code changed); S1-T04-SEC-17, -18; QA-S1T04-024 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, 0 Medium). **S1-T04-SEC-18 is fixed.** The whole cycle now holds one lock, taken before the EXIT trap, which closes the reproduced case, both residuals R1 and R2, and the `AEGIS_TEST_LOCK_WAIT` override of part (2). **SEC-17 still holds.** SEC-16 is still in place at HEAD. **New:** S1-T04-SEC-19 (Low), the `AEGIS_CYCLE_LOCK=1` marker can be forged to skip the lock; S1-T04-SEC-20 (Info), an orphaned teardown after SIGKILL runs unlocked; S1-T04-SEC-21 (Info), `pytest` inherits the lock fd.

### File-bounds check

`git diff --name-only 2ac47f3 504116f` lists only `Makefile` and the unit test. The Makefile changes are:
- `TEST_GUARD`: the lock block is wrapped in `if [ "${AEGIS_CYCLE_LOCK:-}" != 1 ]`, and the wait check runs in a `LC_ALL=C` subshell.
- `9>&-` on the three `docker compose` calls.
- The `test-db-migrate-cycle` recipe: `TEST_GUARD` first; sub-makes take `-C "$(CURDIR)" AEGIS_CYCLE_LOCK=1 … 9>&-`; the temp file, the grep, `skip` and the 20 s teardown wait are gone; `pytest` runs from `$(CURDIR)/$(API_DIR)`.

No source, migration, compose, CI, scanner or dependency change. SR-16/SR-17 code is untouched.

### Task checks

| # | Question | Result |
|---|---|---|
| 1 | Is SEC-18 fixed? | **Yes.** A second cycle started during the first one's `compose up` or `pytest` refuses in 8 ms ("lock held") with **0** docker calls, and the first passes (062 P2, P3). Manual `test-db-up`/`-down`/`-env` during a cycle refuse (P4). R1, an INT while waiting with `AEGIS_TEST_LOCK_WAIT=30`: exits before the trap, no call, the other run passes (065). R2, a waiting run: its first call comes after the other run's final `down` has finished, and both pass (065). Part (2): the teardown is `AEGIS_CYCLE_LOCK=1` and no longer locks, so `make … AEGIS_TEST_LOCK_WAIT=0 test-db-migrate-cycle` tears down normally (065). The sub-make argument `AEGIS_CYCLE_LOCK=1` wins over `AEGIS_CYCLE_LOCK=0` on the cycle command line and in `MAKEFLAGS` (062 P7), so a caller cannot make the sub-makes deadlock on their parent's lock |
| 2 | Can `AEGIS_CYCLE_LOCK=1` skip the lock on top-level targets? | **Yes.** The env form, the command-line form and the `MAKEFLAGS` form all work on `test-db-down` while a cycle holds the lock and is in `pytest`. Each runs `compose down --volumes` on the project and removes the secrets dir (062 P5). `AEGIS_CYCLE_LOCK=1 make test-db-migrate-cycle` runs a full unlocked cycle over the running one, including the pre-clean `down --volumes`, new secrets and a teardown (P6). Real risk: same-uid, explicit opt-in, disposable tmpfs stack, and the victim fails closed. This is not a privilege boundary: the same user can already run `docker compose` directly. It is a footgun, though, for an exported shell or CI variable, or for an agent copying the sub-make line. → **S1-T04-SEC-19, Low** |
| 3 | Does fd 9 leak into children? | `docker` never sees fd 9 (`fd9=closed` on every call, 062 P1). The sub-makes get `9>&-`. **`uv run pytest` inherits fd 9** (`fd9=OPEN:…lock`), so a detached descendant keeps the lock after the cycle exits: the next cycle refused for 8 s (063). This fails closed. → **S1-T04-SEC-21, Info**. The `$(…)` around `test-db-env` is a subshell of the lock holder, which is harmless |
| 4 | `setsid -w` teardown on INT/TERM | INT and TERM to the group during `pytest`, HUP during `compose up`, and INT followed by 3 INT during teardown: the teardown ran to completion each time (2 `down` calls, both finished), and the secrets dir was removed (064). A second cycle started **during** the teardown was refused with no call, because the parent shell still holds the lock while its EXIT handler runs. SIGKILL of the cycle group during the teardown: the setsid'd teardown survives and finishes, but the lock is released at once (the teardown has `9>&-`). Run B, started 0.2 s later, got its secrets dir removed by A's orphan while it was in `pytest` (064). → **S1-T04-SEC-20, Info** (a SIGKILL-only regression: before, the teardown took the lock itself) |
| 5 | TOCTOU on the secrets dir under `XDG_RUNTIME_DIR` | No new issue. The checks (runtime dir real, owned, not a symlink; secrets dir not a symlink and owned) still run in every sub-make, now under the parent's lock, and all file operations stay cwd-relative. `mkdir -m 700` fails on an existing name or symlink under `set -e`. The check-to-use window before `flock -w` is unchanged from `2ac47f3`, and it matters only with a group/other-writable runtime dir, which is the open **S1-T12a-SEC-13**. The SEC-19 bypass lets two runs overlap on the same dir again (rm, rmdir, mkdir). That affects integrity only, between same-uid runs |
| 6 | Removal of the teardown wait | Correct. The teardown runs inside the lock holder's EXIT handler and never takes the lock, so the self-collision of SEC-17 (a) cannot happen, and nothing is left for a caller to override. A foreign holder can no longer make the teardown wait or fail, because a cycle never starts unless it holds the lock |
| 7 | SEC-16 / SEC-17 status | SEC-16: `pg_catalog.clock_timestamp()` is still the `occurred_at` of the purge summary at HEAD (`0001_platform.py:166`, `git grep`). Fixing commit `682d6bf` checked (`git show`). No migration changed since my `79f8e1f` attack round. SEC-17: fixing commit `0505c07` checked. The behaviour holds at HEAD under the new mechanism (row 4) |

Unit test of the changed file (clean export, repo venv): `5 passed in 0.86s` (in 061). It covers "refuses at once, touches nothing" and "tears down once with the marker". No test covers a forged marker (SEC-19).

### New findings

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T04-SEC-19 | Low | `Makefile` `TEST_GUARD`, `if [ "$${AEGIS_CYCLE_LOCK:-}" != 1 ]` | Protocol §6, AC-PLAT-08; SR-24 hygiene; the SEC-18 brief (a cycle must never tear down a stack it did not start) | The skip-lock marker is asserted, not proved. Env, command line or `MAKEFLAGS` turn locking off for any `test-db-*` target, so a manual `test-db-down`, `test-db-up` or a whole cycle can wipe a running cycle's stack and secrets dir (EV-S01-T04-062 P5, P6) | Prove the lock. Keep fd 9 inherited by the cycle's sub-makes (keep `9>&-` on `docker`). In the bypass branch, require that fd 9 resolves to `$rt/.aegissoc-test.lock` **and** that `flock -n 9` succeeds (only the inherited open file description that holds the lock passes); otherwise refuse. Add a fake-make test for the three forged forms |
| S1-T04-SEC-20 | Info | `Makefile` EXIT handler, `setsid -w … AEGIS_CYCLE_LOCK=1 test-db-down 9>&-` | Protocol §6 | After a SIGKILL of the cycle, its orphaned teardown runs without a lock, and a new run started in that window loses its stack (EV-S01-T04-064) | Drop `9>&-` on the teardown sub-make, so that the orphan keeps the lock until it finishes (this comes free with the SEC-19 fix) |
| S1-T04-SEC-21 | Info | `Makefile` cycle, `uv run pytest …` | Availability of the harness | `pytest` and its descendants inherit fd 9. A detached child keeps the lock after the cycle exits, and the next run refuses (EV-S01-T04-063) | `9>&-` on the `uv run pytest` command |

### Scanners (raw output in the evidence files)

```
$ gitleaks git /repo --log-opts=2ac47f3..504116f --redact --no-banner   (pinned image, --network none, ro)
INF 1 commits scanned. / no leaks found / exit=0
$ gitleaks git /repo --log-opts=main..504116f
INF 14 commits scanned. / no leaks found / exit=0
$ gitleaks dir (clean git archive 504116f)
INF scanned ~1583598 bytes (1.58 MB) / no leaks found / exit=0
$ gitleaks dir (working tree, the `make scan` command; includes untracked evidence)
INF scanned ~4808334 bytes (4.81 MB) / no leaks found / exit=0
$ gitleaks dir (my new EV-S01-T04-060..066 files only)
INF scanned ~60410 bytes / no leaks found
$ bandit -c pyproject.toml -r src            (clean export, apps/api)
No issues identified. 1223 LOC, 0 #nosec. exit=0
$ bandit -c pyproject.toml -r src tests/unit/tooling/test_makefile_cycle_signals.py -f json
HIGH 0, MEDIUM 0, LOW 15 (B101 x8, B603 x3, B607 x3, B404 x1), all in the test file; src clean
```

pip-audit, Semgrep, Trivy and pnpm audit were **not run**. The diff changes no dependency or lockfile. Semgrep and Trivy arrive with S1-T13. pnpm does not apply.

### Evidence (repo, `qa/reports/sprint-01/evidence/`; not added to `MANIFEST.md`, which QA owns)

| File | Content | SHA-256 |
|---|---|---|
| `EV-S01-T04-060-gitleaks.txt` | Four Gitleaks runs above (ANSI stripped) | `fc25d63a33ee67941aa27f0b3206c06f5632d83a7fdbed765cdacd0a362bb9ff` |
| `EV-S01-T04-061-bandit.txt` | Bandit text runs and the unit-test run of the changed file | `fc7dbf9d18dddf84eacd5fbfb6689b43c49bbcb55828cee2129ae6954c4eb27b` |
| `EV-S01-T04-061-bandit.json` | Bandit JSON (src + changed test) | `6058f8c3e0a3ef59b96e93e153a1de37d0c3bde910965e9a85c3319984d9295d` |
| `EV-S01-T04-062-lock-and-bypass-probes.txt` | P1 baseline, P2/P3 concurrent cycles, P4 manual targets, P5/P6 bypass, P7 marker override. P8 in this file is an invalid probe (its orphan kept stdout open), superseded by 063 | `a17e2ef5a58977284633f8c76001000200e2e3d8907d026721efe705bd509743` |
| `EV-S01-T04-063-fd9-inheritance.txt` | Detached `pytest` child keeps fd 9, next cycle refused | `4807cf6af71e5587064258accc6e74018ff27022695341f35d6e479e7575c525` |
| `EV-S01-T04-064-signals-and-sigkill.txt` | INT/TERM/HUP matrix, second cycle during teardown, SIGKILL orphan race | `5d057d99ede92a7dd8a29a04a757bfae6bba8f8eaeb7094ad51a4253733930bb` |
| `EV-S01-T04-065-sec18-residuals.txt` | R1 (valid result in the `R1:` lines; the first attempt is a harness error and is marked), R2, `AEGIS_TEST_LOCK_WAIT=0` | `d43fabd4168835c5c006bed09a91586fdc13a2e5c3a150cf5a527dc3edafc05d` |
| `EV-S01-T04-066-harness.txt` | Fake `docker`/`uv`, all probe scripts with SHA-256, diff of the renamed copy against `504116f` | `ed6d9193cebbeab11dca806693e2e7de31408867849fa387ae2a8921d92cc7fa` |

EV-S01-T04-067 to 069 are unused. The probe copy and its own lock file stay in my session scratchpad only. No container was started.

### Threat-model change proposals

None new. The protocol §6 note narrows: "always torn down" and "never tears down another run" now hold for concurrent cycles. They still do not hold under SIGKILL before the handler runs, after a SIGKILL during teardown (SEC-20), or when the internal marker is forged (SEC-19).

### Verdict

| Task | Status | Critical/High | Medium | Open Low/Info |
|---|---|---|---|---|
| **S1-T04** | **No blocking findings** | **0** | **0** | Low: SEC-12 (partial, unchanged), **SEC-19 (new)**. Info: **SEC-20, SEC-21 (new)**, plus the items carried from earlier rounds. Fixed and closed: **SEC-16** (`682d6bf`), **SEC-17** (`0505c07`, holds at `504116f`), **SEC-18** (`504116f`) |

**Blockers: no.** SEC-18 is fixed as proposed in the `0505c07` review. The new SEC-19 is Low because exploiting it needs the same user to deliberately set an internal variable, the target is a disposable tmpfs stack, and the victim fails closed. I recommend fixing SEC-19, -20 and -21 together in the next Makefile touch, before Sprint 1 closes: one change that keeps fd 9 inherited by the sub-makes and verifies it. This review approves nothing. HC-3 and the merge stay with the maintainer.

## Re-verification at `413fea6`: S1-T04 (2026-11-25)

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | `413fea6`. Diff reviewed: `git diff 504116f 413fea6` (2 commits, `87a18ce` and `413fea6`; 7 files: `Makefile` +22/−11, `tests/integration/pgtools.py`, `test_audit_immutability.py`, `test_db_session_and_models.py`, `test_migration_cycle.py`, new `tests/unit/tooling/test_makefile_cycle_lock_marker.py` and `test_makefile_lock_wait.py`) |
| Date (UTC) | 2026-11-26T00:01Z to 2026-11-26T00:10Z (2026-11-25 local) |
| Environment | GNU Make 4.3, dash `/bin/sh`, util-linux 2.37.2 (`flock`, `setsid`), kernel 6.8, Yama `ptrace_scope=1`, Python 3.12, Bandit 1.9.4 (repo venv), Gitleaks v8.30.1 (Makefile digest, `--network none`, repo read-only) |
| Method | Static review of the diff, then probes on a `git archive 413fea6` copy in my scratchpad at `…/s11/wt Área` (a path with a space and a non-ASCII character). The only change in that copy is the rename `aegissoc-test` → `aegissoc-sec11` (project, secrets dir, lock, comments, the three tooling tests; diff in EV-S01-T04-093). I used a private `XDG_RUNTIME_DIR` (`…/s11/xdg Ç b`, 0700, also with a space and a non-ASCII character) and a private `HOME`, so the Makefile's `$(HOME)/.local/bin` prefix picks up my fake `docker` and `uv`. The fakes log their argv, whether fd 9 is open, and its target. One probe (lock scope, EV-089) used **real Docker on my own `aegissoc-sec11` project only**, and I tore it down afterwards (0 containers, volumes or networks left). I never touched the real `aegissoc-test` project, its lock or the QA stack (`aegissoc-qa11`, running throughout; `aegissoc-qa10` ignored). No `rm -r`. No password printed |
| Requirements / threats | Protocol §6 ("always torn down"; a run never tears down another run's stack); AC-PLAT-08; SR-24 hygiene; SR-16/SR-17 as context only (no `src` or migration change in the range); S1-T04-SEC-16 to -21; QA-S1T04-021, -025, -026 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, 0 Medium). **S1-T04-SEC-19, -20 and -21 are fixed.** SEC-16, -17 and -18 still hold. **New:** S1-T04-SEC-22 (Low, pre-existing, not a regression). The lock is keyed on `XDG_RUNTIME_DIR`, but the compose project is global to the Docker daemon, so a run with a different runtime dir is not serialised. S1-T04-SEC-23 (Info): if the lock file is unlinked or replaced while a cycle runs, a second run gets in, and the cycle's own teardown then refuses.

### File-bounds check

`git diff --name-only 504116f 413fea6` lists the `Makefile` and six test files only. There is no change to `src`, migrations, compose, CI, scanner configuration or dependencies. The `Makefile` changes are:
- In `TEST_GUARD`, the `AEGIS_CYCLE_LOCK=1` branch now requires `[ /proc/self/fd/9 -ef .aegissoc-test.lock ] && flock -n 9` and refuses otherwise.
- `9>&-` is removed from the three cycle sub-makes, including the teardown.
- `9>&-` is added to `uv run pytest` and to the four `docker` calls in `test-db-env`.

The test-only additions to `pgtools.py` (`alembic_env`, `opt_in_value`) keep stripping every other `AEGIS_*` variable. They can only set `AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE`, and only on the disposable DB.

### Task checks

| # | Question | Result |
|---|---|---|
| 1 | SEC-19: can the marker still be forged? | **No.** With a cycle holding the lock and in `pytest`, I tried the env, command-line and `MAKEFLAGS` forms on `test-db-down`, `-up`, `-env` and `-migrate-cycle` (12 cases). Each one refused with the new message and made **0** docker calls, and the victim cycle passed (EV-088 P2). Forging fd 9 also failed in every form: open the lock for write, read or read-write, through a symlink, through a hard link, by reopening the holder's `/proc/<pid>/fd/9` (read and write), or by trying a shared `flock` first. All were refused with 0 calls (P3). The reason: each of these is a **new open file description**, and `flock -n` on it conflicts with the holder. Only the inherited description passes. `pidfd_getfd`/`SCM_RIGHTS` would hand over the real description, but they need ptrace rights over the holder (Yama scope 1) or the holder's cooperation. That is the same uid acting deliberately, not a bypass. If fd 9 is on the lock and **nobody** holds it, `flock -n 9` succeeds and the forger really holds the lock. A normal run started meanwhile refuses with "lock held" (P4). That is equivalent to taking the lock, so it is by design |
| 2 | SEC-20: does an orphaned teardown keep the lock? | **Yes.** I SIGKILLed the cycle group during a 5 s fake `down`. Run B, started at once, refused with "lock held" and made 0 calls. Run C, with `AEGIS_TEST_LOCK_WAIT=30`, made its first docker call 10 ms **after** A's orphan logged `DOWN-END`, and passed (P5) |
| 3 | SEC-21: does fd 9 reach `pytest`/`docker`? | **No.** On every `docker` call and on `uv`, fd 9 is `closed` (P1; also under `make -j4`, P1b, where jobserver fds are present). A detached 8 s descendant of the fake `pytest` no longer holds the lock: the next cycle, started at once, passed (P6). fd 9 is still inherited only by short-lived tools inside the recipes (`head`, `base64`, `tr`, `rm`, `mkdir`, `sed`, `setsid`, `flock`), as intended |
| 4 | A different lock path, or a different runtime dir? | **Bypass (pre-existing).** The guard locks `$XDG_RUNTIME_DIR/.aegissoc-test.lock`, but the project name `aegissoc-test` is fixed and global to the Docker daemon. With real Docker on my project: stack A was up and lock A was held. `test-db-down` in the same runtime dir refused. `XDG_RUNTIME_DIR=<other dir> make test-db-down` ran `compose down --volumes` and removed A's containers, volumes and network. A's secrets dir stayed (EV-089; same result with the fake in P7). The marker is not involved, and the same holds at `504116f` and earlier. A private runtime dir is exactly what this project's agent protocol asks reviewers and QA to use, so an agent that sets one but does not rename the project would wipe the shared stack. → **S1-T04-SEC-22, Low** |
| 5 | Symlinks, unlinking or replacing the lock file | `-ef` follows symlinks on both sides and compares device and inode, so a symlink or hard link resolves to the same lock and still conflicts (P3). Unlinking the lock file during a cycle, then starting a normal `test-db-down` (P8): the new run creates a new inode, takes the lock on it and runs `compose down --volumes` during the victim's `pytest`. The bypass itself is generic to path-keyed `flock` and pre-existing (same uid, deliberate). **New at `413fea6`:** the victim's teardown then fails the `-ef` check (fd 9 is the old inode) and refuses. The cycle exits 2 with "teardown failed; run make test-db-down" and leaves its stack. It fails closed, and the hint works (my cleanup `test-db-down` passed). → **S1-T04-SEC-23, Info** |
| 6 | `flock` semantics on an inherited fd | Re-locking `LOCK_EX` on the same description that already holds `LOCK_EX` is a no-op in Linux `flock_lock_inode` (same file, same type → return 0). There is no unlock window, unlike a SH↔EX conversion. The bypass branch never releases the lock. `/proc/self/fd/9` in the dash builtin `[` refers to the recipe shell. It also works with an external `test`, which inherits fd 9. A pipe or socket on fd 9 fails `-ef`. A missing `/proc` fails closed |
| 7 | `CURDIR`/runtime dir with a space and non-ASCII | No issue. All probes ran with both paths containing a space and `Á`/`Ç`. `-C "$(CURDIR)"` is quoted, and the guard uses cwd-relative names after `cd -- "$rt"` |
| 8 | User `AEGIS_CYCLE_LOCK=0` | On the command line, in `MAKEFLAGS` or in the env of the cycle: the sub-make argument `=1` still wins, and the cycle passes (P9) |
| 9 | Regressions of SEC-16/-17/-18 | **SEC-16:** `pg_catalog.clock_timestamp()` is still at `0001_platform.py:166`, and no migration changed after `682d6bf` (`git diff --name-only`). **SEC-17:** INT, TERM or HUP to the group during `pytest`, and INT×3 or TERM+INT+HUP during a slow teardown: each time 2 `down` calls ran, the slow teardown finished, the secrets dir was gone and the lock was free afterwards (EV-090). **SEC-18:** a second cycle started during `pytest` refused with 0 calls, and the first passed (P2) |
| 10 | Do the new tests protect the fix? | **Yes.** 48 tooling unit tests pass on my copy (EV-091). Seven one-line mutants of the fix (`-ef` dropped, `flock -n` dropped, the old unconditional marker, `9>&-` back on the teardown, fd 9 left open for `pytest`, for `compose up` or for `compose down`) are each killed by `test_makefile_cycle_lock_marker.py` (EV-092) |

### New findings

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T04-SEC-22 | Low | `Makefile` `TEST_GUARD` (lock at `$XDG_RUNTIME_DIR/.aegissoc-test.lock`) vs `TEST_COMPOSE` (`-p aegissoc-test`, fixed) | Protocol §6 (a run never tears down another run's stack); AC-PLAT-08; SR-24 hygiene | The lock's scope (one runtime dir) is narrower than the resource it protects (one compose project per Docker daemon). Any `test-db-*` run with another `XDG_RUNTIME_DIR` (a private dir as in the agent protocol, `sudo -u`/`su` sessions, a container or devcontainer shell, a second checkout with a different env) is not serialised. Its `test-db-down`/`-up`/cycle runs `compose down --volumes` on a stack that another run is using (EV-089, real Docker). Same uid, harness only, no confidentiality impact (the victim's secrets dir is untouched), and the victim fails closed (its `pytest` errors). Pre-existing since the lock was introduced (S1-T12a), and not introduced by this diff | Make the lock scope match the resource. The most robust option is (a): `test-db-up` labels the stack with an owner ID derived from `rt`, for example by interpolating `AEGIS_TEST_OWNER` into a compose label. `test-db-down`/`-up` then refuse when the running project has a different label. Other options: (b) take the lock at a fixed per-uid, per-project path that does not depend on `XDG_RUNTIME_DIR`; or (c) derive the project name from `rt` (`aegissoc-test-<short hash>`), so that each lock domain has its own stack. At minimum, document in the Makefile comment and DEVSECOPS §5 that the lock only serialises runs that share `XDG_RUNTIME_DIR`, and that agents using a private one must also rename the project. Unit test (fake docker): with lock A held, a run with another XDG makes no `down` call on the project |
| S1-T04-SEC-23 | Info | `Makefile` `TEST_GUARD` bypass branch (`-ef .aegissoc-test.lock`) | Protocol §6 ("always torn down") | If the lock file is unlinked or replaced (same uid, or the runtime dir being removed) while a cycle runs, a new run locks the new inode and overlaps; that part is pre-existing. New: the cycle's teardown then fails `-ef` and refuses, so the stack stays up, the cycle exits non-zero and prints "teardown failed; run make test-db-down" (EV-088 P8). This fails closed, and the hint recovers it. The `-ef` check is what makes SEC-19 safe, so do not drop it | No code change needed. Optionally note the case in the recipe comment. If SEC-22 (a) is implemented, the owner label also lets the recovery `test-db-down` confirm that it is removing its own stack |

Informational, no ID: Bandit reports a new B608 (Medium, confidence Low) at `tests/integration/test_migration_cycle.py:174`, `f"SELECT count(*) FROM public.{table}"`. `table` comes only from `sorted(_INFLIGHT_ROWS)`, a fixed two-key dict in the test, and the line carries `# noqa: S608`. This is a false positive in test code, and no action is needed.

### Scanners (raw output in the evidence files)

```
$ gitleaks git /repo --log-opts=504116f..413fea6 --redact   (pinned image, --network none, ro)
INF 2 commits scanned. / no leaks found / exit=0
$ gitleaks git /repo --log-opts=main..413fea6
INF 16 commits scanned. / no leaks found / exit=0
$ gitleaks dir (clean git archive 413fea6)
INF scanned ~1601231 bytes (1.60 MB) / no leaks found / exit=0
$ gitleaks dir (my EV-S01-T04-086..093 files)
INF scanned ~209556 bytes / no leaks found / exit=0
$ bandit -c pyproject.toml -r src            (clean export, apps/api)
No issues identified. 1223 LOC, 0 #nosec. exit=0
$ bandit -c pyproject.toml -r src <6 changed test files> -f json
HIGH 0, MEDIUM 2 (B608: test_audit_immutability.py:29 pre-existing, test_migration_cycle.py:174 new; both fixed identifiers),
LOW 182 (B101 x160, B603 x10, B607 x7, B404 x4, B106 x1 synthetic hash); src clean
```

pip-audit, Semgrep, Trivy and pnpm audit were **not run**. The range changes no dependency or lockfile, Semgrep and Trivy arrive with S1-T13, and pnpm does not apply.

### Evidence (repo, `qa/reports/sprint-01/evidence/`; not added to `MANIFEST.md`, which QA owns)

| File | Content | SHA-256 |
|---|---|---|
| `EV-S01-T04-086-gitleaks.txt` | Three Gitleaks runs (range, branch, clean export) | `850e46dbb2a57e04a2e2111d0de0383c16a734d3fb25a763247794cba3e91c10` |
| `EV-S01-T04-087-bandit.txt` | Bandit text (src; changed tests summary; non-Low list) | `5c878f45413d85f93c4ae0e3b309731b4ee0b198023e00e17e51dadab93bad0d` |
| `EV-S01-T04-087-bandit.json` | Bandit JSON (src + 6 changed test files) | `d326ca116bc4eee609a4ca05d6a063ecd83bcb943a3c54c900982548ef3f2bdb` |
| `EV-S01-T04-088-lock-marker-probes.txt` | P1/P1b baseline, P2 forged marker ×12, P3 forged fd 9 ×8, P4, P5 SIGKILL orphan, P6 detached child, P7 other XDG (fake), P8 lock unlink, P9 marker `=0`. Two `pgrep` lines that matched the QA agent's shell are removed and the removal is noted | `76118c9e9f19c62d25bfeb8a4838d00415f7a95b35de776cf107fec76b825722` |
| `EV-S01-T04-089-lock-scope-real-docker.txt` | SEC-22 on real Docker, own project `aegissoc-sec11`, then teardown. The first cleanup `rc=2` was my harness's stray `sleep` holding lock A; this is recorded, and the retry is clean | `796ed669557da54908fcd50981e88f56009a1135b030f4b2198dbe16b48b7abc` |
| `EV-S01-T04-090-signals-regression.txt` | SEC-17/-18 signal matrix (6 runs) | `05bf56bca49f1e08c38a4094e5dd951acf97a6edd29c010107bc30f88188d5e6` |
| `EV-S01-T04-091-unit-tooling.txt` | 48 tooling unit tests on the renamed copy, `-v` | `bf57d809e6387c598e9b45724476d3933df883464055cef3ec5c16becf2a29ff` |
| `EV-S01-T04-092-mutants.txt` | 7 mutants of the fix, all killed | `987a4327b9b271f0b8d85e5bdec37fc12a76c237a3ffb959ab4ff4cf99083dcf` |
| `EV-S01-T04-093-harness.txt` | Fake `docker`/`uv`, both probe scripts with SHA-256, and the diff of the renamed copy | `c61e6c98211f0d00b417f9d9764cacc1565694ee05b71a5a2a5f14f0636a9087` |

EV-S01-T04-094 and -095 are unused. The probe copies, the mutant copies and their lock files stay in my session scratchpad. No `aegissoc-sec11` container, volume or network is left.

### Threat-model change proposals

None for `docs/THREAT_MODEL.md`. The harness is not product attack surface. Proposed wording for the protocol §6 note (maintainer's call): "Serialisation covers runs that share `XDG_RUNTIME_DIR`; runs with a private runtime dir must use their own compose project (S1-T04-SEC-22)."

### Verdict

| Task | Status | Critical/High | Medium | Open Low/Info |
|---|---|---|---|---|
| **S1-T04** | **No blocking findings** | **0** | **0** | Low: SEC-12 (partial, unchanged), **SEC-22 (new, pre-existing)**. Info: **SEC-23 (new)**, plus the items carried from earlier rounds. Fixed and closed: **SEC-19, SEC-20, SEC-21** (`413fea6`); SEC-16, -17 and -18 still hold |

**Blockers: no.** I recommend fixing SEC-22 before Sprint 1 closes (with S1-T12 at the latest), or at least documenting it, because the agent protocol makes private runtime dirs common. This review approves nothing. HC-3 and the merge stay with the maintainer.

## S1-T05 review (2026-11-25)

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | HEAD `e351396` plus the **uncommitted** S1-T05 change: `git diff` of `apps/api/src/aegissoc/core/errors.py`, `main.py`, `observability/health.py`, `tests/unit/core/test_core_errors.py` (and `docs/DECISIONS.md` D-12, `docs/sprints/SPRINT_01.md`), plus the untracked `tests/integration/test_health.py` and `tests/unit/observability/` |
| Date (UTC) | 2026-11-26T01:20Z to 2026-11-26T01:35Z (2026-11-25 local) |
| Environment | Python 3.12 (copy venv, `uv sync --frozen`, offline), FastAPI 0.165.0, Starlette 1.10.0, uvicorn 0.54.0, SQLAlchemy 2.1.9, asyncpg 0.32.0, redis-py 8.1.0; PostgreSQL 16.16 (`max_connections` 100, 3 reserved, no role connection limit), Redis 7.4 (`maxclients` 10000); Bandit 1.9.4; Gitleaks v8.30.1 (Makefile digest, `--network none`, repo mounted read-only) |
| Method | Static review of the diff against SECURITY.md, THREAT_MODEL.md, API_SPECIFICATION §1.3/§1.6/§2.1, D-12. Then probes on a copy of the working tree (`git ls-files -co --exclude-standard`) in my session scratchpad. The only changes in the copy: project rename `aegissoc-test` → `aegissoc-sec14` in the `Makefile` and in the `PROJECT` constant of `test_health.py` (diff in EV-043). Private `XDG_RUNTIME_DIR`. The **real factory** (`aegissoc.main:create_app --factory`) under real uvicorn on 127.0.0.1, against my own disposable stack. One probe used a separate factory (real `create_app` plus three probe routes that raise, collide or pass headers; it is not part of the product). Raw sockets only (no curl). The shared `aegissoc-test` stack and `aegissoc-qa*` were not touched. Torn down afterwards: 0 containers, volumes or networks for `aegissoc-sec14`, secrets dir removed, all probe servers stopped |
| Requirements / threats | AC-PLAT-09, AC-PLAT-10; SR-16, SR-18, SR-20, SR-21, SR-24, SR-35; T-14, T-22 (T-09 by analogy); D-12; open S1-T03-SEC-01/-02 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, **1 Medium**). **New:** S1-T05-SEC-01 (Medium, anonymous `/ready` fan-out: unbounded Postgres connections and Redis pool growth), S1-T05-SEC-02 (Low, the app runs without `configure_logging`, so the SR-18 JSON and redaction chain is inactive), S1-T05-SEC-03 to -06 (Info). S1-T03-SEC-01 is still open and is now reachable from every future route, because `create_app` installs the handlers (re-verified).

### File-bounds check

The source changes are `core/errors.py` (extension members plus the public `problem_response`), `main.py` (handlers, request-id middleware, health router, lifespan) and `observability/health.py`, together with their tests. The `errors.py` and `main.py` changes are covered by D-12 (2). There is no change to config, db, migrations, compose, CI, scanner configuration or dependencies. `uv.lock` and `pyproject.toml` are unchanged, and `redis` and `sqlalchemy` were already runtime dependencies.

### Task checks

| # | Question | Result |
|---|---|---|
| 1 | Information disclosure in the `/live` and `/ready` bodies and headers | **None found.** `/live` returns `{"status":"ok"}`. `/ready` returns the fixed check names plus `ok`/`fail` only (200), or problem+json with exactly `type,title,status,detail,instance,request_id,checks` (503). I tested 9 failure modes: paused PG, stopped Redis, both down, wrong PG password, wrong Redis password, unknown DB, unresolvable host, refused port, blackholed IP. No host, IP, port, version, driver name, role or exception text appeared in the body or headers (EV-032, -036; integration `test_responses_during_an_outage_contain_no_hostnames_or_versions` passes on my stack, EV-042). `Cache-Control: no-store` is set on 200 and 503. The header `server: uvicorn` comes from uvicorn, and the edge strips it in S1-T12 (`-Server`) |
| 2 | Logs | The probe logs `check`, `error_class` and `request_id`, never the message (EV-032, -036: `TimeoutError`, `ConnectionError`, `AuthenticationError`, `DBAPIError`, `gaierror`, `ConnectionRefusedError`, `ValidationError`). With synthetic wrong-password markers, neither password appears in the log or in the client `repr`/`str`: the engine URL renders `***` and redis-py renders `password=<REDACTED>`. `traceback.format_exception` of the driver errors also has no host (EV-037). **However**, the logger is never configured in the running app (see SEC-02) |
| 3 | Timing differences between failure modes | Refused, auth failure, unknown DB and DNS failure answer in about 5 ms. A hang (pause) or a blackhole answers in about 1003 ms (EV-032, -036). This reveals only the coarse class of failure ("rejecting" vs "not answering"), on top of which check failed, and the per-check name is already in the body by API_SPECIFICATION §2.1. It reveals no topology. → SEC-05 (Info, accept) |
| 4 | `problem_response` and the extension merge | A collision with any standard member (all 7 keys, including `errors`, which is excluded from the body when `None` but still reserved) raises `ValueError`. That reaches the client as the generic 500 with no detail. Verified over the wire: the `request_id` collision gives a 500 whose body has the real id and no "collide" text (EV-033). Keys are matched exactly, so `Request_Id` would pass as an extension. That is harmless, because it cannot replace a member. Extension values come only from code (`checks` from a fixed dict), and nothing from the caller reaches them. **But** the `headers` argument is passed straight to `JSONResponse`, so a caller can override `content-type`. Verified: `headers={"content-type": "text/html"}` produced `content-type: text/html` with the `detail` reflected. A caller-supplied `X-Request-ID` is correctly overwritten. → SEC-04 (Info, programming-only) |
| 5 | `X-Request-ID` validation, echo, header injection | `fullmatch [A-Za-z0-9-]{8,64}`. I sent short, 65-char, non-ASCII (`é`), literal `%0d%0a`, and `bad id!!` values. Each was replaced by a fresh UUIDv7 and never echoed. A VT/CR byte inside the header is rejected by uvicorn with 400 before the app sees it. With duplicate headers, the first wins. If the first is invalid, a fresh id is used (the second valid one is ignored), which is fine. A valid id is echoed on 200, 404, 405 and 503, and on the **500** (EV-031, -033). The id is bound into every app log line of the request (EV-032) |
| 6 | Middleware ordering vs the 500 handler and future S1-T09 middleware | The traceback in EV-033 shows the actual stack: `ServerErrorMiddleware` → FastAPI telemetry/body-limit → `RequestIdMiddleware` → `ExceptionMiddleware` → router. The request-id middleware is therefore **inside** the server-error layer, not "outermost" as the `main.py` comment says. The 500 still carries the same id in both body and header, because the middleware writes it into `scope["state"]` and `_problem_response` sets the header itself (verified, including a client-supplied id). The comment's instruction for S1-T09 ("add before this line, i.e. sit inside it") is correct: middleware added earlier sits inside `RequestIdMiddleware`, so a 413 built there gets the id from `send_with_id`. Info: correct the comment wording |
| 7 | 404/405/422/500 as problem+json | No stack trace, exception text or class in any body. A 404 with a query string (`?token=…`) gives `instance` without the query. A 405 keeps `Allow: GET`. HEAD and OPTIONS on the health routes return 405 (orchestrator probes must use GET; note for S1-T12). `instance` reflects the decoded path (`/<script>alert(1)</script>`) inside JSON with `application/problem+json`. That is not renderable, but `nosniff` (S1-T09) should still back it. The 404/405 problems carry no `Cache-Control: no-store` (SR-20; S1-T09 adds it app-wide). The 405 body uses `type …/bad-request`, `title "Bad request"`, `status 405`, a type/status mismatch caused by the `_slug_and_title` fallback (API_SPECIFICATION §1.3 has no 405 slug). Not a security issue; noted for the implementer. On stderr, the 500 still prints uvicorn's full traceback **with the exception message** (synthetic marker present 4×, EV-033). That is S1-T03-SEC-01, unchanged. The access log still records the query string (S1-T03-SEC-02, unchanged, EV-031) |
| 8 | Resource use of `/ready` (anonymous) | **Unbounded fan-out.** Every request opens a **new** Postgres connection (NullPool, TCP + SCRAM as `aegis_app`) and takes a Redis connection from an **unbounded** pool. Flood results (EV-034): 20 concurrent: fine. 60 concurrent: 61 `aegis_app` backends. **150 concurrent: 92 backends** (of 97 usable). A fresh `aegis_app` connection made at the same time, which is what the api pool does on first use or after a recycle, failed with **`TooManyConnectionsError`**, and `/ready` itself returned 503 `postgres: fail` for 55 of 450 requests. 300 concurrent: 223 of 900 returned 503, Redis also reported `fail`, and victim connections failed. Throughput was only 74 to 140 req/s, bounded by the SCRAM handshakes. Redis connections are **kept**: `connected_clients` 2 → 101, and the api's open fds grew 15 → 114 and did not shrink. If compose or the edge used `ready` for health (D-12 (4) leaves this open), an anonymous flood would also mark the api unhealthy, a self-inflicted outage. Recovery is clean: after a flood during a Postgres pause, 0 backends linger at any time up to 20 s after unpause (EV-035). The generic rate limiter is in S2-T02 (SPRINT_01 §S1-T09, audit R3), so nothing in Sprint 1 bounds this. → **SEC-01 (Medium)** |
| 9 | Probe credentials and secret files | The probe connects through `build_app_url`, as `aegis_app` with the app password file. It never touches the owner password. The Redis password comes from `Settings.redis_password` and is passed to the client, never put in the URL. `hide_parameters=True` is set. The probe engine has no `server_settings` timeouts, which is irrelevant for `SELECT 1` because the 1 s asyncio timeout bounds it (and asyncpg's `timeout=1` bounds the connect). The secret file is re-read only when `Settings()` is built again (see check 10). S1-T04-SEC-09 (the owner password is loaded if a runtime process is handed the file) still applies, because `Settings()` here is the same model |
| 10 | Config errors: startup vs first probe | With the lifespan on (the uvicorn default), a password in the URL, a forbidden query key, an empty file, a missing file or a missing `*_FILE` stops the process with exit 3, and the error message names the variable and never the value (`hide_input_in_errors`; marker 0 hits; EV-036). With `--lifespan off`, startup succeeds, `/live` returns 200, and every `/ready` returns 503 with `error_class=ValidationError`. `start()` caches only on success, so each probe re-runs `Settings()` and re-reads the secret files, which masks the misconfiguration. → SEC-03 (Info) |
| 11 | Tests | 91 unit tests (observability, `test_core_errors.py`, request-id) and the 5 integration tests in `test_health.py` pass on my copy and stack (EV-042). **But** `test_health.py` addresses containers by the hard-coded project `aegissoc-test`, while the DB under test comes from `AEGIS_TEST_PG_*`. A run against another stack would pause or stop the **shared** stack's Postgres and Redis. I had to rename it in my copy. → SEC-06 (Info, same family as S1-T04-SEC-22) |

### New findings

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T05-SEC-01 | **Medium** | `observability/health.py`: `ReadinessResources` / `_Clients` (NullPool engine, `Redis.from_url` with the default pool) and `ready()` | T-14 (application-level DoS), SR-35, SR-21 (limiter deferred to S2-T02), AC-PLAT-09 | An anonymous `GET /api/v1/health/ready` costs one new Postgres connection (SCRAM handshake) and one Redis connection, with no concurrency bound. At 150 concurrent requests, 92 `aegis_app` backends were open, a fresh app connection failed with `TooManyConnectionsError`, and `/ready` itself flapped to 503. At 300 concurrent, Redis also failed. Redis pool connections and api fds stay at their peak after the flood (EV-034). Exposure is limited by SR-24 (edge on 127.0.0.1), but a local process or a browser making cross-origin no-cors GETs to `https://localhost:8443` can still trigger it. Availability only, and it ends when the flood stops (EV-035) | **S1-T05 (recommended, small):** (a) single-flight. Concurrent callers await one in-flight `checks.run()`, optionally with a short result cache (≤ 1 s, which keeps AC-PLAT-09: 503 within 2 s, 200 within 5 s). This bounds Postgres and Redis to 1 connection each whatever the request rate. (b) Bound the probe's Redis client (`max_connections=1`/`2`, `BlockingConnectionPool` with timeout ≤ 1 s). **S1-T12:** do not proxy `/api/v1/health/*` (at least `ready`) from the edge to outside callers. Compose healthchecks run in-network (decide with D-12 (4)), or add a Caddy rate limit. Regression test: N=200 concurrent `/ready` → at most 1 to 2 probe backends in `pg_stat_activity`, and a parallel app connection succeeds |
| S1-T05-SEC-02 | Low | `main.py` `create_app` (and the future uvicorn entrypoint); `core/logging.py` `configure_logging` is never called in `src` (EV-038) | SR-18, T-22 | Under uvicorn the app logs through structlog's **default** configuration: `ConsoleRenderer`, not JSON, without `redact_sensitive` or `render_exception`. Verified: a `password=` key is printed in clear by default and dropped once `configure_logging()` runs. Today the only app log events (`health.check.failed`, `unhandled_exception`) carry fixed or validated values, so nothing sensitive is reachable yet (newlines are `repr`-escaped by the console renderer, so no log forging). It becomes material as soon as S1-T06 logs authentication events. No Sprint 1 task explicitly owns calling `configure_logging` | Call `configure_logging()` from the process entrypoint (an `aegissoc.asgi` module or `create_app` when not under test) and fix it together with S1-T03-SEC-01 (route stdlib/uvicorn logs through the same chain). Owner: implementer, S1-T09 or S1-T12 as the maintainer assigns. **Must close before S1-T06 merges.** Test: under real uvicorn, an app log line is JSON and a `password` key is redacted |
| S1-T05-SEC-03 | Info | `ReadinessResources.start()`; uvicorn command line (S1-T12) | AC-PLAT-09, SR-16 | When the lifespan does not run, a bad configuration does not stop the process. `/live` returns 200 and `/ready` returns 503 for ever, and every probe re-parses `Settings()` and re-reads the secret files (EV-036) | S1-T12: run uvicorn with `--lifespan on` explicitly (the Dockerfile `CMD` and compose). Optionally cache the failure, or build `Settings()` eagerly in `create_app` |
| S1-T05-SEC-04 | Info | `core/errors.py` `problem_response(..., headers=...)` / `_problem_response` | SR-20, AC-PLAT-10 | Caller headers can replace `content-type` (verified: `text/html` with the `detail` reflected, EV-033). Programming-only, because no route passes untrusted header names | At the next `errors.py` touch, drop or refuse `content-type` (and `content-length`) in `headers`, and default `Cache-Control: no-store` on problem responses (or leave that to S1-T09's app-wide header). Unit test |
| S1-T05-SEC-05 | Info | `HealthChecks._run_one` | T-22 | Failure-class timing oracle: about 5 ms for refused, auth, unknown DB or DNS failures, against about 1 s for a hang or blackhole (EV-032, -036). It adds nothing material beyond the per-check names that the API exposes by design | Accept. Optionally note it in T-22. SEC-01's cache would also flatten it |
| S1-T05-SEC-06 | Info | `tests/integration/test_health.py` `PROJECT = "aegissoc-test"` | Protocol §6 (a run never disturbs another run's stack); see S1-T04-SEC-22 | The test pauses or stops containers by the fixed project label while it tests whatever DB `AEGIS_TEST_PG_*` points at. A run from a renamed copy or another stack would pause the shared Postgres and stop the shared Redis under another agent's tests | Derive the project from the environment (for example, `test-db-env` exports `AEGIS_TEST_COMPOSE_PROJECT`), or resolve the container from `AEGIS_TEST_PG_HOST`. Fix with S1-T04-SEC-22 in S1-T12, or now in S1-T05 (cheap) |

Informational, no ID:
- The `main.py` comment "Request id outermost" is inaccurate: Starlette's `ServerErrorMiddleware` wraps it (check 6). Behaviour is correct, so only the wording needs fixing.
- The 405 problem has `type …/bad-request` with `status 405`. This is a contract nit for the implementer, not a security issue.
- HEAD/OPTIONS on the health routes return 405, so probes must use GET (S1-T12).
- 404/405 problems have no `no-store` or `nosniff` header (S1-T09).
- S1-T03-SEC-01 (traceback with the message on stderr) and S1-T03-SEC-02 (query string in the access log) are re-verified as still open. SEC-01 is now live for any route under `create_app`.

### Scanners (raw output in the evidence files)

- **Bandit 1.9.4**, `bandit -r src` on the copy: 1421 LOC, **0 issues** (0 Low, 0 Medium, 0 High), 0 `#nosec`. The changed files alone: 401 LOC, 0 issues. JSON in EV-040.
- **Gitleaks v8.30.1** (Makefile digest, `--network none`, read-only): working tree `dir /repo` (6.64 MB): **no leaks**. `dir /repo/apps/api/src`: no leaks. `git /repo` (47 commits): no leaks (EV-041). My own evidence files then tripped `generic-api-key` 29 times. All were false positives: UUIDv7 request ids after `request_id=` in app-log lines, and the synthetic `password=<word>-MARKER` exception marker. I replaced those values in EV-032, -033 and -043 with placeholders, and each file's header says so. A re-scan of the evidence directory then reported **no leaks**.
- Not run in this pass: Semgrep, pip-audit and Trivy. They are not requested for S1-T05, and they become CI stages in S1-T13. No dependency change.

### Evidence (repo, `qa/reports/sprint-01/evidence/`; not added to `MANIFEST.md`, which QA owns)

These files are written outside `docs/security/reviews/`, at the caller's request and following the S1-T04 review precedent.

| File | Content | SHA-256 |
|---|---|---|
| `EV-S01-T05-031-wire-responses.txt` | P1: raw-socket responses for live/ready/404/405/HEAD/OPTIONS, `X-Request-ID` cases, uvicorn log | `d13f00445feb3ba9ff317103ac9479c31e9c8ff52b099e97e3d113e66314e433` |
| `EV-S01-T05-032-outage-timing.txt` | P2: timing and bodies per outage, app log lines (request ids placeholdered) | `5c632f463801183c677d336d42269f4d38a22265643b8e994b3709b4baf6860e` |
| `EV-S01-T05-033-500-and-helper.txt` | P3: 500 path and request-id ordering, extension collision, caller headers; uvicorn stderr (S1-T03-SEC-01) | `681b3b3d49796c8f2c90b81845a1a2978916cfba4173ced1982f8bcc8a904cf1` |
| `EV-S01-T05-034-ready-flood.txt` | P4: anonymous flood vs `max_connections`, victim connections, Redis clients, api fds | `6bca930244df47700d9ef2561b72c94766847a590389cf7b84073e1e004dc887` |
| `EV-S01-T05-035-paused-flood.txt` | P5: flood during a Postgres pause; no lingering backends | `53951afe47ee186fe726344a01df52a022aab87d3aeb6aa863b37655c9e86a4c` |
| `EV-S01-T05-036-config-and-failure-modes.txt` | P6: startup config errors; 7 runtime failure modes, including `--lifespan off` | `b6b5a2f2c164fee4a4e108ce00d8343e8f8bae7b7277f38cd29ea29c47a6a817` |
| `EV-S01-T05-037-client-reprs.txt` | P7: engine/Redis `repr`, driver tracebacks with wrong passwords | `99ba45159d9adb17bf8c5c5877caaba3c0107e4b436b6f4ad5d3689f87e0db41` |
| `EV-S01-T05-038-logging-unconfigured.txt` | P8: default structlog output vs `configure_logging()`; `configure_logging` never called in `src` | `c98841e97201f58ffb6aec3a3c103f78c873d2ef549ee783d9d8797e1e201977` |
| `EV-S01-T05-039-bandit.txt` | Bandit text runs | `15cbc928adcf259b33611275cd7004103b39a4ea3c9cf755151a4bfcaab2c293` |
| `EV-S01-T05-040-bandit.json` | Bandit JSON (`src`) | `47c4f52a796d77c2ef574ebfc764300584305972e3e83c4c30c7830c78d03d50` |
| `EV-S01-T05-041-gitleaks.txt` | Gitleaks working tree, `src`, history | `ab60f58aaf6b848039c8c3e2e81c882359d6f0060d5bfc05558031bc11a92b6d` |
| `EV-S01-T05-042-tests.txt` | 91 unit tests and 5 integration tests (`test_health.py`) on `aegissoc-sec14` | `f4564a465db74ec94ee0d4f5cc4c6e699fe5f0d55024ddc256be43897c8e6a40` |
| `EV-S01-T05-043-harness.txt` | All probe scripts with SHA-256, copy-vs-tree diff (renames only), teardown counts | `1d6c896cc95bf621472165ec67fe2b1f8ab88e965624fa836bd8bdc4f97eb796` |

EV-S01-T05-044 and -045 are unused.

### Threat-model change proposals (not applied)

- **T-14:** add "anonymous readiness endpoint fan-out (one DB connection and one Redis connection per request)" as a concrete instance. Mitigations: single-flight or cache in the app (S1-T05-SEC-01), no external exposure of `/health/*` at the edge (S1-T12), the generic limiter (S2-T02). Test: the proposed regression above (in TC-PERF-02 or a new TC-PLAT case).
- **T-22:** add "readiness failure-class timing" as accepted residual (S1-T05-SEC-05), and "logger not configured at runtime" as a control gap until SEC-02 is closed (TC-SEC-20 addition: under real uvicorn, app log lines are JSON and redacted).

### Verdict

| Task | Status | Critical/High | Medium | Open Low/Info |
|---|---|---|---|---|
| **S1-T05** | **No blocking findings** | **0** | **1** (SEC-01) | Low: **SEC-02**. Info: **SEC-03, -04, -05, -06**. Carried and re-verified still open: S1-T03-SEC-01 (now reachable from every route under `create_app`), S1-T03-SEC-02 |

**Blockers: no** (nothing is High or above). I recommend fixing SEC-01 in S1-T05 before the PR (single-flight plus a bounded Redis pool is a few lines), and in any case before Sprint 1 closes, with the edge exposure decided in S1-T12. SEC-02 must close before S1-T06 merges. This review approves nothing. QA validation, HC gates and the merge stay with the maintainer.

## S1-T05 re-verification (2026-11-25)

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | HEAD `e351396` plus the **uncommitted** S1-T05 change after the fix round: `core/errors.py` (owned framing headers, `problem_response` status restriction), `observability/health.py` (single-flight `HealthChecks.run()`, `RESULT_CACHE_SECONDS = 0.5`, `asyncio.shield`, `REDIS_MAX_CONNECTIONS = 2`), `main.py` (comment), `tests/integration/test_health.py` (`AEGIS_TEST_PROJECT` + host match), unit tests. SHA-256 of the three source files in EV-066 |
| Date (UTC) | 2026-11-26T02:20Z to 2026-11-26T02:52Z (2026-11-25 local) |
| Environment | Python 3.12, FastAPI 0.165.0, uvicorn 0.54.0, SQLAlchemy 2.1.9, asyncpg 0.32.0, redis-py 8.1.0; PostgreSQL 16.16 (ssl off, `max_connections` 100), Redis 7.4; Bandit 1.9.4; Gitleaks v8.30.1 (Makefile digest, `--network none`, read-only) |
| Method | Attack-driven re-test on a copy of the working tree (`git ls-files -co --exclude-standard`) in a new scratchpad subdirectory. Compose project `aegissoc-sec15`, new private `XDG_RUNTIME_DIR`. The only change in the copy is the project rename in the `Makefile` (diff in EV-066). `test_health.py` needed no rename this round. The **real factory** ran under real uvicorn on 127.0.0.1. A second instance reached Postgres through a **stall proxy** I wrote (EV-066). It forwards the Postgres protocol and can freeze the peer at chosen protocol points. A probe factory (real `create_app` plus two header routes; not product code) ran on its own port. Floods, observers and victims each ran in **separate processes**, so client-side event-loop starvation is not mistaken for server behaviour. `aegissoc-test` was not used. `aegissoc-qa15` (QA, running) was not touched. The stale `aegissoc-qa10` was only listed. Everything was torn down (EV-080) |
| Requirements / threats | AC-PLAT-09, AC-PLAT-10; SR-16, SR-18, SR-20, SR-35; T-14, T-22; D-12; S1-T05-SEC-01..06 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High). **SEC-01 is fixed for S1-T05**: the fan-out is gone. **But the fix introduces S1-T05-SEC-07 (Medium).** The shared round is not bounded in time. A Postgres peer that freezes inside the probe's cleanup (ROLLBACK/close) leaves `/ready` with **no answer for any caller** for as long as the freeze lasts. I reproduced it with a real `docker pause` (EV-070). SEC-04: fixed for every problem+json path, with an Info residual in the bodyless branch (SEC-08). SEC-06: fixed. No regressions.

### SEC-01 by attack (fan-out)

| # | Probe | Result |
|---|---|---|
| 1 | 20 / 150 / 300 / 600 concurrent `/ready` × 3 waves (EV-067) | **All 200.** Peak api probe backends in `pg_stat_activity` (sampled every 5 ms): **≤ 1** at every level (previous round: 92 at 150). Probe sessions opened: 2 to 11 per flood, about 1 to 2 per second, whatever the request rate. Redis `connected_clients` (api): **1** before, at peak and after. `total_connections_received` grew by 1 to 4. api open fds: the peak equals the number of HTTP client sockets (36 / 166 / 315 / 616), and they return to the **15 baseline** after every flood (previous round: they stayed at 114) |
| 2 | Normal app connection during the flood | A fresh `aegis_app` connection + `SELECT 1` every 20 ms, **in its own process**, during the 600-way flood: **718/718 OK, worst 23 ms**. The in-loop victim's 2 `TimeoutError`s at 600 were starvation of my client's event loop (it shares the loop with 600 httpx requests), not server behaviour |
| 3 | Flood while a dependency is paused (EV-068) | 200 loops for 6 s with Postgres paused, then the same with Redis paused: **every response 503**, none hangs. Each of about 450 requests per run carried its own `X-Request-ID`. **0 mismatches** between the sent id, the header and the body `request_id`. After unpause, the first 200 came after 0.02 s (PG) and 0.44 s (Redis). 0 api backends and 1 Redis client up to 18 s later. A sequential observer in its own process saw the outage **about 1.1 s after `docker pause` completed** (wall-clock aligned, budget 2 s) and 200 on the first request after unpause, with and without a parallel 200-way flood |
| 4 | Cancellation storms (EV-071) | 100 loops that disconnect after 2 ms (1136 abandoned requests) during healthy operation: a parallel observer got **6963/6963 200, max 26 ms**. A disconnect never cancels or disturbs the shared round (`asyncio.shield` works) |
| 5 | Cached result served to the wrong caller / leakage | The cache holds only `{check: ok/fail}`, which is the same for every caller by design. `request_id`, `instance` and the headers are built per request, so the id check in #3 found 0 mismatches. Each caller gets a **copy**: mutating the dict returned to one caller does not change the next caller's result (EV-072 §1). Nothing caller-specific or secret is cached |
| 6 | Roles | Only `aegis_app` client backends during a 200-way flood (EV-076). The probe still uses `build_app_url` and the app password file |

**SEC-01 status: Fixed for S1-T05 (closed for this task).** Residual, as the maintainer decided (SPRINT_01 §S1-T12): do not expose `/api/v1/health/*` at the edge, or rate-limit it there. The generic limiter stays in S2-T02. Note: the bound holds only while each round ends. See SEC-07.

### New finding found by attack: the shared round can wedge (S1-T05-SEC-07)

I froze the Postgres peer at defined protocol points (stall proxy, EV-069). Each probe connection receives 4 `ReadyForQuery` messages: after authentication, after the dialect's per-connection setup, after `SELECT 1` (implicit BEGIN) and after `ROLLBACK`.

| Peer behaviour | `/ready` (sequential observer + 50-way flood, 12 s) |
|---|---|
| Blackhole (accepts TCP, never answers; like a paused postmaster) | 503 within **1010 ms**. Correct |
| Freezes after authentication, before any query (`stall-Z1`) | 503, but after up to **3010 ms**. The 1 s timeout fires, then SQLAlchemy's shielded `terminate()` → `close(timeout=2)` runs. That exceeds the AC-PLAT-09 2 s budget |
| Freezes after answering `SELECT 1` (`stall-Z3`), after ROLLBACK (`stall-Z4`), or never sends FIN (`nofin`) | **No answer to anyone.** The observer and all 50 flood clients hit their 30 s client timeout. Recovery came only when the peer socket closed: one 0.5 s window of 503, then 200 |
| **Real Postgres** `docker pause` landing between `SELECT 1` and ROLLBACK (the proxy only widens the window to 0.6 s; EV-070) | **No answer for the whole 30 s pause**, for every caller. Control run, where the pause lands between probes: 503 in about 1 s throughout |

Cause (EV-072): in `ReadinessResources._postgres`, the `async with engine.connect()` exit is `AsyncConnection.__aexit__` → `_run_to_completion(self.close())`. SQLAlchemy 2.1 deliberately shields this, and re-raises a cancellation only after `close()` finishes. The asyncpg adapter's `close()` runs `rollback()` and then `asyncpg.Connection.close()` with **no timeout**. So `asyncio.timeout(1.0)` in `_run_one` cannot end a probe whose cleanup is blocked. A DB-free reproduction with the real `HealthChecks` class and a shielded fake check shows every caller waiting for the one uncancellable round (4 s), not for the timeout. Before the fix, such a hang held only the unlucky request, and new requests opened new connections and got 503 in about 1 s. With single-flight, **one stuck probe is a stuck endpoint**.

Side effects measured: during a wedge, every abandoned anonymous request leaves a parked handler. About 4,360 abandoned requests (100 loops, 100 ms client timeout, 40 s) added **about 4 MB RSS** (about 1 KB each, linear in the request count while the wedge lasts), and fds returned to baseline (EV-071). Graceful shutdown also blocks: 15 s after SIGTERM uvicorn was still "Waiting for connections to close", and it exited only when the peer went away (EV-072 §3). A compose stop grace period would SIGKILL it. The unit test `test_worst_case_timing_fits_the_acceptance_budget` checks only `0.5 + 1.0 ≤ 2` and assumes that a round ends at the timeout. No test uses a check that resists cancellation.

### SEC-04 and SEC-06

| Item | Result |
|---|---|
| `problem_response` (EV-073) | `content-type`, `CONTENT-TYPE`, `Content-Length` and `X-REQUEST-ID` in `headers`, and statuses 200, 302, 399 and 600, all raise `ValueError` → generic 500 with no detail. `X-Request-ID` is the caller's valid id. Allowed headers (`X-Extra`, `Cache-Control`) pass. **Fixed** |
| Handlers with `HTTPException(headers=…)` for problem statuses 400, 401, 404, 418, 429 and 503 | The caller's `Content-Type`, `CONTENT-LENGTH` and `x-Request-Id` are dropped. The body is problem+json, with exactly one `X-Request-ID` (the request's), and `X-Extra` is kept. **Fixed** |
| Bodyless branch of `_handle_http_exception` (204, 304, 1xx) | The filter is **not** applied: `content-type: text/html` and `content-length: 3` are emitted. uvicorn then raises "Response content shorter than Content-Length" and closes the connection. I saw no desync, and `X-Request-ID` stays single and correct. `HTTPException(100)` is sent as a final `100 Continue`. → SEC-08 (Info) |
| Header name with trailing whitespace (`"Content-Type "`) | Passes the `k.lower()` filter. uvicorn refuses the name ("Invalid HTTP header name.") and drops the connection without a response. Not exploitable. Part of SEC-08 |
| SEC-06 (EV-074) | `AEGIS_TEST_PROJECT=aegissoc-qa10` (a stale, **exited** stack, chosen so that a broken guard could not pause anything running) against my PG host: **6 errors, "refusing to pause or stop it"**, raised in the `Stack` fixture before any `docker` mutation. Default `aegissoc-test` (absent): fails closed with "expected exactly one postgres container … got 0". With `AEGIS_TEST_PROJECT=aegissoc-sec15`: **6/6 pass**, including the new burst test. **Fixed** |

### Regressions of what held last round

| Check | Result |
|---|---|
| Leakage (EV-076) | `/live`, `/ready` 200/503, 404, 405, HEAD and OPTIONS are unchanged. The 503 during a blackhole has exactly `type,title,status,detail,instance,request_id,checks`, with `Cache-Control: no-store`. No host, port, driver, version or exception text. The log carries the check name and exception class only |
| `X-Request-ID` | Unchanged: valid ids are echoed. Short, 65-char, non-ASCII, `%0d%0a` and `bad id!!` are replaced by a fresh UUIDv7. VT inside the header → uvicorn 400. With duplicates the first wins. The id is echoed on 503 and 404 |
| Credentials | `aegis_app` only (EV-076). The Redis password is still passed out-of-URL |
| Startup on a bad config (EV-077) | Password in URL, forbidden query key, missing, empty or unset `*_FILE`: **exit 3** in each case. The value never appears. The missing-file message shows the path, as before |
| New constants / helper | `REDIS_MAX_CONNECTIONS = 2` is never approached (1 connection). An over-cap pool would raise and be reported as `fail`, not block. The status restriction is verified (above). After a Redis restart the first round fails once on the dead pooled connection, then recovers within one 0.5 s window. That is within the budgets, so no ID |
| Tests (EV-074, -075) | Unit: 457 passed with the unmodified Makefile. The 10 tooling failures with the renamed copy Makefile are caused by the rename. Health + errors unit tests: 84 passed. Integration `test_health.py`: 6 passed on `aegissoc-sec15` |

### New findings

| ID | Severity | Location | Ref | Finding | Fix suggestion |
|---|---|---|---|---|---|
| S1-T05-SEC-07 | **Medium** | `observability/health.py` `ReadinessResources._postgres` (`async with engine.connect()`) together with `HealthChecks.run()` single-flight; `_run_one` relies on cancellation | T-14 (availability), SR-35, AC-PLAT-09 | The probe's wall-clock bound is not enforced. SQLAlchemy runs the connection close to completion despite cancellation, and the asyncpg close/rollback has no timeout. A Postgres peer that freezes after answering (real `docker pause` in the close window, EV-070), or that never sends FIN, makes the **shared** round hang, so `/ready` answers **nobody** until the peer resumes or the socket dies (no TCP keepalive, so possibly indefinitely). A freeze right after authentication gives 503 only after about 3 s (budget 2 s). While it lasts, anonymous requests accumulate as parked handlers (about 1 KB each, EV-071), and graceful shutdown blocks. Not anonymously triggerable: it needs a dependency or network fault at an unlucky moment, so it does not block. But it is a regression introduced by the SEC-01 fix, under exactly the failure readiness exists to report. Why Medium and not Low: endpoint-wide and unbounded in time, against a per-request hang before the fix | **S1-T05 (recommended before the PR), implementer.** (a) Make `_run_one` enforce the bound: run the check as a task, `asyncio.wait({task}, timeout=…)`; on timeout, `task.cancel()` and return `"fail"` **without awaiting it** (keep a reference, consume its exception in a done-callback). Allow at most one outstanding abandoned probe per check: while one still runs, report `fail` immediately. That keeps the SEC-01 bound (≤ 2 Postgres connections). (b) Make the probe itself cancellable: raw `asyncpg.connect(timeout=…)`, `fetchval("SELECT 1", timeout=…)`, and in `finally` `conn.terminate()` (no graceful round trip), or `close(timeout=…)` with a `terminate()` fallback. This avoids the shielded `AsyncConnection` exit and the implicit ROLLBACK. (a) and (b) together are best. **Tests:** unit, a check whose cleanup ignores cancellation → `run()` returns `fail` within timeout + ε, and a second caller does not wait for the stuck task. Integration, a stall proxy or fake server that stops answering after the query, and after auth → 503 within 2 s. Replace the arithmetic-only budget test. **S1-T12:** uvicorn `--timeout-graceful-shutdown` and the compose `stop_grace_period` |
| S1-T05-SEC-08 | Info | `core/errors.py` `_handle_http_exception`, bodyless branch (`status in {204, 205, 304}` or `< 200`): `{**(exc.headers or {}), "X-Request-ID": …}` | SR-20, AC-PLAT-10 | SEC-04 residual. Caller `Content-Type`/`Content-Length` from `HTTPException.headers` are still emitted on 204/304/1xx. uvicorn then aborts the response on the length mismatch (EV-073). A header name with trailing whitespace passes the `k.lower()` filter, and uvicorn drops the connection. `HTTPException(100)` becomes a final `100 Continue`. Programming-only, because no route passes untrusted header names | At the next `errors.py` touch: apply the same `_OWNED_HEADERS` filter in the bodyless branch, normalise names with `.strip().lower()`, and map `status < 200` to a 500 problem instead of a 1xx final response. Unit tests |

### Status of the earlier findings

| ID | Status |
|---|---|
| S1-T05-SEC-01 (Medium) | **Fixed for S1-T05 / closed for this task** (above). Residual edge exposure / rate limit → S1-T12 (maintainer), generic limiter S2-T02. Its time bound depends on SEC-07 |
| S1-T05-SEC-02 (Low) | **Deferred by the maintainer to S1-T09, before S1-T06 merges.** Re-confirmed open: `configure_logging()` is still never called in `src` |
| S1-T05-SEC-03 (Info) | **Deferred to S1-T12** (`--lifespan on`). Partly mitigated: with single-flight and the cache, `Settings()` re-parsing under `--lifespan off` is bounded to one round per window instead of one per request |
| S1-T05-SEC-04 (Info) | **Fixed** for `problem_response` and the problem+json handlers (all case variants). Residual → SEC-08 (Info) |
| S1-T05-SEC-05 (Info) | Accepted, unchanged. The cache flattens it for callers inside a window, but the first caller of each round still sees the failure-class timing |
| S1-T05-SEC-06 (Info) | **Fixed** (EV-074) |
| S1-T03-SEC-01 (Medium) | **Deferred to S1-T09, before S1-T06 merges.** Re-confirmed open: 12 "Exception in ASGI application" tracebacks on stderr with the exception message in this run (`srv-hdr` log, EV-073) |
| S1-T03-SEC-02 (Low) | S1-T12. Re-confirmed: the access log still records `?token=SECRETQ` |

### Scanners (raw output in the evidence files)

- **Bandit 1.9.4**, `bandit -r src` (copy; src byte-identical to the working tree): 1460 LOC, **0 issues**, 0 `#nosec`. The three changed files: 439 LOC, 0 issues. Text in EV-078, JSON in EV-079.
- **Gitleaks v8.30.1** (Makefile digest, `--network none`, repo mounted read-only): `dir /repo` (7.25 MB): **no leaks**. `dir /repo/apps/api/src`: no leaks. `git /repo` (47 commits): no leaks (EV-080). My 15 new evidence files scanned on their own afterwards: **no leaks**. UUIDv7 request ids in EV-072 and EV-076 are replaced by `<uuidv7>`, and the scratchpad path by `<scratchpad>`. Synthetic markers are `SYNTHMARK` / `SECRETQ` only.
- Not run: Semgrep, pip-audit, Trivy. They are not requested, there is no dependency change (`uv.lock` and `pyproject.toml` are unchanged), and they become CI stages in S1-T13.

### Evidence (repo, `qa/reports/sprint-01/evidence/`; not added to `MANIFEST.md`, which QA owns)

These files are written outside `docs/security/reviews/` at the caller's request, as in earlier rounds.

| File | Content | SHA-256 |
|---|---|---|
| `EV-S01-T05-066-tree-and-harness.txt` | Tree under test, versions, file hashes, copy-vs-tree diff, all probe scripts with SHA-256 | `fce1ae8b27f082c9e399c0b503064b0747bfe87b443a0c20e60603508a261c54` |
| `EV-S01-T05-067-ready-flood.txt` | Floods 20/150/300/600: backends, sessions, Redis clients, fds, victims | `69c01e0f83e3bd07c6eda7e1f6209ae4bd97c96e734a243237cba4eefd5474c4` |
| `EV-S01-T05-068-paused-flood.txt` | Floods during PG/Redis pause, per-caller id check, observer timelines | `5da364ea953076d43e49c17bf570c35159048351a60d7c6f4e483094b51937bb` |
| `EV-S01-T05-069-stall-scenarios.txt` | Stall proxy: hold, stall-Z1/Z3/Z4, nofin, release | `7d21fe65e96e6150c145202db5f04ddb18fa9921bddc18211b819098d3cdc32f` |
| `EV-S01-T05-070-real-pause-in-close-window.txt` | Real Postgres pause between SELECT 1 and ROLLBACK, plus control | `9fbf04880cd4bb3ba70127e892f22b4f26f4f73dd1ca5f06bbdf52ea84e20f03` |
| `EV-S01-T05-071-cancellation-storms.txt` | Disconnect storms: during a wedge and when healthy | `a3934301959c702bba7af4c8effd0dfccd1c917178bb4a65d2b7bed311bf74a3` |
| `EV-S01-T05-072-mechanism-and-shutdown.txt` | DB-free reproduction, SQLAlchemy/asyncpg source excerpts, graceful-shutdown block | `24bc34f978e62ae87ee9bcc36658e8ef9a099ec9e46c804c23992148572f019b` |
| `EV-S01-T05-073-framing-headers.txt` | SEC-04 wire probes: helper, handlers, bodyless branch, whitespace name | `fa15d057b2d91e4ebf64342f6a7f485dc208fad232ba8170fe708268160a2d54` |
| `EV-S01-T05-074-sec06-and-integration.txt` | SEC-06 refusal runs; integration 6/6 on `aegissoc-sec15` | `85e0e4a0d4659d0740ad3e0d9648116406d9e28e2ad8d9c4d9e9f368c6eff32d` |
| `EV-S01-T05-075-unit-tests.txt` | Unit runs (renamed vs unmodified Makefile), health/errors subset | `3ed2759bf58b498de0c3e6d0f8adab053224b50266bfc7646d12934e0b864cce` |
| `EV-S01-T05-076-wire-regressions.txt` | P1 rerun, 503 during a blackhole, roles under a flood, transient Redis fail | `9b053de535a59e5ab075091e2a01ca8b407ad34358a1c3a3638c1f0d893ce1b8` |
| `EV-S01-T05-077-startup-config.txt` | Bad-config startup: exit codes, marker hits | `9886981b6c1f7ef1ac176740d11bef116987ae975c53c72b4a7a7d8067edd0d2` |
| `EV-S01-T05-078-bandit.txt` | Bandit text | `92ef617083e0e13fad50e7903ff5dc404da9c182e1cdb1d667cbd0a6b8f09cf7` |
| `EV-S01-T05-079-bandit.json` | Bandit JSON (`src`) | `61999a39d5d38ab0703ba6a0f632a02280ca4852a75923c5bb20e960c0b800b4` |
| `EV-S01-T05-080-gitleaks-and-teardown.txt` | Gitleaks working tree / src / history; teardown counts | `9893f7c8c03fef1dd8bb1f6e1d6f4a8cfb73687314633b05acbf6a9626078810` |

### Threat-model change proposals (not applied)

- **T-14:** update the readiness instance proposed last round. Mitigated in the app by single-flight + cache + bounded Redis pool (SEC-01). Add "a dependency that stops answering mid-session can stall the shared readiness round. Mitigation: hard wall-clock bound per probe that does not depend on cancellation, and at most one abandoned probe per check" (SEC-07). Test: a stall-proxy / non-cooperative-check case in TC-PLAT-07.
- **T-22:** no change from last round (SEC-05 accepted).

### Verdict

| Task | Status | Critical/High | Medium | Open Low/Info |
|---|---|---|---|---|
| **S1-T05** | **No blocking findings** | **0** | **1 new** (SEC-07). SEC-01 fixed for this task | Info: **SEC-08** (new), SEC-05 (accepted). Deferred by the maintainer: SEC-02 and S1-T03-SEC-01 → S1-T09 (before S1-T06 merges); SEC-03 and the SEC-01 edge residual → S1-T12; S1-T03-SEC-02 → S1-T12 |

**Blockers: no** (nothing is High or above). I recommend fixing SEC-07 in S1-T05 before the PR. It is a regression introduced by the SEC-01 fix, and the fix is local to `health.py` with a unit test. If the maintainer prefers to defer it, it needs an owner and a deadline before Sprint 1 closes. This review approves nothing. QA validation, HC gates and the merge stay with the maintainer.

## S1-T05 re-verification 2 (2026-11-26)

| Field | Value |
|---|---|
| Branch | `feat/S1-T04-db-migrations` |
| Commit | HEAD `e351396` plus the **uncommitted** S1-T05 change after fix round 2: `observability/health.py` (raw asyncpg probe with per-step timeouts and `terminate()`, wall-clock bound via `asyncio.wait` that abandons a stuck probe, at most one abandoned probe per check, bounded `aclose`), `core/errors.py` (owned-header filter in the bodyless branch, `strip().lower()` names, whitespace names dropped, `< 200` → 500 problem), and their tests. SHA-256 of the six files in EV-150 |
| Date (UTC) | 2026-11-27T01:40Z to 2026-11-27T02:00Z (2026-11-26 local) |
| Environment | Python 3.12, asyncpg 0.32.0, FastAPI 0.165.0, uvicorn 0.54.0, redis-py 8.1.0, SQLAlchemy 2.1.9; PostgreSQL 16 and Redis 7.4 from the test overlay (ssl off); Bandit 1.9.4; pip-audit (copy venv); Gitleaks v8.30.1 (Makefile digest, `--network none`, read-only) |
| Method | Attack-driven re-test on a copy of the working tree (`git ls-files -co --exclude-standard`) in a new scratchpad subdirectory (`sec16`). Compose project `aegissoc-sec16`, new private `XDG_RUNTIME_DIR`. The only change in the copy is the project rename in the `Makefile` (diff in EV-150). The six S1-T05 files are byte-identical to the working tree. The **real factory** ran under real uvicorn on 127.0.0.1: one instance direct, one through a rewritten **stall proxy** that freezes the Postgres peer at chosen protocol points, and one probe factory for the headers (not product code). Floods, observers and bursts each ran in their own processes. Real `docker pause` was used for Postgres and Redis. `aegissoc-qa16` (QA, running) and the stale `aegissoc-qa10` were not touched. Torn down afterwards (EV-164) |
| Requirements / threats | AC-PLAT-09, AC-PLAT-10; SR-16, SR-18, SR-20, SR-35; T-14, T-22; D-12; S1-T05-SEC-01..08 |
| Producer | security-reviewer agent |

**Status: No blocking findings** (0 Critical, 0 High, 0 Medium open for this task). **SEC-07 is fixed**: every reproduction from the last round now answers 503 in at most about 1 s, the old wedge point no longer delays `/ready` at all, parked handlers no longer accumulate, and shutdown is bounded. **SEC-08 is fixed.** **SEC-01 stays fixed**, and its bound now also holds in time. No new finding needs an ID. There are three Info notes below.

### SEC-07: reproductions

The stall proxy confirms how a raw asyncpg probe uses the protocol. `ReadyForQuery` #1 ends authentication, and #2 answers `SELECT 1`. After that, `terminate()` sends nothing, so there is no ROLLBACK or close handshake left to freeze in.

| # | Probe | Last round | This round |
|---|---|---|---|
| 1 | Blackhole (`hold`) (EV-151) | 503 in 1010 ms | **503 throughout, observer max 807 ms**; recovery on the first request after release |
| 2 | Freeze in the middle of authentication (`stall-first`, new) | — | **503 throughout, max 806 ms** |
| 3 | Freeze after auth: the query is sent and never answered (`stall-Z1`) | 503 after up to 3010 ms (over budget) | **503 throughout, max 812 ms**. The asyncpg CancelRequest connection opened after the 0.8 s query timeout is closed with the probe |
| 4 | Freeze right after answering `SELECT 1` (`stall-Z2`, the old wedge point); `nofin` | **No answer to anyone** for the whole hold | **200 throughout, observer max 16 ms.** The probe already has its answer and `terminate()` never waits on the peer |
| 5 | Real `docker pause` of Postgres under an observer and a 50-way flood, 15 s (EV-152) | 30 s with no answer when the pause hit the close window | 503 is reported **≤ about 0.93 s after `pause-done`** (wall-clock aligned), observer max 804 ms. 200 resumes within about 0.1 s of unpause. api sockets to Postgres: **≤ 1** at every sample |
| 6 | Real pause landing **between auth and query** (proxy holds the query bytes for 0.6 s, pause issued in that window) | — | Same shape: 503, **max 809 ms**, ≤ 1 socket, fds back to baseline |
| 7 | Real pause of Redis, 15 s | — | 503, **max 1004 ms**, recovery 0.09 s after unpause; ≤ 1 Redis socket |
| 8 | Burst during a freeze: 20/150/300/600 simultaneous raw-socket requests × 3 waves (EV-153) | — | **All 503, worst 1030 ms at 600** (p50 62 to 981 ms). Peak sockets to dependencies **2** (1 pooled Redis + 1 probe). fds 614 at peak (HTTP clients), **15 baseline** one second after the last wave |
| 9 | Cancellation storm during a freeze: 100 loops, 100 ms client timeout, 30 s (EV-154) | +4 MB RSS for ~4,360 abandoned requests (handlers parked) | **4,200 abandoned, RSS flat** (101,932 kB before and after). A parallel observer got **10,551/10,551 503, max 804 ms**. fds back to 15 |
| 10 | Graceful shutdown (SIGTERM) during a freeze (EV-155) | Still waiting 15 s after SIGTERM | **0.20 s** (PG paused + 50-way flood), **0.68 s** (PG paused, one request in flight: it still got its 503 first), **0.20 s** (stall-Z1 + flood). "Application shutdown complete", no traceback |

In-process with the real classes (EV-157):

- A check that **ignores cancellation for 3 s**, 30 rounds × 200 concurrent callers with a quarter of the callers cancelled, cache 0: worst round **1003 ms**, **at most 1** abandoned probe, and **at most 1 concurrent invocation** of the stuck check. Later rounds report `fail` at once (`ProbeStuck`) and start nothing. Once the probe ends, it is reaped (abandoned 0) and the next round probes again.
- The real `ReadinessResources` against a paused Postgres, 40 rounds × 100 callers with random cancellation: worst round **806 ms**. **No probe is ever abandoned**, because asyncpg's own 0.8 s step timeout fires before the 1.0 s bound and `terminate()` unwinds at once. fds stay bounded (7 → 8 → 7), 0 sockets left to :5432.
- `aclose()` with a probe in flight on a frozen peer: **2 ms**, and fds are back to baseline one second later. `HealthChecks.aclose(0.5)` with a non-cooperative probe returns at once. Its callers get `CancelledError`, which happens only at shutdown.

The unit tests now include the cases I asked for: a probe that ignores cancellation fails within timeout + ε, at most one abandoned probe per check, exceptions are consumed, and `aclose` stays bounded with a stuck probe. The integration tests now cover a frozen peer at three points and a peer that freezes after answering. **9/9 pass** on `aegissoc-sec16` (EV-160).

**SEC-07 status: Fixed.** The S1-T12 item (uvicorn `--timeout-graceful-shutdown` and compose `stop_grace_period`) is now only defence in depth, not a condition for closing this finding.

### SEC-01: fan-out (regression check, EV-156)

Healthy stack, 20/150/300/600 concurrent × 3 waves: **all 200**. Peak api probe backends **≤ 1**. Redis clients: 1 per api instance, unchanged before, at peak and after (`total_connections_received` +0 to +3). api fds peak at the number of HTTP client sockets (36/166/316/616) and **return to the 15 baseline** after every flood. A separate-process victim opening a fresh `aegis_app` connection every 20 ms during the 600 flood: **395/395 OK, worst 15 ms**. Throughput and latency match the last round (client-bound). Rows 5 to 9 above show the bound also holds during a freeze. **SEC-01 status: Fixed for S1-T05** (edge residual → S1-T12, as decided).

### New asyncpg probe: review

| Item | Result |
|---|---|
| Credentials (EV-158) | Synthetic password marker in the password file, against the real server (wrong password), a refused port, and `ssl=require`/`verify-full` against an ssl-off server. The marker is **absent** from the log output, from `str`/`repr`/full traceback of the raised exception (`InvalidPasswordError`, `ConnectionRefusedError`, `ConnectionError`, `ClientConfigurationError`), from `repr`/`str` of the URL (`***`), and from `repr`/`vars` of `ReadinessResources`, `_Clients` and `HealthChecks`. The log carries the check name and exception class only. The real throwaway passwords appear in **none** of the server logs. No "never retrieved" or "Task was destroyed" lines. The password is passed to `asyncpg.connect` as a keyword, never as a DSN string |
| ssl allow-list | The kwargs passed to asyncpg are `host, port, user, password, database, ssl, timeout`, with `ssl` taken verbatim from the validated URL (`'verify-full'` in the spy). `ssl=require` and `ssl=verify-full` against a plaintext server **fail closed** (no fallback). `ssl=disable/prefer/allow`, a repeated `ssl`, and `sslmode=disable` are all refused by `Settings()`. Without an `ssl` key, asyncpg's default applies, exactly as on the previous SQLAlchemy path (no change in exposure) |
| `terminate()` | 20 connect/terminate cycles: the socket fd is released and `ss` shows 0 sockets to :5432 immediately (`is_closed()` true). With a query pending on a **paused** server, the socket is gone 50 ms after `terminate()` and the pending query fails with `ConnectionDoesNotExistError`. `terminate()` also cancels asyncpg's CancelRequest tasks (`_clean_tasks`, source read in the venv) |
| Abandoned tasks | Bounded at one per check under 200-way concurrency with cancellation (above). They are kept by a strong reference and reaped by a done-callback that consumes the exception. An abandoned non-cooperative probe holds at most its own resources. With the real probes, none is abandoned in practice. For Redis, one abandoned ping plus one new ping fit the pool cap of 2, and I saw no `fail` caused by pool exhaustion |
| Roles | The probe still connects as `aegis_app` via `build_app_url`. No new dependency: `asyncpg` was already a direct dependency in `pyproject.toml`, and `uv.lock` is unchanged |

### SEC-08 (EV-159)

Each probe was followed by a second request on the **same** keep-alive connection, to show whether the connection survives.

| Case | Result |
|---|---|
| `HTTPException(204/205/304, headers={Content-Type, CONTENT-LENGTH, x-Request-Id, X-Extra})` | Owned headers **dropped**. One `X-Request-ID` (the caller's), `X-Extra` kept. 205 carries `content-length: 0`. The connection **survives** (last round: uvicorn aborted the connection on the length mismatch) |
| Whitespace names in `HTTPException.headers` (`" Content-Type"`, `"Content-Length\t"`, `"X-Request-ID "`, `"X-Extra "`) on 400/503/204/304/100 | All **dropped**. A normal `X-Kept` is kept. The connection survives |
| `HTTPException(100/101/199)` | **500 problem+json** (`internal-error`, fixed detail), one `X-Request-ID`, and the connection survives. Logged as `http_exception_invalid_status` with the status and path only (last round: a final `100 Continue`) |
| `problem_response` with `" content-type"`, `"Content-Type "`, `"X-Request-ID\t"`, any case of the owned names, status 199/200/302/399/600 | `ValueError` → generic 500, no detail. Allowed headers pass on 503 |

**SEC-08 status: Fixed.** The residual is Info note 1 below.

### Info notes (no ID; not blocking)

1. **Header names with characters that are not valid token characters are not filtered** (`core/errors.py` `_without_owned`). An inner space (`{"Content Type": …}`) passes the filter, and uvicorn then refuses the name and drops the connection with no response (EV-159 `/excinner`). This is the same class as the old trailing-whitespace case, programming-only, and I saw no desync. Suggestion: at the next `errors.py` touch, drop any name that does not match the RFC 9110 `token` grammar.
2. **A non-cooperative probe can outlive shutdown** (`HealthChecks.aclose`). `aclose` waits at most `grace` and then returns, by design. A probe that ignored cancellation would keep running until the loop closes. Both real probes are cooperative (measured above), so this applies only to future checks. Keep the "probes must honour cancellation" rule in the docstring for later checks (S1-T09 onward).
3. **Log attribution of a shared round**: `health.check.failed` carries the `request_id` of the request that started the round, not of every caller that received its result. This does not matter for security. Mention it if `/ready` logs are ever used for per-request correlation.

### Status of all S1-T05 findings

| ID | Status |
|---|---|
| S1-T05-SEC-01 (Medium) | **Fixed for S1-T05**, re-verified at 20/150/300/600 and during freezes (EV-153, -156). Edge residual → S1-T12 (maintainer), generic limiter S2-T02 |
| S1-T05-SEC-02 (Low) | **Open, deferred by the maintainer to S1-T09** (before S1-T06 merges). Re-confirmed: `configure_logging()` is still never called in `src` |
| S1-T05-SEC-03 (Info) | **Deferred to S1-T12** (`--lifespan on`). Unchanged |
| S1-T05-SEC-04 (Info) | **Fixed** (residual SEC-08 now fixed too) |
| S1-T05-SEC-05 (Info) | **Accepted**, unchanged (failure-class timing; the cache flattens it within a window) |
| S1-T05-SEC-06 (Info) | **Fixed**. Not re-attacked this round: the guard in `Stack.__init__` is unchanged, the two new frozen-peer tests use the same guarded `stack` fixture and an in-test proxy, and 9/9 pass on `aegissoc-sec16` |
| S1-T05-SEC-07 (Medium) | **Fixed** (above) |
| S1-T05-SEC-08 (Info) | **Fixed** (above); inner-space residual is Info note 1 |
| S1-T03-SEC-01 (Medium) | **Deferred to S1-T09, before S1-T06 merges.** Re-confirmed open: 16 tracebacks on stderr in the probe-factory log (EV-159) |

### Scanners (raw output in the evidence files)

- **Bandit 1.9.4**, `bandit -r src` (copy; src byte-identical): 1,560 LOC, **0 issues**, 0 `#nosec` (EV-161 text, EV-162 JSON).
- **pip-audit** on `uv export --frozen` of `apps/api` (80 pinned packages, `--strict --no-deps`): **No known vulnerabilities found**. It queried the public advisory service with package names and versions only (EV-163).
- **Gitleaks v8.30.1** (Makefile digest, `--network none`, repo read-only, `--redact`): working tree (7.87 MB) **no leaks**, `apps/api/src` no leaks, history (47 commits) no leaks. The 15 new evidence files, scanned on their own, have no leaks (EV-164). UUIDv7 request ids are replaced by `<uuidv7>` and the scratchpad path by `<scratchpad>`. The only synthetic marker is `SYNTHMARK`.
- Not run: Semgrep and Trivy. They were not requested, there is no dependency or image change, and they become CI stages in S1-T13.

### Evidence (repo, `qa/reports/sprint-01/evidence/`; not added to `MANIFEST.md`, which QA owns)

These files are written outside `docs/security/reviews/` at the caller's request, as in earlier rounds.

| File | Content | SHA-256 |
|---|---|---|
| `EV-S01-T05-150-tree-and-harness.txt` | Tree under test, versions, file hashes, copy-vs-tree diff, all probe scripts with SHA-256 | `5a9dd526495f0c0ed5d2bf54a1313b57d7c28f9967e2c2eb1efc9f310b2fea4d` |
| `EV-S01-T05-151-stall-scenarios.txt` | Stall proxy: hold, stall-first, stall-Z1/Z2/Z3, nofin; proxy log summary | `cf460f0ded6159c74f9e1b9b5dbe52bf95bad09c50a5eb2b583019369a40a628` |
| `EV-S01-T05-152-real-pause.txt` | Real pause: Postgres, Postgres between auth and query, Redis | `c42401956e616be9ec8de01d5e284f3c8ce8d09d4ba1b8500635d306195c29c2` |
| `EV-S01-T05-153-burst-during-freeze.txt` | 20/150/300/600 raw-socket bursts during a Postgres pause | `24651969bb10a817fc84371919105b8670439b32f8c3a72db1143569398ac674` |
| `EV-S01-T05-154-cancellation-storm-freeze.txt` | Disconnect storm during a pause; RSS, fds, observer | `040d83ced5ea6dde9a323494f6b2bc55e9a398dadfe1dca721b3ae44f217251a` |
| `EV-S01-T05-155-shutdown-during-freeze.txt` | SIGTERM during a freeze, three cases, server logs | `53673025cc117b2fbc966c87b5a4698810a070f2717f150f3ceaa8d68dd763e5` |
| `EV-S01-T05-156-sec01-floods.txt` | SEC-01 floods 20/150/300/600 and separate-process victim | `109ed64b54c7927ddeec83f63f9f1637cb121c9b56158ee55272f2fbecebb676` |
| `EV-S01-T05-157-abandoned-probe-cap.txt` | Abandoned-probe cap, concurrency/cancellation, fds, `aclose` bounds | `f3a557c6026c6079c99cf3769f52fe29c0da320fa75688253232a30f84b4b36b` |
| `EV-S01-T05-158-credentials-ssl-terminate.txt` | Marker-password leakage checks, ssl allow-list, asyncpg kwargs, `terminate()` | `e67293729e43b0c4930eb14863a5b08c88eaf079664508eacf848adcc804107d` |
| `EV-S01-T05-159-sec08-framing-headers.txt` | SEC-08 wire probes with keep-alive follow-up; server log excerpt | `8ae0e68d1ec8f79cb57b186cca01a196348b30735e13a81deaee709ccc3dad48` |
| `EV-S01-T05-160-tests.txt` | Unit (renamed vs unmodified Makefile, health/errors subset), integration 9/9 | `428c0b66d5c76e406f3078205318d86053b45984a6103737a04680819292461f` |
| `EV-S01-T05-161-bandit.txt` | Bandit text | `d40a43e55fe8c7d53778151326d61b8e0aacb1b3d4998670a5c7023c71d233f5` |
| `EV-S01-T05-162-bandit.json` | Bandit JSON (`src`) | `8168d6afac0596a56fabbf175f7afa7b964e343a66aa165604cddb1e4486bd12` |
| `EV-S01-T05-163-pip-audit.txt` | pip-audit on the locked requirements | `9d82d394381df8211d05a28a97b6c60d811dd67d11496fd1fbbda2f63500a81b` |
| `EV-S01-T05-164-gitleaks-and-teardown.txt` | Gitleaks working tree / src / history; teardown counts | `4077bfad77b9b4dcb158ae78fee1e1ccd489973cb4c82296b6935b30c5ff4f0d` |

Tests (EV-160): health + errors unit **99 passed**. Full unit suite: **472 passed** with the unmodified Makefile. With the renamed copy Makefile, 10 tooling tests fail because they assert the `aegissoc-test` lock names; that is expected from the rename, as last round.

### Threat-model change proposals (not applied)

- **T-14:** record the readiness instance as mitigated. Single-flight, the 0.5 s cache and the Redis pool cap of 2 bound connections (SEC-01). A per-probe wall-clock bound that does not wait on cancellation, at most one abandoned probe per check, and a cleanup-free Postgres probe (`terminate()`) bound time (SEC-07). Test reference: the frozen-peer integration tests in `test_health.py`. Residual: edge exposure / rate limit (S1-T12).
- **T-22:** no change (SEC-05 accepted).

### Verdict

| Task | Status | Critical/High | Medium | Open Low/Info |
|---|---|---|---|---|
| **S1-T05** | **No blocking findings** | **0** | **0 open** (SEC-01 and SEC-07 fixed) | Info notes 1 to 3 (no ID). Accepted: SEC-05. Deferred by the maintainer: SEC-02 and S1-T03-SEC-01 → S1-T09 (before S1-T06 merges); SEC-03 and the SEC-01 edge residual → S1-T12; S1-T03-SEC-02 → S1-T12 |

**Blockers: no.** From a security standpoint, nothing in S1-T05 stands in the way of the PR. This review approves nothing. QA validation, HC gates and the merge stay with the maintainer.

## S1-T09 review (2026-11-27)

| Field | Value |
|---|---|
| Branch | `feat/S1-T09-security-middleware`, range `a2e75b7..9d620b7` (HEAD `9d620b7`), stacked on PR5. The working tree differs from HEAD only in `docs/sprints/SPRINT_01.md` (uncommitted, read for this review). `apps/api` is identical to HEAD |
| Date (UTC) | 2026-11-27T23:05Z to 2026-11-27T23:30Z |
| Environment | Python 3.12.16, uvicorn 0.54.0 (httptools default, h11 also tested), Starlette 1.10.0, FastAPI 0.165.0, structlog 26.1.0, websockets 17.4, asyncpg 0.32.0. Disposable PostgreSQL 16 and Redis 7.4 from the test overlay, migrated to `0001 (head)`. Bandit 1.9.4, pip-audit 2.10.1 (copy venv), Gitleaks v8.30.1 (Makefile digest, `--network none`, read-only) |
| Method | Attack-driven, on a copy of the tree (`git ls-files -co --exclude-standard`) in the new scratchpad subdirectory `sec19`. The only change in the copy is the compose project rename to `aegissoc-sec19` in the `Makefile` (diff in EV-150). Private mode-700 `XDG_RUNTIME_DIR`, and free ports chosen by binding 127.0.0.1:0. The **real** `create_served_app()` ran under **real uvicorn** (`--factory --no-proxy-headers --lifespan on`, uvicorn's default log config) with probe routes added by a scratchpad factory (not product code). Peers were emulated by loopback source address (127.0.0.2 = edge, 127.0.0.3 = attacker). A **control** at `a2e75b7` (before S1-T09) ran the same probes. Markers are built at runtime (`"SYNTH" + "MARK"`), so a traceback's source line never contains one. `aegissoc-qa19` (QA, running) was not touched. Torn down afterwards (EV-162) |
| Requirements / threats | SR-18, SR-20 (app part), SR-22, SR-41; AC-PLAT-10, AC-PLAT-11 (app part); TC-SEC-20..23; T-14, T-22; D-12, D-13; carried S1-T03-SEC-01, S1-T03-SEC-02, S1-T04-SEC-12, S1-T05-SEC-02 |
| Producer | security-reviewer agent |

**Blocking findings: no.** There are 0 Critical, 0 High and 0 Medium findings. Three new findings are Low (S1-T09-SEC-01, -02 and -03), and the Info notes have no ID.

- **Closed:** S1-T03-SEC-01, S1-T05-SEC-02 and S1-T04-SEC-12 (HTTP path). The control reproduces all three at `a2e75b7`. The fixed tree leaves none of their markers on stdout or stderr.
- **Kept open:** S1-T03-SEC-02 (S1-T12). It changed in one way that matters: with this change, **`--no-access-log` no longer silences uvicorn's access log** (S1-T09-SEC-01). The new text in `SPRINT_01.md` §S1-T12 states the opposite.

### Carried findings: re-verification

| Probe (real uvicorn) | Control `a2e75b7` (EV-151) | `9d620b7` (EV-152) |
|---|---|---|
| `RuntimeError(marker)` from a route | Full traceback on stderr, `RuntimeError: SYNTHMARK-boom` ×2 | 500 problem+json. `unhandled_exception` + `unhandled_exception_escaped` JSON lines carrying `error_type` and path only. 0 markers, 0 stderr lines |
| Chained `ValueError from KeyError`, both with markers | — | 0 markers. The frames are kept and the exception text is type-only |
| Pydantic `ValidationError` with a marker `input_value` | `input_value='SYNTHMARK-pydinput'` on stderr | 0 markers |
| Real asyncpg `CheckViolationError` on `users` (raw asyncpg) and SQLAlchemy `IntegrityError` (`build_engine`, `hide_parameters`), with markers in `username` and `password_hash` | `DETAIL:  Failing row contains (…, SYNTHMARK-bad user!, …, SYNTHMARK-sahash, …)` on stderr | 0 markers, no `DETAIL`, no `Failing row` |
| structlog `password=` key | Plain `ConsoleRenderer` line, `password=SYNTHMARK-pw` | All stdout lines are JSON and the key is dropped (project factory `/__test/log`, EV-152) |
| Failure mid-stream (after `http.response.start`) | — | One start, truncated chunked body, `ASGI callable returned without completing response.`, type-only log |
| Websocket handler raises (deviation 4) | — | `Exception in ASGI application` through the bridge: frames plus type only, 0 markers |

**S1-T03-SEC-01: Closed** for the HTTP path. The `core/errors.py` docstring is now true. The lifespan path is a residual with the same root cause and is tracked as S1-T09-SEC-02. **S1-T05-SEC-02: Closed.** **S1-T04-SEC-12: Closed** for unhandled and uvicorn-logged errors. The residuals are code that renders the message itself (S1-T09-SEC-03 class) and the lifespan (S1-T09-SEC-02). The Info note for `migrations/env.py` (`hide_parameters`) is unchanged. **S1-T03-SEC-02: Open → S1-T12.** The access line is now JSON, so the path cannot forge a line (`%0A` stays encoded), and it shows the resolved client. It still carries the query (`?token=SYNTHMARK-query` is visible).

### Deviations, attacked

1. **XFF walk (EV-154), production flags, edge trusted as /32.** Results:

   | XFF from the edge | Result |
   |---|---|
   | `SYNTHMARK, 1.2.3.4:80, [::1], ,10.0.0.1, 198.51.100.7` (junk left of the edge's hop) | `198.51.100.7` |
   | `127.0.0.2, 198.51.100.66, 198.51.100.7` (attacker spoofs the edge to the left) | `198.51.100.7` |
   | Invalid or empty rightmost element, `ip:port`, `[v6]`, zone id, leading zeros, `unknown`, a latin-1 byte | The peer is kept, and `proxy_header_ignored` logs `reason=invalid_entry` with `hops=N` only |
   | 33 trusted hops | Peer kept, `too_many_hops` |
   | 32 trusted hops | The leftmost |
   | 5,000 hops (≈65 KB header) | Answered at once (first untrusted hop) |
   | Two `X-Forwarded-For` lines | Joined in order |
   | `::ffff:` forms | Normalised |
   | IPv6 edge `::1` | v4 and v6 clients resolved |

   `X-Forwarded-Proto`: a single ` HTTPS ` line is accepted. A list, two lines, `javascript`, or any XFP from the attacker is ignored. `Forwarded`, `X-Real-IP`, `X-Forwarded-*` never reach a handler, whatever the peer. Header names with underscores are not treated as XFF. No marker appeared in any log. I found no bypass. An attacker cannot make the walk fall back to the peer, because the element the edge appends is valid and on the right.

2. **Explicit settings only (EV-153).** `create_served_app()` with a bad CIDR, an IPv4-mapped network, `0.0.0.0/0`, a missing secret file, or a URL with a password gives one `settings_invalid` JSON line (`loc`/`type` only, no marker), **exit code 3**, and empty stderr. Valid CIDRs with spaces are accepted. `create_app()` with no settings trusts no proxy: it fails closed. It does not configure logging, though: served directly as a factory, its lifespan `ValidationError` is printed as plain text with the secret path on stderr. This is not the production target (Info note 7).

3. **In-place scope rewrite (EV-154).** The access line shows the resolved client (`198.51.100.7:0`) only for a trusted peer whose walk is valid. On an invalid walk or an untrusted peer, it shows the real peer and port. Headers on the server's scope are not changed.

4. **HTTP-only guard (EV-152, EV-156).** Websocket errors are type-only through the bridge. The lifespan is not guarded, which leads to S1-T09-SEC-02.

**Why `--no-proxy-headers` matters (EV-154).**

- With uvicorn's default `--proxy-headers` and `FORWARDED_ALLOW_IPS=*`, the **attacker** peer gets `client=198.51.100.7, scheme=https`. This happens even when the app trusts nobody, and even when the app trusts only the edge: uvicorn rewrites the client before `TrustedProxyMiddleware` runs, so the app's check is bypassed.
- With the default `FORWARDED_ALLOW_IPS` (127.0.0.1), the same holds for any loopback peer.
- With `--no-proxy-headers`, the same requests are not spoofed.

`check-compose` must assert the flag, and the absence of `FORWARDED_ALLOW_IPS` as defence in depth. Both are already carried to S1-T12.

### Body limit (EV-155, httptools and h11)

- **Exactly at the limit (1,048,576 bytes):** served, with Content-Length or chunked, on `/p/echo`, on `request.stream()`, and on the FastAPI JSON model (400 here only because the body is not JSON).
- **One byte over:** 413 `payload-too-large` problem+json with `X-Request-ID`, `no-store` and `nosniff`. This holds for both framings and also on the FastAPI model route, so FastAPI re-raises the error and it is not turned into a 400. With a Content-Length over the limit, the 413 arrives **before any body byte** is sent. Chunked 1 KiB pieces are refused at the first byte past the limit.
- **`Expect: 100-continue`:** over the limit, the 413 is sent with no `100 Continue`; under it, `100 Continue` and then 200.
- **Smuggling:**
  - 413 on Content-Length, then a declared body that starts with `GET /p/client?smuggled=1`: the smuggled request is **not** answered, and the next real request is.
  - `CL`+`TE`, duplicate or conflicting CL, `-1`, `+N` and `1_048_577` are refused by the server parser before the app runs (httptools: 400; h11 prefers TE). `01048577` gives 413.
  - A lying CL (10 declared, 2 MiB sent): the app sees 10 bytes.
- **Keep-alive:** the connection survives after a chunked 413.
- **No limit escape found.** The handler-hazard, slow-body and memory notes are Info notes 1 and 2.

### Headers and error handling (EV-155, EV-156)

- **Headers:** `Cache-Control: no-store` and `X-Content-Type-Options: nosniff` appear once on the 200, 204, 404, 405, 413 and 500 responses and on the guard-rendered 500, and replace a handler's own values (`public, max-age=999` / `off`). `X-Request-ID` is on all of these, including the 500 rendered by the guard itself. To produce that 500, the app's 500 handler was made to raise; the request id comes from `scope["state"]`. Exceptions: uvicorn's own 400 (`Invalid HTTP request received.`) and a 500 caused by a `CancelledError` that a handler raises itself carry neither, because the app never answers them (Info note 3).
- **Cancellation:** real task cancellation, before the response and mid-stream, propagates `CancelledError`. A `BaseExceptionGroup(CancelledError)` propagates. An `ExceptionGroup` of ordinary exceptions is absorbed and logged as a type.
- **No second response start:** start-then-raise, `send` raising after the start, and `send` raising at the first start (the flag is set before the `await`) each give at most one start.

### New findings

| ID | Severity | Location | Finding | SR/T | Fix suggestion |
|---|---|---|---|---|---|
| **S1-T09-SEC-01** | Low | `core/logging.py` `_install_stdlib_handler` (`_TAKEN_OVER`); `docs/sprints/SPRINT_01.md` §S1-T12 (uncommitted text) | `configure_logging()` clears the handlers of `uvicorn.access` and sets `propagate = True`. That undoes uvicorn's `--no-access-log`, which is implemented as `handlers = []; propagate = False` before the factory runs (`uvicorn/config.py` 427-429). uvicorn then decides per connection with `hasHandlers()`, which is now true. Verified: with `--no-access-log`, `GET /api/v1/health/live?token=<marker>` is still logged with the query (EV-157). Separately, websocket lines (`"WebSocket /p/ws?token=…" [accepted]` / `403`) go to `uvicorn.error` at INFO with the query, whatever the access-log flag. So the planned mitigation for S1-T03-SEC-02 does nothing, and the new S1-T12 carry text ("the api has no access log at all") is wrong. A user-supplied `--log-config` is also overridden | SR-18, T-22 | (a) Do not take over `uvicorn.access` when uvicorn disabled it (no handlers and `propagate is False`), or take an explicit `access_log` flag. Add a served-app test: with `--no-access-log`, no `uvicorn.access` line appears. (b) Correct the §S1-T12 text before the maintainer chooses between the two options. (c) S1-T12: add `--ws none` (S1 has no websocket route; the upgrade then gets a plain 404 through the app, EV-157). The app-side access line without the query stays the long-term fix |
| **S1-T09-SEC-02** | Low | Lifespan path: Starlette `Router.lifespan` sends `lifespan.startup.failed`/`shutdown.failed` with `message = traceback.format_exc()`, and uvicorn `LifespanOn.send` logs `message["message"]` as the event | A failure during startup or shutdown writes the **full traceback text, with the exception message and chained messages**, into the JSON `event` field. That bypasses `render_exception`. Verified under real uvicorn: `RuntimeError(marker) from KeyError(marker)` in startup → both markers in stdout (1,177-character event), exit 3. Shutdown → marker. In-process: the `lifespan.startup.failed` message holds the marker (EV-153, EV-156). Today the product lifespan only builds clients from already-validated settings and I found no input that makes it fail. It becomes reachable as soon as a lifespan step does I/O (a DB check, migration check, or session store), and an asyncpg `DETAIL` would then leak as in S1-T04-SEC-12 | SR-18, T-22 | In `AegisApp`, wrap `lifespan` scopes: replace the `message` of `lifespan.*.failed` with a fixed text, and log the type only (`lifespan_failed`, `error_type`). Or catch inside the `lifespan` context manager and re-raise a fixed exception `from None`. Test: a served-app startup failure with a marker leaves 0 markers on stdout and stderr, and the exit code is non-zero. **Close before any lifespan step does I/O** (S1-T06 at the latest) |
| **S1-T09-SEC-03** | Low | Foreign log records and the interpreter's stderr hooks (`core/logging.py` bridge) | The bridge renders `record.getMessage()`, so stdlib `%s` arguments land in `event` **unredacted**: `connect failed for SYNTHMARK-stdlibarg` (redaction works on keys only, a documented limit; it is now third-party code that writes those messages). asyncio's `Task exception was never retrieved` puts the task `repr`, **with `exception=RuntimeError('<marker>')`**, into `event`. `sys.unraisablehook` (`Exception ignored in …`, full traceback **with the message**) and `warnings` still write plain text to **stderr** (EV-152). No product code path that does this with sensitive data is known today | SR-18, T-22 | Install a loop exception handler at startup that logs `context["exception"]` type only. Add `logging.captureWarnings(True)`. Route `sys.unraisablehook` and `threading.excepthook` to the logger, type only. Document that foreign `%s` arguments are not redacted, or drop `record.args` for loggers outside an allow-list (`uvicorn.*`, `aegissoc.*`). Extend TC-SEC-23 with these three sources |

### Info notes (no ID; not blocking)

1. **Slow bodies and memory (T-14).** uvicorn has no request-body read timeout: a 10-of-100-byte body was still open after 12 s. Up to 1 MiB per request is buffered, and concurrency is unbounded. S1-T12 edge: Caddy `read_body`/`read_header` timeouts and a connection cap.
2. **The limit relies on handlers not swallowing `Exception`.** A handler with `except Exception` around `await request.body()` turns the chunked 413 into its own 200 (`{"swallowed":"PayloadTooLarge"}`). Reading still stops at the limit, so no extra bytes are accepted. Rule for S1-T06 onward: never catch bare `Exception` around body reads, or re-raise `HTTPException`.
3. **Responses the app never produced.** uvicorn's own 400 and the 500 after a handler-raised `CancelledError` carry no `X-Request-ID` or security headers. This is by design: the guard must not swallow cancellation. The edge adds SR-20 headers in S1-T12.
4. **Breadth of the CIDR trust (SR-41).** The S1-T12 plan trusts the **whole** shared edge network CIDR, so any other container on that network can set XFF. Two `/1` networks get around the prefix-0 refusal (an operator error). Proposal for S1-T12: a dedicated network with only edge and api, or the edge's fixed address as `/32`; `check-compose` asserts the membership. Also, the edge must **not** trust incoming XFF (no Caddy `trusted_proxies`). Otherwise an attacker can force the invalid-walk fallback, putting every client in the edge's bucket for D-09 throttling, or spoof outright.
5. **`settings_invalid` has `loc: []` for model-level errors** (CIDRs, secret files). The operator cannot tell which variable is wrong. This is usability only. A fixed per-validator name (no value) would help.
6. **Error-log volume.** Each 500 gives two error lines (`unhandled_exception` + `unhandled_exception_escaped`). A client that disconnects mid-body gives two error lines with `ClientDisconnect`. These are bounded per request; consider level `warning` for `ClientDisconnect`.
7. **Non-production factory.** `uvicorn aegissoc.main:create_app --factory` serves without `configure_logging()`. Logs are then plain text, and a lifespan settings error prints the secret path on stderr (EV-153). `check-compose` must assert the exact command (already carried).
8. **Trusted client address.** When every hop is trusted, the client is a proxy address (by design). Later code must not treat "client inside the trusted CIDRs" as internal or privileged.

### File-bounds and dependency check

The changed source matches D-13 points 1 to 5 (`errors.py`: docstring only). `apps/api/pyproject.toml` and `apps/api/uv.lock` are **unchanged** over `a2e75b7..9d620b7` and in the working tree (SHA-256 in EV-161). There is no new dependency. `python-multipart` is not installed, so multipart forms are not reachable.

### Tests (EV-158)

`tests/integration/test_served_app.py`: **6 passed** on the copy. Unit tests: **540 passed, 7 failed**. The 7 failures are `tests/unit/tooling/test_makefile_lock_wait.py` cases that assert the `aegissoc-test` lock names; they fail only because the copy's Makefile was renamed, as in earlier rounds. Without `tests/unit/tooling`: **499 passed**.

### Scanners (raw output in the evidence files)

- **Bandit 1.9.4**, `bandit -r src`: 1,915 LOC, **0 issues**, 0 `#nosec` (EV-159 text, EV-160 JSON).
- **pip-audit 2.10.1** on `uv export --frozen --no-hashes --no-emit-project` (80 pinned packages, `--strict --no-deps`): **No known vulnerabilities found**. It sends package names and versions only (EV-161).
- **Gitleaks v8.30.1** (Makefile digest, `--network none`, read-only, `--redact`): **no leaks** in the working tree (8.92 MB), in `apps/api/src`, in the history (67 commits), or in the 12 new evidence files scanned on their own (EV-162). In the evidence, scratchpad and home paths are replaced by placeholders and UUIDv7 request ids by `<uuidv7>`. The only synthetic marker is `SYNTHMARK`.
- Not run: Semgrep and Trivy (not requested; no image or dependency change; they become CI stages in S1-T13).

### Evidence (repo, `qa/reports/sprint-01/evidence/`; not added to `MANIFEST.md`, which QA owns)

These files are written outside `docs/security/reviews/` at the caller's request, as in earlier rounds.

| File | Content | SHA-256 |
|---|---|---|
| `EV-S01-T09-150-tree-and-harness.txt` | Tree, versions, source hashes, copy diff, every probe script with SHA-256 | `0bc8e561d90c3d2dcee72cd741efd68a0f819004c829257d86e8ec46a2cda8ac` |
| `EV-S01-T09-151-control-before-fix.txt` | Control at `a2e75b7`: traceback, Pydantic input, asyncpg `DETAIL`, plain-text password | `72a1bd6906e9b9510626286ce01a4a61c01d946a7821fb488d8e54d8a0a57c35` |
| `EV-S01-T09-152-leaks-fixed-tree.txt` | Leak probes on `9d620b7` (500, chain, Pydantic, stream, DB, ws, stdlib, asyncio, unraisable, warnings, query), raw stdout/stderr, redaction | `4b3715483246ffffe6e8384377ca48c404c63157587e0967e57c39258aee18c0` |
| `EV-S01-T09-153-lifespan-factory.txt` | Startup/shutdown failure, factory-load failures (exit 3), non-production factory | `2b33a4536ddd24b24ff52ebe19bd254639dfc1a45c3d4d8fc53b3cb58810fba5` |
| `EV-S01-T09-154-proxy-spoofing.txt` | XFF/XFP with and without `--no-proxy-headers`, walk cases, IPv6 | `ebc9252beca3117496df4d729a8db2fc1290d33e815219a85e3db45479b55e35` |
| `EV-S01-T09-155-body-limit.txt` | Body limit on httptools and h11: CL/chunked, 100-continue, smuggling, CL variants, slow body, headers | `05f946d89e940681b5e789f1f8327290cc8e3209f4d69b284b533ed176c94ae7` |
| `EV-S01-T09-156-guard-cancellation.txt` | Cancellation, double start, guard 500 headers, lifespan message | `466d0365e8237d24873527d42e3114a216bd03541df87844084b7556ebdf2916` |
| `EV-S01-T09-157-access-log-takeover.txt` | `--no-access-log` defeated, websocket query lines, `--ws none` | `aff9539fc3338d51ce71f462dad280c062adf5b6b233535024d2bb757cd997c4` |
| `EV-S01-T09-158-tests.txt` | Served-app integration and unit runs on the copy | `82b501d25cafd0c93a1a381520161f0a750703e81dd2903da8db4e9892ad9ec2` |
| `EV-S01-T09-159-bandit.txt` | Bandit text | `a5e9e26409290a3457b7344837b1cc9561c56ebebca15ce0639f29de0d8651fe` |
| `EV-S01-T09-160-bandit.json` | Bandit JSON | `1a7512139451e8ef6d7d198a2130f9da2e85b62ac3ea9f8ed372ca4dc7a4dccc` |
| `EV-S01-T09-161-pip-audit.txt` | pip-audit, `uv.lock`/`pyproject.toml` hashes | `43361227fd3645c27f4fa5463a22b8b6b390b0de65a413d037fb0be793665c9c` |
| `EV-S01-T09-162-gitleaks-and-teardown.txt` | Gitleaks (tree, src, history, new evidence); teardown (0 containers, volumes, networks; secrets dir gone; 0 probe processes) | `6a39b307fff9480666b554405240640546ed3e94007e812160beeea53a9b76d3` |

### Threat-model change proposals (not applied)

- **T-22:** record the S1-T09 mitigations. These are: the outermost guard (no re-raise to uvicorn), the stdlib/uvicorn bridge with type-only exceptions, `create_served_app` with type-only settings errors, and TC-SEC-20 under real uvicorn. Open residuals: S1-T09-SEC-01, -02, -03 and S1-T03-SEC-02.
- **T-14:** add the app body limit (SR-22, TC-SEC-22) as mitigated at the app. Note that slow-body and connection-count limits are the edge's job (Info note 1, S1-T12).
- **New spoofing row, or an extension of the existing one, for SR-41:** "Client address spoofing via forwarding headers". Mitigations: `TrustedProxyMiddleware`, `--no-proxy-headers`, a narrow trusted CIDR, and an edge that does not trust incoming XFF (Info note 4). Impact: audit attribution and D-09 throttling keys. Test: TC-SEC-21.

### Verdict

| Task | Status | Critical/High | Medium | Low | Info |
|---|---|---|---|---|---|
| **S1-T09** | **No blocking findings** | **0** | **0** | S1-T09-SEC-01, -02, -03 (new). S1-T03-SEC-02 kept open → S1-T12 | Notes 1 to 8 |

Carried: **S1-T03-SEC-01 closed, S1-T05-SEC-02 closed, S1-T04-SEC-12 closed** (HTTP path; residuals tracked in S1-T09-SEC-02/-03), **S1-T03-SEC-02 open** (S1-T12; see S1-T09-SEC-01).

**Blocking findings: no.** This review approves nothing. QA validation, the HC gates and the merge stay with the maintainer. S1-T09-SEC-01 should be fixed, or at least the §S1-T12 text corrected, before the maintainer decides on S1-T03-SEC-02. S1-T09-SEC-02 must close before any lifespan step does I/O.

## S1-T09 re-verification after the fix round (2026-11-29)

| Field | Value |
|---|---|
| Branch | `feat/S1-T09-security-middleware`. Code under review: `93c7fe6` (diff `79f34bc..93c7fe6`). HEAD `5f5364a` adds evidence files only, and `apps/` is identical at `93c7fe6`, at HEAD and in the working tree. `9d620b7..79f34bc` (the base of the fix round) does not touch `apps/api/src` |
| Date (UTC) | 2026-11-29T02:10Z to 2026-11-29T02:35Z |
| Environment | Python 3.12.16, uvicorn 0.54.0 (httptools default; h11, `websockets`, `websockets-sansio` and `--ws none` also tested; `wsproto` is not installed), Starlette 1.10.0, FastAPI 0.165.0, structlog 26.1.0, websockets 17.4. Bandit 1.9.4. Gitleaks v8.30.1 (Makefile digest, `--network none`, read-only, `--redact`) |
| Method | Attack-driven, on a private copy of the tree (`git ls-files -co --exclude-standard`) in the scratchpad subdirectory `sec22`, with a private venv (`uv sync --frozen --offline`). The **real** `create_served_app()` ran under **real uvicorn** (`--factory --no-proxy-headers --lifespan on`, uvicorn's default log config), with probe routes and failing lifespans added by a scratchpad factory (not product code). In-process attacks covered the hooks. Markers are built at run time. **No Docker stack was needed** (no DB): the copy's Makefile was not renamed and was not used, so no `aegissoc-sec22` resources exist, and `aegissoc-test` and `aegissoc-qa*` were not touched. The S1-T04-SEC-12 regression used synthetic exceptions (a SQLAlchemy `IntegrityError` with a `DETAIL` text and a parameter marker), not a real PostgreSQL error. That is enough here, because the HTTP error path (`errors.py`, `error_guard.py`) is unchanged in the fix round, and the real-DB case was proven at `9d620b7` (EV-152) |
| Requirements / threats | SR-18, SR-41; T-22; TC-SEC-20, TC-SEC-23; S1-T09-SEC-01/-02/-03, QA-S1T09-001; carried S1-T03-SEC-01, S1-T03-SEC-02, S1-T04-SEC-12, S1-T05-SEC-02 |
| Producer | security-reviewer agent |

**Blocking findings: no.** There are 0 Critical, 0 High, 0 Medium and 0 Low findings. No new finding has an ID. The Info notes (9 to 14) carry no ID.

- **Closed:** S1-T09-SEC-01, S1-T09-SEC-02 and S1-T09-SEC-03. The IPv6 zone-id refusal (QA-S1T09-001, SR-41) is also verified. Earlier Info notes 5 (`settings_invalid` with `loc: []`) and 7 (lifespan part) are resolved.
- **Still closed:** S1-T03-SEC-01, S1-T05-SEC-02 and S1-T04-SEC-12 (HTTP path).
- **Still open:** S1-T03-SEC-02, for S1-T12 and the maintainer's choice (see the recommendation below).

### S1-T09-SEC-01: `--no-access-log` (EV-164)

| Run (real uvicorn, `--no-proxy-headers --lifespan on`) | HTTP query markers (`/health/live`, a 200 route, a 404) | Websocket query markers | Notes |
|---|---|---|---|
| Default (access log on): control for the probe | 3 of 3 on `uvicorn.access` | 4 of 4 on `uvicorn.error` | Access log taken over as before: JSON, resolved client, `request_id` |
| `--no-access-log` (httptools) | **0** | 4 of 4 | No `uvicorn.access` line at all |
| `--no-access-log --http h11` | **0** | 4 of 4 | |
| `--no-access-log --ws websockets-sansio` | **0** | 4 of 4 | |
| `--no-access-log --workers 2` | **0** | — | The parent process logs plain text with no request data (uvicorn's supervisor never loads the factory) |
| `--no-access-log --log-level debug` | **0** | — | |
| `--no-access-log --ws none` | **0** | **0** | The upgrade gets a problem+json 404 from the app, and the ws client fails |
| `--no-access-log --ws none --log-level trace` | **3 of 3** | **4 of 4** | `uvicorn.asgi` logs every ASGI scope, `query_string` included (Info note 9) |
| `--log-config <user file>` (access on) | 2 of 2 as JSON | — | The user file's handler never receives a line: `configure_logging()` overrides it, as noted before |
| `--log-config <user file> --no-access-log` | **0** | — | |

The fix (`_install_stdlib_handler` leaves `uvicorn.access` alone when it has no handlers and `propagate is False`) does what it claims. I found no way to re-enable the line: a second `configure_logging()` call keeps it off, and the condition matches only uvicorn's own way of disabling the logger. Mutant M1 (`continue` removed) is killed by the new served-app test (EV-168). **Closed.** The websocket and trace-level lines belong to the S1-T03-SEC-02 residual, not to this finding: they log the query whatever the access-log flag says, and `--ws none` removes the websocket lines.

### S1-T09-SEC-02: lifespan failures (EV-165)

| Case | Logging | Exit | Markers (stdout+stderr) | Output |
|---|---|---|---|---|
| Startup `RuntimeError(m) from KeyError(m)` | `create_served_app` | 3 | **0** | `lifespan startup failed` (fixed text), `lifespan_failed phase=startup error_type=RuntimeError`, frames + type only, all lines JSON |
| Shutdown `RuntimeError(m) from KeyError(m)` | `create_served_app` | as without the failure (below) | **0** | `lifespan shutdown failed`, `lifespan_failed phase=shutdown` |
| `ExceptionGroup(m, [RuntimeError(m)])` | `create_served_app` | 3 | **0** | type `ExceptionGroup` |
| `BaseExceptionGroup(CancelledError(m), RuntimeError(m))` | `create_served_app` | 3 | **0** | Logged (not all control flow), type only |
| `SystemExit(m)`, `KeyboardInterrupt(m)` | `create_served_app` | 3 | **0** | Not logged by the wrapper (control flow); uvicorn prints the fixed text |
| Unretrieved background task fails, then startup fails | `create_served_app` | 3 | **0** | `asyncio_exception` type only, then the startup lines |
| `--lifespan auto`, startup and shutdown | `create_served_app` | 3 / as above | **0** | Same as `on` |
| Startup, shutdown, group | **without** `configure_logging()` (`create_app(settings=…)` as the factory) | 3 / as above | **0** | structlog's console renderer prints `lifespan_failed` with type-only frames; uvicorn's plain handler prints the fixed text |
| `uvicorn aegissoc.main:create_app --factory` with a marker in the secret path (old Info note 7) | without | 3 | **0** (was: secret path on stderr) | `lifespan_failed error_type=ValidationError` |

Phase tracking is correct for both phases. The exception is rendered before logging and never passed as `exc_info`, so the default renderer cannot print the message. The non-control-flow branch re-raises, so uvicorn still exits 3 on startup. Mutants M2 (message not replaced), M3 (`exc_info=exc`) and M10 (control flow logged) are killed (EV-168). **Closed**, before S1-T06 as required.

**Known behaviour: a failed shutdown does not change the exit status (assessed, Info note 10).** Measured: SIGTERM gives -15 (143 in a shell) **with or without** a shutdown failure, and SIGINT gives 0 with or without one. uvicorn decides the exit from the signal and not from the lifespan result, and that is upstream behaviour. Impact: only on detection. Nothing is exposed, and the process stops either way. A failed resource close (later: an audit or session flush) would be visible only as the `lifespan_failed phase=shutdown` error line and `Application shutdown failed. Exiting.`. It is not blocking. Proposal: S1-T08 and later must not rely on shutdown to persist audit events (write them synchronously), and the S1-T12 runbook or alerting should treat `lifespan_failed` as an alert. No code change is proposed: forcing a non-zero exit would need a custom server wrapper.

### S1-T09-SEC-03: runtime hooks (EV-166)

Under real uvicorn (production flags):

| Source | Result |
|---|---|
| `__del__` raising (refcount), and in a reference cycle collected by `gc` | `unraisable_exception`, type + frames, `request_id` bound; `err_msg`/`object` (a marker `repr`) not logged; 0 markers |
| **Re-entrant**: the hook fires inside the root handler while it formats a stdlib record (lock held) | No deadlock. The nested line is complete and written before the outer one; 0 markers |
| Thread raising `RuntimeError(m)` | `thread_exception`, type, thread name; 0 markers |
| Thread raising `SystemExit(m)` | Logged as an error (the default hook ignores it silently): Info note 12 |
| `warnings.warn(m)` | One JSON line on `py.warnings` on stdout, **text kept** (documented limit, as stated in the module docstring) |
| asyncio unretrieved task, and an exception in a `call_soon` callback (uvloop) | `asyncio_exception`, type + frames; the task/handle `repr` and the message are not logged; 0 markers |
| Foreign `logger.error("… %s", m)` | Marker in `event` (documented limit, unchanged) |
| 500 from `RuntimeError`, chained `ValueError from KeyError` with `DETAIL`, SQLAlchemy `IntegrityError` with a `password_hash` parameter and a `DETAIL` text, Pydantic `input_value`, structlog `password=` | 0 markers. Every stdout line is JSON. The `password` key is dropped |
| `--lifespan off` | The loop handler is not installed. asyncio's default handler logs `Task exception was never retrieved … exception=RuntimeError('<m>')`: Info note 11 |

In-process attacks:

| Attack | Result |
|---|---|
| Hook failure forced (`_log_runtime_error` raises) in `sys.unraisablehook` | CPython prints only the **hook's own** exception (`Exception ignored in sys.unraisablehook`); the original message is not printed |
| Same in `threading.excepthook` | `Exception in threading.excepthook`, hook's exception only (`__suppress_context__`); original not printed |
| Same in the asyncio handler | **asyncio's fallback logs `Unhandled error in exception handler` with `context: {…}` repr: the original message appears twice** (through the bridge, JSON): Info note 13 |
| Natural failure: the log stream raises on write | `logging.handleError` prints `--- Logging error ---` on stderr with the record dict, which is already type-only; 0 markers; no exception escapes the hook |
| `PrintLogger` lock held (the hook fires inside `write` of a `get_logger` line) | No deadlock (the hook uses the stdlib handler, as the docstring says); both lines are complete; `password` dropped |
| Hook re-entered from inside the hook's own processing, and a 200-deep chain of raising finalisers | No crash, no recursion error, 0 markers |
| Loop context without an exception (message and handle markers) | `asyncio_exception error_type=null`; 0 markers |
| Without `configure_logging()` | The loop handler still logs type only (through `lastResort`). The unraisable hook and warnings print plain text with the message, as expected for the non-production factory (earlier Info note 7) |
| `configure_logging()` called three times | The same hook objects, one root handler, `captureWarnings` not duplicated |

Mutants M4 to M7 and M9 (each hook removed, or the asyncio message added) are each killed (EV-168). **Closed.** The documented limits (warning text, foreign `%s` arguments) are now stated in the `core/logging.py` docstring. I accept them as documented limits with no ID, because no product code path puts sensitive data there today. They stay in the T-22 residual list (proposal below).

### SR-41 IPv6 zone id and the `settings_invalid` types (EV-167)

`create_served_app()` in a clean environment refuses every form of zone id, with exit 3, one JSON line and 0 markers: `fe80::1%eth0/128`, `fe80::%25eth0/64`, `::1%<m>`, `fe80::1%`, a bare `%`, a zone id in the second element, and a bare address with a zone id. A full-width digit is refused too, by `ip_network`. Valid lists with spaces are accepted. Mutant M8 is killed. **Verified.**

The new error types are fixed names derived from the variable name: `aegis_trusted_proxy_cidrs_invalid`, `aegis_database_password_file_invalid`, `aegis_redis_password_file_invalid` and `aegis_database_owner_password_file_invalid`. Each `errors` entry holds only `loc` and `type`. I tested a missing file, an unset file outside CI, a directory, invalid UTF-8, a missing owner file (each with a marker in the path), a URL with a password and an invalid `AEGIS_ENV`. None of them prints a value, a path or a secret, and stderr is empty. The reason text (it contains the path) sits only in `ctx` and the message, and neither is logged. The template is the fixed `"{reason}"`, and the path is a context value, so a path with `{…}` cannot inject a format. Earlier Info note 5 is resolved. Residual (usability only): model validators stop at the first failure, so when the CIDRs and two secret files are all wrong, only the CIDR type is reported.

### Earlier closures (regression check)

- **S1-T03-SEC-01** and **S1-T04-SEC-12** (HTTP path): 0 markers for every unhandled-error probe (table above). The served-app test `test_unhandled_error_leaves_no_trace_on_stdout_or_stderr` passes.
- **S1-T05-SEC-02:** every stdout line is JSON in every `create_served_app` run, and `password` is dropped.
- The `AegisApp.__call__` override passes `http` and `websocket` scopes to `super()` unchanged. The middleware order is unchanged.

All three stay **closed**.

### Info notes (no ID; not blocking)

9. **`--log-level trace` logs the whole ASGI scope**, `query_string` included, on `uvicorn.asgi`, whatever `--no-access-log` and `--ws` say. Headers are elided by uvicorn. It is an operator setting. Proposal for S1-T12: `check-compose` asserts that the api command has no `--log-level trace` or `debug` and no `--log-config` (part of the S1-T03-SEC-02 closure).
10. **A failed shutdown does not change the exit status** (assessed above). Upstream uvicorn behaviour. Alert on `lifespan_failed`. Audit writes must not depend on shutdown.
11. **`--lifespan off` leaves the asyncio default handler in place**, which puts the exception message in `event`. It is already covered by S1-T05-SEC-03 (S1-T12: `--lifespan on` asserted by `check-compose`). Add this as one more reason in that check.
12. **`threading.excepthook` logs `SystemExit` from a thread as an error**, where the default hook ignores it. Behaviour only, with no leak. Optional: return early for `SystemExit`, as the default does.
13. **A failure inside `handle_asyncio_exception` falls back to asyncio's default handler**, which logs the full context `repr` (exception message included). I found no natural trigger: stream errors are absorbed by `handleError`, and the processors handle any exception type. I reproduced it only by forcing the hook to raise. Fix suggestion for the next `core/logging.py` touch: wrap the body of the three hooks in `try/except Exception` and fall back to a fixed, data-free line (or stay silent), so that no hook ever lets an exception escape.
14. **`AEGIS_*` variables with an unknown name are ignored** (`extra="forbid"` does not apply to environment variables in pydantic-settings). For example, a typo such as `AEGIS_TRUSTED_PROXY_CIDR` makes the app trust no proxy, so it fails closed. It is pre-existing and noted only for the S1-T12 `check-compose` variable list.

### Recommendation on S1-T03-SEC-02 (the maintainer decides)

**I recommend option A: `--no-access-log --ws none`, plus an app-side access line without the query**, built before the first endpoint that takes a query parameter (or in S1-T12). The line would hold the method, the path, the status, the duration, the resolved client and `request_id`. Since this fix, the flag really works (above).

| | Option A: `--no-access-log --ws none` + app-side line without query | Option B: keep uvicorn's access line (with the query) |
|---|---|---|
| Left exposed at the api | Until the app-side line exists, the api writes **no per-request record** for successful requests. Errors still log type, path and `request_id`, and the edge log covers the gap. The **path** is still logged by the app-side line and by error lines, so no secret may ever go in a path segment. `--log-level trace` would bring the query back (Info note 9) | Every query string, in every log store and backup, for the whole retention period. Today only `/health/*` exists, so nothing sensitive is logged yet. It becomes an SR-18 breach as soon as any endpoint accepts a token, reset code, search term or identifier in the query (S1-T06 onward, S2 search/filter APIs). Websocket lines also carry the query unless `--ws none` is set |
| Needed in S1-T12 | `check-compose` asserts `--no-access-log`, `--ws none`, no `--log-level trace/debug` and no `--log-config`. Served-app regression: a query marker appears in no log line | A rule and a review gate: "no sensitive data in query strings, ever". It cannot be enforced against clients that send it anyway, because the log records what the client sent, not what the API accepts |
| Edge (both options) | The edge (Caddy) access log also records the full URI by default. Either drop or filter the query in the edge log format, or treat the edge log as sensitive. This applies to both options, and option A is incomplete without it | Same |

Option B relies on discipline for its whole lifetime, and it fails at the first mistake by any client. Option A's gap (no success record at the api until the app line exists) is about observability, not confidentiality, and the edge log covers it if the edge filters the query.

### Corrected wording for `docs/sprints/SPRINT_01.md` §S1-T12 (S1-T09 carry paragraph; not edited by me)

The sentences from "The access log:" to the end of the paragraph should now read:

> The access log: uvicorn's access lines go through the JSON chain and show the resolved client (S1-T09 sets `client` on the server's scope), but they include the query string (S1-T03-SEC-02). `--no-access-log` now removes them: since `b89fbae`, `configure_logging()` leaves `uvicorn.access` disabled when uvicorn disabled it (S1-T09-SEC-01, closed in the security re-verification of 2026-11-29; verified with httptools, h11 and `--workers 2`). Two other paths still log the query whatever that flag says: websocket handshake lines on `uvicorn.error` (removed by `--ws none`; Sprint 1 has no websocket route), and `--log-level trace`, which logs the whole ASGI scope on `uvicorn.asgi`. A user `--log-config` is overridden by `configure_logging()`. Before S1-T12 starts, the maintainer decides between `--no-access-log --ws none` (plus an app-side access line without the query: method, path, status, client, `request_id`, not built yet) and keeping uvicorn's access log with the query. Whichever option is chosen, `check-compose` asserts `--ws none`, a log level of `info` or higher and no `--log-config`, and the edge's access log does not record the query (or is handled as sensitive).

### File-bounds and dependency check

The fix round changes `core/config.py`, `core/logging.py`, `main.py` and tests only (EV-163). `apps/api/pyproject.toml` (`3b8b5351…d180`) and `apps/api/uv.lock` (`60e5f608…6679`) are **byte-identical** at `79f34bc`, `93c7fe6`, `5f5364a` and in the working tree. There is no new dependency: `pydantic_core` is already a pinned transitive dependency of pydantic, and the other new imports (`asyncio`, `threading`) are stdlib.

### Tests (EV-168)

On the copy: `tests/integration/test_served_app.py` **8 passed**, `tests/unit --ignore=tests/unit/tooling` **534 passed** and `tests/unit/tooling` **48 passed**. The Makefile is not renamed in this copy, so the lock-name tests pass. **10 of 10 mutants of the fixes are killed** (M1 to M10).

### Scanners (raw output in the evidence files)

- **Bandit 1.9.4**, `bandit -r src`: 2,044 LOC, **0 issues**, 0 `#nosec` (EV-169 text, EV-170 JSON).
- **Gitleaks v8.30.1**: **no leaks** in the copy tree (7.76 MB), in `apps/api/src`, in the full history (80 commits), in the fix-round range `79f34bc..5f5364a` (10 commits), in the new evidence 163 to 170, or in EV-171 (EV-171). The first scan of my own evidence flagged 6 `generic-api-key` hits. All were synthetic: five `token=SYNTHMARK-…` query markers and the RFC 6455 sample `Sec-WebSocket-Key`. In the evidence they are now written as placeholders (`token=<SYNTHMARK-…>`, `<rfc6455-sample-key>`), as the header of each file states, because they would otherwise trip the `make scan` gitleaks gate. No scanner configuration was changed.
- Not run: pip-audit, Semgrep and Trivy. No dependency or image changed, and pip-audit was clean at `9d620b7` (EV-161) on the same `uv.lock`.

### Evidence (repo, `qa/reports/sprint-01/evidence/`; not added to `MANIFEST.md`, which QA owns)

These files are written outside `docs/security/reviews/` at the caller's request. Rows for `MANIFEST.md`:

| File | Command (summary) | Exit status | SHA-256 |
|---|---|---|---|
| `EV-S01-T09-163-tree-and-harness.txt` | `git diff --stat/--name-status 79f34bc..`, `git show <c>:<f> \| sha256sum` for the dependency and source files, probe scripts listed with SHA-256 | 0 | `d00010b0b64fa8105c1454ed2e9163707db69317f6ddf244d1806c629edc9e34` |
| `EV-S01-T09-164-access-log-no-access-log.txt` | `python -I drive.py <run> sec22_factory:build <requests> --no-proxy-headers --lifespan on [--no-access-log] [--http h11] [--ws …] [--log-level …] [--workers 2] [--log-config …]` (11 runs) | driver 0 each; uvicorn -15 (stopped by SIGTERM) or 0 (workers); `--ws wsproto` 1 (module not installed) | `2a5b1302e0620fea6e0f97f59a48b64e48d0d022c83ef91a2a389e38f5e4ae56` |
| `EV-S01-T09-165-lifespan-type-only.txt` | `PROBE_MODE=<m> python -I drive.py … sec22_factory:build_lifespan[_nolog]` and `aegissoc.main:create_app` / `create_served_app` with a marker secret path; `DRIVE_SIG=SIGTERM/SIGINT` | driver 0 each; uvicorn 3 (startup), -15 / 0 (shutdown, by signal) | `c3c5b2747e7c5fe0e7faaa30be84f9786e0e613b3529c04f50cd7c4ddf86f78c` |
| `EV-S01-T09-166-runtime-hooks.txt` | `python -I drive.py H1..H4 sec22_factory:build …`; `python hooks_inproc.py <case>` (10 cases) | driver 0; uvicorn -15; each in-process case 0 | `b1d13774d60406edb6d844ffae4acebf021ab997177ef3c3e5fbab0d3686ba66` |
| `EV-S01-T09-167-settings-invalid-and-zone-id.txt` | `env -i AEGIS_…=<case> python -c 'create_served_app()'` (20 cases) | 3 for each of the 17 invalid cases; 0 for the 3 accepted ones (two valid CIDR lists and the unknown `AEGIS_<m>` variable, Info note 14) | `48aaf0a96f8e9f892ad7e71364f34f9aeb06158069c58cdcca7610bb320c5eeb` |
| `EV-S01-T09-168-tests-and-mutants.txt` | `uv run --frozen --no-sync pytest -q` (served-app, unit, tooling); 10 mutants with `-x` | 0 / 0 / 0; each mutant 1 (killed) | `a8ce1e147a634fbe801520b4538135b3c4052a5ace813fe2f66069aaeb67bad6` |
| `EV-S01-T09-169-bandit.txt` | `bandit -r src` | 0 | `d5d2cda5b7035eb40aaa221b6d763e25bc9a38fad402f139b4a5deb488a69df5` |
| `EV-S01-T09-170-bandit.json` | `bandit -r src -f json` | 0 | `dda8cc5c1c688c7d052ac0dc6e1f1e6ba25402f94c9508f729b5225c03c7a45f` |
| `EV-S01-T09-171-gitleaks-and-teardown.txt` | `docker run --rm --network none -v …:ro <gitleaks digest> dir\|git /repo --redact` (tree, src, history, range, new evidence); teardown checks | 0 for each final scan (the first evidence scan was 1, see above) | `7e8d0d7c13aaf4525d90920fab46c7945ac77b63ddf8ac6f26bd368da4096454` |

Teardown: no probe or uvicorn process is left, and no Docker resource was created. The synthetic secret files used for the settings probes stay in the scratchpad directory `sec22/sec` (mode 700, synthetic values only). The recursive remove was **denied by the permission rules** and I did not work around it.

### Threat-model change proposals (not applied)

- **T-22:** move S1-T09-SEC-01, -02 and -03 to the mitigated list, as follows. `--no-access-log` honoured. Lifespan failures type-only. Unraisable, thread, warnings and asyncio channels routed type-only. Accepted residuals, documented: warning text, and foreign `%s` arguments are not redacted. Open residual: S1-T03-SEC-02 (websocket lines, trace level, edge log).
- **T-22 / operations:** add "shutdown failure does not change the exit status: detect it by log alert" (Info note 10).

### Verdict

| Task | Status | Critical/High | Medium | Low | Info |
|---|---|---|---|---|---|
| **S1-T09** (fix round, `93c7fe6`) | **No blocking findings** | **0** | **0** | **0**. S1-T09-SEC-01, -02 and -03 closed | Notes 9 to 14 |

Carried: S1-T03-SEC-01, S1-T05-SEC-02 and S1-T04-SEC-12 stay **closed**. S1-T03-SEC-02 stays **open** (S1-T12, maintainer choice; I recommend option A).

**Blocking findings: no.** This review approves nothing. QA validation, the HC gates and the merge stay with the maintainer.
