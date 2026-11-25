# AegisSOC developer entrypoint (S1-T01). See docs/DEVSECOPS.md section 5.
# Targets for later sprints print "available from Sprint N" and exit 0.

SHELL := /bin/sh
export PATH := $(HOME)/.local/bin:$(PATH)

# `override` keeps command-line assignments (make X=...) from replacing these (SEC-04).
override COMPOSE_FILE := infrastructure/compose/compose.yaml
override COMPOSE      := docker compose -p aegissoc -f $(COMPOSE_FILE)
override TEST_COMPOSE_FILE := infrastructure/compose/compose.test.yaml
override TEST_COMPOSE := docker compose -p aegissoc-test -f $(COMPOSE_FILE) -f $(TEST_COMPOSE_FILE)
override TEST_SECRET_NAMES := postgres_superuser_password postgres_owner_password postgres_app_password redis_password
# Shell prologue for the test-db recipes (SEC-04): no /tmp fallback; the runtime
# dir must be a real directory owned by the current uid; file operations happen
# relative to it (cwd), never through a raw path. Sets rt, sn (secrets dir name,
# relative to rt) and sd (absolute path, passed to compose). Runs are serialised
# with flock so concurrent runs fail with a clear message instead of colliding.
# AEGIS_CYCLE_LOCK=1 (set only by test-db-migrate-cycle for its sub-makes) is not
# trusted as given: it skips taking the lock only when fd 9 is this lock file and
# flock -n 9 succeeds, i.e. the caller already holds it through the inherited
# descriptor; a user-set marker without the held lock is refused (S1-T04-SEC-19,
# QA-S1T04-025).
override TEST_GUARD := rt="$${XDG_RUNTIME_DIR:-}"; \
  if [ -z "$$rt" ]; then echo 'test-db: XDG_RUNTIME_DIR is not set; refusing to fall back to /tmp' >&2; exit 1; fi; \
  if [ ! -d "$$rt" ] || [ -L "$$rt" ] || [ ! -O "$$rt" ]; then echo 'test-db: XDG_RUNTIME_DIR must be a real directory owned by you' >&2; exit 1; fi; \
  cd -- "$$rt"; sn=aegissoc-test-secrets; sd="$$rt/$$sn"; \
  if [ -L "$$sn" ] || { [ -e "$$sn" ] && { [ ! -d "$$sn" ] || [ ! -O "$$sn" ]; }; }; then echo "test-db: $$sn exists but is a symlink, not a directory or not owned by you; refusing" >&2; exit 1; fi; \
  if [ "$${AEGIS_CYCLE_LOCK:-}" = 1 ]; then \
    if [ ! /proc/self/fd/9 -ef .aegissoc-test.lock ] || ! flock -n 9; then echo 'test-db: AEGIS_CYCLE_LOCK=1 is internal to make test-db-migrate-cycle and needs its held lock; unset it and retry' >&2; exit 1; fi; \
  else \
    lw="$${AEGIS_TEST_LOCK_WAIT:-0}"; \
    bad="$$(LC_ALL=C; case "$$lw" in *[!0-9]*|?????*) echo bad;; esac)"; \
    if [ -n "$$bad" ]; then echo 'test-db: AEGIS_TEST_LOCK_WAIT must be a whole number of seconds (0-9999)' >&2; exit 1; fi; \
    exec 9> .aegissoc-test.lock; \
    if ! flock -w "$$lw" 9; then echo 'test-db: another make test-db-* run is in progress (lock held); retry when it finishes' >&2; exit 1; fi; \
  fi
override API_DIR      := apps/api
override WEB_DIR      := apps/web
override GITLEAKS_IMG := ghcr.io/gitleaks/gitleaks:v8.30.1@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f

# Fixed, relative cache locations removed by `make clean` (never secrets or volumes).
override CLEAN_PATHS := $(API_DIR)/.ruff_cache $(API_DIR)/.mypy_cache $(API_DIR)/.pytest_cache \
               $(API_DIR)/htmlcov $(API_DIR)/.coverage $(API_DIR)/coverage.xml \
               .ruff_cache .mypy_cache .pytest_cache

.DEFAULT_GOAL := help

.PHONY: help setup setup-ci bootstrap-admin up down test-db-up test-db-down test-db-env test-db-migrate-cycle logs psql trust-ca seed \
        test-unit test-integration test-api test-e2e test-detections \
        lint typecheck scan openapi docs-check traceability demo-data \
        backup restore reset upgrade clean \
        _hooks _need-compose _need-api

help: ## List targets
	@grep -hE '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk -F ':.*## ' '{printf "  %-18s %s\n", $$1, $$2}'

# ---- setup (host only; no containers) ------------------------------------

setup: ## Check prerequisites, install pre-commit hooks, generate secrets (no users)
	@scripts/check-prereqs
	@$(MAKE) --no-print-directory _hooks
	@scripts/setup-secrets

setup-ci: ## Same as setup, plus bootstrap_admin_password (CI only)
	@scripts/check-prereqs
	@$(MAKE) --no-print-directory _hooks
	@scripts/setup-secrets --ci

_hooks:
	@pre-commit install --install-hooks

bootstrap-admin: _need-compose ## Create the first admin (password prompted, no echo)
	$(COMPOSE) exec -it api aegissoc admin create --username admin

# ---- stack (core arrives with S1-T12) -------------------------------------

_need-compose:
	@test -f $(COMPOSE_FILE) || { echo "$(COMPOSE_FILE) not present yet (arrives with S1-T12/T12a)"; exit 1; }

up: _need-compose ## Start the core stack and wait for healthchecks
	$(COMPOSE) up -d --build --wait

down: _need-compose ## Stop the stack (keeps volumes)
	$(COMPOSE) down

# ---- disposable test database (protocol section 6) ------------------------
# Project aegissoc-test, data on tmpfs, throwaway passwords in a private temp
# dir (mode 700, outside the repo). Never touches the persistent project.

test-db-up: _need-compose ## Start disposable Postgres/Redis (tmpfs, throwaway passwords), wait healthy
	@set -eu; $(TEST_GUARD); \
	cd -- "$(CURDIR)"; AEGIS_TEST_SECRETS_DIR="$$sd" $(TEST_COMPOSE) down --volumes --remove-orphans >/dev/null 2>&1 9>&- || true; \
	cd -- "$$rt"; \
	if [ -d "$$sn" ]; then for n in $(TEST_SECRET_NAMES); do rm -f -- "$$sn/$$n"; done; rmdir -- "$$sn"; fi; \
	umask 077; mkdir -m 700 -- "$$sn"; \
	for n in $(TEST_SECRET_NAMES); do \
	  head -c 32 /dev/urandom | base64 | tr '+/' '-_' | tr -d '=\n' > "$$sn/$$n"; \
	  chmod 644 -- "$$sn/$$n"; \
	done; \
	echo "test-db: throwaway secrets in $$sd (dir mode 700; files readable by the container UID, never printed)"; \
	cd -- "$(CURDIR)"; AEGIS_TEST_SECRETS_DIR="$$sd" $(TEST_COMPOSE) up -d --wait --wait-timeout 120 9>&-

test-db-down: _need-compose ## Stop disposable test DB and delete its throwaway secrets (project aegissoc-test only)
	@set -eu; $(TEST_GUARD); \
	cd -- "$(CURDIR)"; AEGIS_TEST_SECRETS_DIR="$$sd" $(TEST_COMPOSE) down --volumes --remove-orphans 9>&-; \
	cd -- "$$rt"; \
	if [ -d "$$sn" ]; then \
	  for n in $(TEST_SECRET_NAMES); do rm -f -- "$$sn/$$n"; done; \
	  rmdir -- "$$sn" && echo "test-db: removed $$sd"; \
	fi

# Host-side access without publishing any port (SR-24): the data stores sit on
# an internal Docker network and the host reaches the container IP directly.
# Role split: aegis_owner runs migrations (DDL, owns schema public); aegis_app is
# the runtime role (DML only, no CREATE). Passwords are never printed; read the
# files named below (e.g. PGPASSWORD="$(cat FILE)" for alembic or the app).
test-db-env: _need-compose ## Print container IPs and connection values (no passwords) for the disposable DB
	@set -eu; $(TEST_GUARD); \
	[ -d "$$sn" ] || { echo 'test-db-env: test DB is not up (run make test-db-up)' >&2; exit 1; }; \
	cd -- "$(CURDIR)"; \
	cid="$$(AEGIS_TEST_SECRETS_DIR="$$sd" $(TEST_COMPOSE) ps -q postgres 9>&-)"; \
	rid="$$(AEGIS_TEST_SECRETS_DIR="$$sd" $(TEST_COMPOSE) ps -q redis 9>&-)"; \
	[ -n "$$cid" ] && [ -n "$$rid" ] || { echo 'test-db-env: containers not running (run make test-db-up)' >&2; exit 1; }; \
	pip="$$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$$cid" 9>&-)"; \
	rip="$$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' "$$rid" 9>&-)"; \
	echo "# disposable DB (project aegissoc-test); container IPs change on every up"; \
	echo "AEGIS_TEST_PG_HOST=$$pip"; echo "AEGIS_TEST_PG_PORT=5432"; echo "AEGIS_TEST_PG_DB=aegissoc"; \
	echo "# migrations (DDL):"; echo "AEGIS_TEST_PG_OWNER_USER=aegis_owner"; echo "AEGIS_TEST_PG_OWNER_PASSWORD_FILE=$$sd/postgres_owner_password"; \
	echo "# application (DML only):"; echo "AEGIS_TEST_PG_APP_USER=aegis_app"; echo "AEGIS_TEST_PG_APP_PASSWORD_FILE=$$sd/postgres_app_password"; \
	echo "AEGIS_TEST_REDIS_HOST=$$rip"; echo "AEGIS_TEST_REDIS_PORT=6379"; echo "AEGIS_TEST_REDIS_PASSWORD_FILE=$$sd/redis_password"; \
	echo "# example DSN without password: postgresql://aegis_owner@$$pip:5432/aegissoc"

# Protocol section 6 on the disposable DB only: fresh test-db-up, then the integration
# suite (upgrade head, assert, downgrade base, assert gone, upgrade head, assert, plus
# TC-SEC-19), then test-db-down even when a step fails. Fail closed: the cleanup trap is set
# before test-db-up; every required AEGIS_TEST_* value must be present in test-db-env output
# (read with sed per name, no eval, so a path with spaces still works); AEGIS_REQUIRE_DB=1
# makes the fixtures fail instead of skip; and the pytest summary line must report passed
# tests and nothing skipped, failed or errored, so a vacuous run (exit 0 or 5 with nothing
# executed) fails. One lock covers the whole cycle (taken first, by the guard; the sub-targets
# run with AEGIS_CYCLE_LOCK=1, passed as a command-line variable, and inherit the locked fd 9,
# which the guard verifies before skipping), so a second cycle refuses at once and never reaches
# a teardown (S1-T04-SEC-18, QA-S1T04-022/-024). The teardown inherits fd 9 as well, so even an
# orphaned teardown (cycle shell SIGKILLed) keeps the lock until it finishes (S1-T04-SEC-20).
# Docker and pytest get fd 9 closed (9>&-), so no long-lived child keeps the lock (SEC-21).
override CYCLE_VARS := AEGIS_TEST_PG_HOST AEGIS_TEST_PG_PORT AEGIS_TEST_PG_DB \
  AEGIS_TEST_PG_OWNER_PASSWORD_FILE AEGIS_TEST_PG_APP_PASSWORD_FILE
test-db-migrate-cycle: _need-compose _need-api ## Migration cycle + TC-SEC-19 on a fresh disposable DB (always torn down)
	@set -eu; $(TEST_GUARD); \
	trap 'rc=$$?; trap - EXIT; trap "" INT TERM HUP; \
	  down() { setsid -w $(MAKE) --no-print-directory -C "$(CURDIR)" AEGIS_CYCLE_LOCK=1 test-db-down; }; \
	  down || down || { echo "test-db-migrate-cycle: teardown failed; run make test-db-down" >&2; rc=1; }; exit $$rc' EXIT; \
	trap 'exit 130' INT; trap 'exit 143' TERM; trap 'exit 129' HUP; \
	$(MAKE) --no-print-directory -C "$(CURDIR)" AEGIS_CYCLE_LOCK=1 test-db-up; \
	vars="$$($(MAKE) --no-print-directory -s -C "$(CURDIR)" AEGIS_CYCLE_LOCK=1 test-db-env)"; \
	for k in $(CYCLE_VARS); do \
	  v="$$(printf '%s\n' "$$vars" | sed -n "s/^$$k=//p")"; \
	  if [ -z "$$v" ]; then echo "test-db-migrate-cycle: $$k missing from test-db-env output; aborting" >&2; exit 1; fi; \
	  export "$$k=$$v"; \
	done; \
	export AEGIS_REQUIRE_DB=1; \
	rc=0; out="$$(cd -- "$(CURDIR)/$(API_DIR)" && uv run pytest tests/integration -v --no-cov -p no:cacheprovider 2>&1 9>&-)" || rc=$$?; \
	printf '%s\n' "$$out"; \
	[ "$$rc" -eq 0 ] || { echo "test-db-migrate-cycle: pytest exit status $$rc" >&2; exit 1; }; \
	last="$$(printf '%s\n' "$$out" | tail -n 1)"; \
	case "$$last" in \
	  *" passed"*) ;; \
	  *) echo "test-db-migrate-cycle: no passed tests in the summary (vacuous run); failing" >&2; exit 1;; \
	esac; \
	case "$$last" in \
	  *skipped*|*failed*|*error*|*deselected*) echo "test-db-migrate-cycle: summary shows skipped/failed/error tests; failing" >&2; exit 1;; \
	esac; \
	echo "test-db-migrate-cycle: OK ($$last)"

logs: _need-compose ## Follow logs (SERVICE=name to filter)
	@case "$$SERVICE" in -*|*[!a-zA-Z0-9_.-]*) echo 'logs: invalid SERVICE name' >&2; exit 2;; esac; \
	$(COMPOSE) logs -f $$SERVICE

psql: _need-compose ## psql as the application role inside the postgres container
	$(COMPOSE) exec postgres sh -c 'PGPASSWORD="$$(cat /run/secrets/postgres_app_password)" psql -U aegis_app -d aegissoc'

trust-ca: ## Trust Caddy's local CA
	@echo "trust-ca: available from Sprint 1 stretch (after S1-T12)"

seed: ## Seed demo data
	@echo "seed: available from Sprint 2"

demo-data: ## Generator baseline + storylines
	@echo "demo-data: available from Sprint 2"

# ---- quality --------------------------------------------------------------

_need-api:
	@test -f $(API_DIR)/pyproject.toml || { echo "$(API_DIR)/pyproject.toml not present yet (arrives with S1-T02)"; exit 1; }

test-unit: _need-api ## Backend unit tests (+ web unit tests when present)
	cd $(API_DIR) && uv run pytest tests/unit
	@if [ -f $(WEB_DIR)/package.json ]; then pnpm --filter ./$(WEB_DIR) --if-present run test; fi

test-integration: _need-api ## Backend integration tests (needs the disposable test DB, S1-T12a)
	cd $(API_DIR) && uv run pytest tests/integration

test-api: ## API contract/security tests (qa/api)
	@echo "test-api: available from Sprint 1 (after S1-T06)"

test-e2e: ## Playwright end-to-end smoke
	@echo "test-e2e: available from Sprint 1 (after S1-T11)"

test-detections: ## Detection rule tests
	@echo "test-detections: available from Sprint 3"

lint: ## ruff + prettier via pre-commit hooks
	@if [ -f $(API_DIR)/pyproject.toml ]; then cd $(API_DIR) && uv run ruff check . && uv run ruff format --check .; else echo "lint: $(API_DIR) not present yet (S1-T02); running pre-commit only"; fi
	pre-commit run --all-files

typecheck: ## mypy + import-linter (+ tsc when web exists)
	@if [ -f $(API_DIR)/pyproject.toml ]; then cd $(API_DIR) && uv run mypy && uv run lint-imports; else echo "typecheck: $(API_DIR) not present yet (arrives with S1-T02)"; fi
	@if [ -f $(WEB_DIR)/package.json ]; then pnpm --filter ./$(WEB_DIR) --if-present run typecheck; fi

scan: ## Secret scan now; Semgrep/Trivy from container images after S1-T13
	docker run --rm --network none -v "$(CURDIR):/repo:ro" $(GITLEAKS_IMG) dir /repo --redact --no-banner
	@echo "scan: Semgrep and Trivy stages are available after S1-T13"

openapi: ## Regenerate docs/api/openapi.json
	@echo "openapi: available after S1-T10"

docs-check: ## Link and ID checks for docs
	@echo "docs-check: available from Sprint 1 (S1-T16)"

traceability: ## AC/SR to TC matrix
	@echo "traceability: available from Sprint 2"

backup: ## pg_dump + evidence archive
	@echo "backup: available from Sprint 6"

restore: ## Restore from FILE=...
	@echo "restore: available from Sprint 6"

upgrade: ## Pull/build, migrate, restart
	@echo "upgrade: available from Sprint 6"

reset: ## Destroy volumes (confirmation) and reseed
	@echo "reset: not implemented yet (destructive; arrives with S1-T12 with a confirmation prompt)"

clean: ## Remove local caches and coverage artefacts (never secrets or volumes)
	@for p in $(CLEAN_PATHS); do \
	  if [ -e "$$p" ]; then rm -r -- "$$p" && echo "removed $$p"; fi; \
	done
