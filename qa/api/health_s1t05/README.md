# qa/api/health_s1t05

Independent QA suite for S1-T05 (health) and the error model now wired into every route
(AC-PLAT-09, AC-PLAT-10, TC-PLAT-07, TC-PLAT-08, D-12). Every test carries `@pytest.mark.req(...)`.

| File | Needs | Covers |
|---|---|---|
| `test_qa_health_offline.py` | nothing | bodies, content types, timing with fake probes, leaks in body/headers/logs, 405/HEAD |
| `test_qa_request_id.py` | nothing | `X-Request-ID` regex (valid, invalid, raw ASGI bytes), UUIDv7 generation, body = header |
| `test_qa_error_model.py` | nothing | 404/405/422/400/500 on other routes, extension-key collision, `problem_response` helper |
| `test_qa_app_factory.py` | nothing | `create_app()` side effects, lifespan, fail-fast, lazy clients, middleware order |
| `test_qa_sockets.py` | nothing (local TCP listeners) | hanging / resetting / garbage / trickling Postgres and Redis with the real clients |
| `test_qa_real_stack.py` | disposable stack | pause/stop timing, same-app recovery, session leak, wrong credentials, real Postgres stop |
| `test_qa_http_server.py` | disposable stack | real uvicorn: wire behaviour, outage over HTTP, server-log leak scan |
| `test_qa_sec07_sec08.py` | nothing | SEC-07 hard round bound, abandoned probes, bounded aclose; SEC-08 header filter, 1xx status |

```
make test-db-up                      # or your own compose project
eval "$(make -s test-db-env | grep -E '^AEGIS_TEST_[A-Z_]+=[A-Za-z0-9_./:-]+$')"
export AEGIS_TEST_PG_HOST AEGIS_TEST_PG_APP_PASSWORD_FILE AEGIS_QA_PROJECT=aegissoc-test
cd apps/api && uv run pytest ../../qa/api/health_s1t05 -c pyproject.toml --rootdir ../../qa/api/health_s1t05 -p no:cacheprovider --no-cov
make test-db-down
```

Without `AEGIS_TEST_PG_HOST` + `AEGIS_QA_PROJECT` the real-stack and real-HTTP tests skip; the offline files
always run. `AEGIS_QA_REAL_STOP=1` additionally runs the one test that really stops Postgres
(wipes the tmpfs data volume: only on your own disposable stack, never on the shared one).
`test_FINDING_*` is a strict xfail that reproduces a tracked defect and fails (XPASS) when it is fixed.
