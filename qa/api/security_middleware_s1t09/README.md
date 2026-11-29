# qa/api/security_middleware_s1t09

Independent QA suite for S1-T09 (AC-PLAT-10, AC-PLAT-11 app part, SR-18, SR-20 app part, SR-22,
SR-41, TC-SEC-20..23, and the carried findings S1-T03-SEC-01, S1-T05-SEC-02, S1-T04-SEC-12).
Every test carries `@pytest.mark.req(...)`. Synthetic markers only.

| File | Needs | Covers |
|---|---|---|
| `test_qa_trusted_proxy.py` | nothing | spoofed and malformed `X-Forwarded-*`, hop limit, IPv4-mapped, zone ids, stripping, scope mutation |
| `test_qa_config_cidrs.py` | nothing | `AEGIS_TRUSTED_PROXY_CIDRS` strictness, no value echo |
| `test_qa_body_limit.py` | nothing | boundaries, bad `Content-Length`, chunked counting, late overflow |
| `test_qa_headers_guard_wiring.py` | nothing | headers on every response class, guard, log forging, middleware order |
| `test_qa_served.py` | local uvicorn, no database | production command over the wire: proxy, body limit, smuggling, log hygiene, startup failures |
| `test_qa_sec12_realdb.py` | disposable stack | real `users` constraint violations: no PostgreSQL `DETAIL` in server output |
| `test_qa_fix_round.py` | local uvicorn, no database | fix round: zone ids, `settings_invalid`, `--no-access-log`, asyncio, warnings, unraisable and thread hooks, lifespan failures (QA-S1T09-001/003, S1-T09-SEC-01..03). Factory: `qa_s1t09_fix_app.py` |

```
make test-db-up                      # or your own compose project
eval "$(make -s test-db-env | grep -E '^AEGIS_TEST_[A-Z_]+=[A-Za-z0-9_./:-]+$')"
export AEGIS_TEST_PG_HOST AEGIS_TEST_PG_APP_PASSWORD_FILE AEGIS_TEST_PG_OWNER_PASSWORD_FILE
cd apps/api && uv run pytest ../../qa/api/security_middleware_s1t09 -c pyproject.toml --rootdir ../../qa/api/security_middleware_s1t09 -p no:cacheprovider --no-cov
make test-db-down
```

Without the `AEGIS_TEST_PG_*` variables the real-database tests skip. They run `alembic upgrade head`
(never a downgrade) on the disposable database. Strict xfail `test_KNOWN_GAP_S1_T03_SEC_02_*` fails
(XPASS) when the access line stops logging the query string. `test_why_no_proxy_headers_is_mandatory_*`
is a control showing why S1-T12 must pass `--no-proxy-headers` (D-13).

Fix round re-verified at `93c7fe6084386de5a322f4289a95a4851502ce41` (EV-S01-T09-050 onward).
