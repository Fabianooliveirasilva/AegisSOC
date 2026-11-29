# qa/api/db_s1t04

Independent QA suite for S1-T04 (database, migration 0001_platform). Runs against the
disposable test DB only. Not part of the unit run.

```
make test-db-up
eval "$(make -s test-db-env | grep -E '^AEGIS_TEST_[A-Z_]+=[A-Za-z0-9_./:-]+$')"; export AEGIS_TEST_PG_HOST AEGIS_TEST_PG_OWNER_PASSWORD_FILE AEGIS_TEST_PG_APP_PASSWORD_FILE
export AEGIS_QA_API_DIR="$PWD/apps/api"
cd apps/api && uv run pytest ../../qa/api/db_s1t04 -c pyproject.toml --rootdir ../../qa/api/db_s1t04 -p no:cacheprovider --no-cov
make test-db-down
```

Tests tagged `_FINDING` characterise a defect or accepted risk; `xfail(strict=True)` tests
reproduce a defect and flip to XPASS (failure) when it is fixed.
Keep the DB under ~200 MB: the disposable volume is a 256 MB tmpfs.

Fix cycle 1 (3f85acc) additions: `test_qa_insert_guard.py` (audit_log_insert_guard attacks, needs the DB),
`test_qa_url_validator.py` (no DB; 4 strict xfails = QA-S1T04-012, remove the marker when fixed),
`test_qa_makefile_cycle.py` (drives the real `test-db-migrate-cycle` recipe with a fake make/uv, no Docker;
`AEGIS_QA_API_DIR` locates the repo root). The `temp_granted` fixture (conftest) re-grants TEMPORARY to
aegis_app for defence-in-depth tests and revokes it afterwards.
