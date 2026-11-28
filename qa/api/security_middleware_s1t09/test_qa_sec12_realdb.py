"""S1-T04-SEC-12 against the real disposable database: PostgreSQL ``DETAIL`` must not be logged.

Needs ``AEGIS_TEST_PG_HOST``, ``AEGIS_TEST_PG_APP_PASSWORD_FILE`` and
``AEGIS_TEST_PG_OWNER_PASSWORD_FILE`` (``make test-db-up`` + ``make test-db-env``); skips
otherwise. Applies ``alembic upgrade head`` (never a downgrade) on the disposable database.
Inserted rows are rolled back by the failing transaction.
"""

import http.client
import os
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
from conftest import ServeFactory

API_DIR = Path(__file__).resolve().parents[3] / "apps" / "api"
NEEDED = (
    "AEGIS_TEST_PG_HOST",
    "AEGIS_TEST_PG_APP_PASSWORD_FILE",
    "AEGIS_TEST_PG_OWNER_PASSWORD_FILE",
)


@pytest.fixture(scope="module")
def db_env() -> dict[str, str]:
    missing = [n for n in NEEDED if not os.environ.get(n)]
    if missing:
        pytest.skip("real stack not configured: " + ",".join(missing))
    url = f"postgresql+asyncpg://aegis_app@{os.environ['AEGIS_TEST_PG_HOST']}:5432/aegissoc"
    env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_")}
    env.update(
        AEGIS_ENV="ci",
        AEGIS_DATABASE_URL=url,
        AEGIS_DATABASE_OWNER_PASSWORD_FILE=os.environ[
            "AEGIS_TEST_PG_OWNER_PASSWORD_FILE"
        ],
    )
    done = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=API_DIR,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-2000:]
    return {
        "AEGIS_DATABASE_URL": url,
        "AEGIS_DATABASE_PASSWORD_FILE": os.environ["AEGIS_TEST_PG_APP_PASSWORD_FILE"],
    }


@pytest.mark.req("TC-SEC-20")
@pytest.mark.req("SR-18")
@pytest.mark.parametrize("mode", ["unhandled", "stdlib", "structlog"])
@pytest.mark.parametrize("kind", ["check", "unique"])
def test_s1_t04_sec_12_database_detail_never_reaches_the_server_output(
    serve: ServeFactory, db_env: dict[str, str], kind: str, mode: str
) -> None:
    with serve("", extra_env=db_env) as s:
        conn = http.client.HTTPConnection("127.0.0.1", s.port, timeout=20)
        try:
            conn.request("GET", f"/__qa/db/{kind}/{mode}")
            resp = conn.getresponse()
            status, body = resp.status, resp.read()
        finally:
            conn.close()
        text = s.text()
        events: list[dict[str, Any]] = s.events()
    assert status == (500 if mode == "unhandled" else 200), (status, body)
    control = [e for e in events if e.get("event") == "db_control"]
    assert control and control[0]["unprotected_traceback_has_marker"] is True, events
    for needle in (
        "SYNTHMARK",
        "Failing row",
        "DETAIL",
        "already exists",
        "password-hash",
    ):
        assert needle not in text and needle.encode() not in body, needle
    if mode == "unhandled":
        assert any(e.get("error_type") == "IntegrityError" for e in events), events
    else:
        assert any("IntegrityError" in str(e.get("exception")) for e in events), events
