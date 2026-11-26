"""SR-16: database_url / redis_url query-string ALLOW-LIST (fix cycle 2, 8f4221f; was a deny-list in 5ecd46f). QA-written.

The invariant that matters is end to end: whatever Settings accepts, the connection arguments that
SQLAlchemy/asyncpg derive from it (build_app_url / build_owner_url) must not carry a user, host,
port, database, options or credential override, because the secret-file password is attached to
that URL and sent wherever it points. No database needed.
"""

import os
from pathlib import Path

import pytest
from aegissoc.core.config import Settings
from aegissoc.core.db import build_app_url, build_owner_url
from pydantic import ValidationError

DANGEROUS = {
    "user",
    "username",
    "password",
    "passfile",
    "sslpassword",
    "host",
    "hostaddr",
    "port",
    "dbname",
    "database",
    "db",
    "service",
    "options",
    "unix_socket_path",
}
BASE = "postgresql+asyncpg://aegis_app@h:5432/aegissoc"


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for k in list(os.environ):
        if k.startswith("AEGIS_") and not k.startswith("AEGIS_TEST_"):
            monkeypatch.delenv(k)


def make(tmp_path: Path, **kw: str) -> Settings:
    pw = tmp_path / "pw"
    pw.write_text("synthetic-QA-pw\n")
    pw.chmod(0o600)
    return Settings(
        _env_file=None,
        env="ci",
        database_password_file=pw,
        database_owner_password_file=pw,
        redis_password_file=pw,
        **kw,  # type: ignore[arg-type]
    )


def effective_keys(tmp_path: Path, url: str) -> set[str]:
    s = make(tmp_path, database_url=url)
    keys: set[str] = set()
    for fn in (build_app_url, build_owner_url):
        u = fn(s)
        _, kw = u.get_dialect()().create_connect_args(u)
        keys |= set(kw)
        assert kw.get("host") in {"h", None} or False, kw
    return keys


ALLOWED_SSL = ("require", "verify-ca", "verify-full")

REJECTED = [
    "?user=evil",
    "?USER=evil",
    "?UsEr=evil",
    "?%75ser=evil",
    "?%55SER=evil",
    "?x=1&user=evil",
    "?user=a&user=b",
    "?x=1&&user=evil",
    "?user",
    "?user=",
    "?password=p",
    "?passfile=/x",
    "?sslpassword=p",
    "?host=evil.example",
    "?hostaddr=203.0.113.9",
    "?port=1",
    "?dbname=other",
    "?database=other",
    "?db=3",
    "?service=s",
    "?options=-c%20role%3Dx",
    "?OPTIONS=x",
    "?unix_socket_path=/tmp/s",
    "?username=x",
    "?a=1&b=2&Host=evil",
    # new with the allow-list: previously accepted (QA-S1T04-014)
    "?ssl=disable",
    "?ssl=allow",
    "?ssl=prefer",
    "?ssl=false",
    "?ssl=0",
    "?ssl=true",
    "?ssl=1",
    "?sslmode=disable",
    "?sslmode=require",
    "?sslrootcert=/x",
    "?sslcert=/x",
    "?sslkey=/x",
    "?direct_tls=1",
    "?application_name=aegis",
    "?connect_timeout=5",
    "?x=1",
    "?command_timeout=0",
    "?statement_cache_size=0",
    "?server_settings=x",
    "?dsn=postgresql://evil/x",
    "?target_session_attrs=any",
    "?krbsrvname=x",
    "?timeout=0",
    "?userx=1",
    "?xuser=1",
    "?users=1",
    "?hosts=1",
    "?%2575ser=1",
    "?+user=1",
    "?user%00=1",
    "?SSL=require",
    "?Ssl=require",
    "?ssl=Require",
    "?ssl=REQUIRE",
    "?ssl=require%20",
    "?ssl=%20require",
    "?ssl=verify_full",
    "?ssl=verify-full-x",
    "?ssl=verify",
    "?ssl=require;user=evil",
    "?ssl=require&user=evil",
    "?user=evil&ssl=require",
    "?ssl=require&ssl=disable",
    "?ssl=disable&ssl=require",
    "?ssl=require&ssl=require",
    "?ssl=require&x=1",
    "?ssl=require&sslmode=disable",
    "?ssl[]=require",
    "?ssl%5B%5D=require",
    "?ssl=require%00",
    "?ssl%00=require",
    "?ssl=require\n",
    "?ssl=require\t",
    "?ssl=req\u200buire",
    "?ssl=r\u0435quire",
    "?\u0455sl=require",
    "?ssl=require?x=1",
    "?&&ssl=require&x",
    "?ssl==require",
    "??ssl=require",
    "?ssl=require?",
]


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("q", REJECTED)
def test_rejected_query_keys_for_database_url(tmp_path: Path, q: str) -> None:
    with pytest.raises(ValidationError) as ei:
        make(tmp_path, database_url=BASE + q)
    msg = str(ei.value)
    assert "AEGIS_DATABASE_URL" in msg
    for frag in (
        "evil",
        "203.0.113.9",
        "other",
        "-c role",
        "/tmp/s",
        "synthetic",
        "disable",
    ):
        if frag in q:
            assert frag not in msg, (q, msg)


BLANK_SSL = [
    "?ssl=",
    "?ssl",
    "?ssl=&ssl=require",
    "?ssl=require&ssl=",
    "?ssl=require&ssl",
    "?ssl&ssl=require",
    "?%73sl=",
    "?%73sl",
    "?ssl=%20",
    "?ssl=+",
    "?ssl=%09",
    "?ssl=%00",
    "?ssl=%",
    "?ssl=%2",
    "?ssl=%zz",
    "?ssl=require&x=",
    "?x=&ssl=require",
    "?ssl=&",
    "?&ssl=",
    "?ssl&",
    "?ssl=require&%73sl=",
    "?ssl=%20&ssl=%20",
    "?%73sl=%72equire&ssl=",
    "?ssl=require;ssl=",
]


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("q", BLANK_SSL)
def test_blank_or_valueless_ssl_forms_are_rejected_for_database_url(
    tmp_path: Path, q: str
) -> None:
    """QA-S1T04-018 closed: make_url drops blank values, so `?ssl=` / `?ssl` used to be accepted and meant
    'no TLS' (driver default prefer). Every blank/valueless/duplicate-blank form is now refused, and the
    error never echoes the query."""
    with pytest.raises(ValidationError) as ei:
        make(tmp_path, database_url=BASE + q)
    msg = str(ei.value) + repr(ei.value.errors(include_input=False))
    assert "AEGIS_DATABASE_URL" in msg and "allow-list" in msg


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "q", ["?ssl=", "?ssl", "?", "?&", "?&&", "?ssl=%20", "?%73sl", "?x="]
)
def test_blank_forms_are_rejected_for_redis_url_except_empty_query(
    tmp_path: Path, q: str
) -> None:
    """redis_url allows no query key; a lone `?` / `?&` carries no pair and stays inert (characterised)."""
    if q in {"?", "?&", "?&&"}:
        make(tmp_path, redis_url="redis://r:6379/0" + q)
        return
    with pytest.raises(ValidationError):
        make(tmp_path, redis_url="redis://r:6379/0" + q)


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "q",
    [
        "?ssl=require&&",
        "?&ssl=require",
        "?ssl=require&",
        "?",
        "?&",
        "?&&ssl=verify-full&&",
    ],
)
def test_empty_pairs_are_inert_and_never_weaken_tls(tmp_path: Path, q: str) -> None:
    """Empty `&` segments carry no pair: accepted, and the effective ssl is the allowed value or absent."""
    s = make(tmp_path, database_url=BASE + q)
    for fn in (build_app_url, build_owner_url):
        u = fn(s)
        _, kw = u.get_dialect()().create_connect_args(u)
        assert kw.get("ssl") in (None, "require", "verify-full")
        assert set(kw) <= {"host", "port", "user", "password", "database", "ssl"}


@pytest.mark.req("SR-16")
def test_blank_ssl_error_does_not_echo_neighbouring_values(tmp_path: Path) -> None:
    with pytest.raises(ValidationError) as ei:
        make(tmp_path, database_url=BASE + "?ssl=&x=SYNTH-SECRET-Zq9")
    assert "SYNTH-SECRET-Zq9" not in str(ei.value) + repr(
        ei.value.errors(include_input=False)
    )


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "q",
    [r for r in REJECTED if not r.startswith(("?ssl", "?SSL", "?Ssl", "??ssl"))]
    + ["?ssl=require", "?ssl=verify-full"],
)
def test_every_query_is_rejected_for_redis_url(tmp_path: Path, q: str) -> None:
    """redis_url: no query at all (TLS is chosen by the rediss:// scheme)."""
    with pytest.raises(ValidationError) as ei:
        make(tmp_path, redis_url="redis://r:6379/0" + q)
    assert "AEGIS_REDIS_URL" in str(ei.value)


@pytest.mark.req("SR-16")
def test_error_never_echoes_value_even_with_secret_like_content(tmp_path: Path) -> None:
    for url in (
        BASE + "?password=SYNTH-SECRET-Zq9&user=SYNTH-USER-Zq9",
        BASE + "#SYNTH-SECRET-Zq9",
        BASE + "?ssl=SYNTH-SECRET-Zq9",
        "postgresql+asyncpg://aegis_app:SYNTH-SECRET-Zq9@h/db",
    ):
        with pytest.raises(ValidationError) as ei:
            make(tmp_path, database_url=url)
        blob = str(ei.value) + repr(ei.value.errors(include_input=False))
        assert "SYNTH-SECRET-Zq9" not in blob and "SYNTH-USER-Zq9" not in blob, url
        assert "input_value" not in str(ei.value)


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "q",
    [
        "",
        "?ssl=require",
        "?ssl=verify-ca",
        "?ssl=verify-full",
        "?ssl=%72equire",
        "?%73sl=require",
    ],
)
def test_allowed_forms_pass_and_reach_the_driver_correctly(
    tmp_path: Path, q: str
) -> None:
    s = make(tmp_path, database_url=BASE + q)
    for fn in (build_app_url, build_owner_url):
        u = fn(s)
        _, kw = u.get_dialect()().create_connect_args(u)
        assert kw["host"] == "h" and kw["port"] == 5432 and kw["database"] == "aegissoc"
        assert kw["password"] == "synthetic-QA-pw"
        assert kw["user"] in {"aegis_app", "aegis_owner"}
        assert set(kw) <= {"host", "port", "user", "password", "database", "ssl"}, set(
            kw
        )
        if "ssl" in kw:
            assert kw["ssl"] in ALLOWED_SSL


@pytest.mark.req("SR-16")
def test_bare_ssl_key_note_percent_encoded_key_decodes_to_allowed_key(
    tmp_path: Path,
) -> None:
    """Observation (S4, doc mismatch): the config comment says '%73sl is rejected like any other unknown key',
    but both parsers percent-decode keys, so '%73sl=require' IS ssl=require and is accepted. Harmless: it is
    exactly the allowed key with an allowed value (see test above); only the comment is inaccurate."""
    make(tmp_path, database_url=BASE + "?%73sl=require")


# ---- parser differentials: '#', control characters, userinfo/host/path tricks --------------------

FRAGMENTS = [
    "#?user=evil",
    "?x=1#&user=evil",
    "?x=1#&host=evil.example&dbname=other&options=-c%20role%3Dx",
    "?x=1#&password=attacker-chosen",
    "#frag",
    "?x=1#frag",
    "#",
    "#&host=evil.example",
    "?ssl=require#",
    "?ssl=require#&user=evil",
    "#?ssl=require",
    "%23?user=evil",
    "?ssl=require%23",
    "?ssl=require&x%23=1",
]


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("q", FRAGMENTS)
def test_fragment_forms_are_rejected_or_harmless(tmp_path: Path, q: str) -> None:
    """QA-S1T04-012 closed: either rejected, or (percent-encoded '#', which both parsers decode the same way)
    nothing but the allowed keys reach the driver."""
    try:
        s = make(tmp_path, database_url=BASE + q)
    except ValidationError:
        return
    u = build_app_url(s)
    _, kw = u.get_dialect()().create_connect_args(u)
    assert kw.get("user") == "aegis_app" and kw.get("host") == "h", {
        k: v for k, v in kw.items() if k != "password"
    }
    assert kw.get("password") == "synthetic-QA-pw"
    assert set(kw) <= {"host", "port", "user", "password", "database", "ssl"}


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "q", ["#frag", "?x=1#frag", "#", "#&host=evil.example", "#?user=evil"]
)
def test_literal_hash_is_rejected_outright_for_both_urls(
    tmp_path: Path, q: str
) -> None:
    with pytest.raises(ValidationError):
        make(tmp_path, database_url=BASE + q)
    with pytest.raises(ValidationError):
        make(tmp_path, redis_url="redis://r:6379/0" + q)


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("bad", ["\n", "\r", "\t", "\x00", "\x1f", "\x7f", "\r\n"])
@pytest.mark.parametrize("pos", ["host", "path", "query", "prefix_ws", "scheme"])
def test_control_characters_rejected_anywhere(
    tmp_path: Path, bad: str, pos: str
) -> None:
    url = {
        "host": f"postgresql+asyncpg://aegis_app@h{bad}:5432/aegissoc",
        "path": f"postgresql+asyncpg://aegis_app@h:5432/aegis{bad}soc",
        "query": f"{BASE}?ssl=require{bad}",
        "prefix_ws": f"{bad}{BASE}",
        "scheme": f"postgresql{bad}+asyncpg://aegis_app@h:5432/aegissoc",
    }[pos]
    with pytest.raises(ValidationError):
        make(tmp_path, database_url=url)


@pytest.mark.req("SR-16")
def test_semicolon_is_not_a_separator(tmp_path: Path) -> None:
    with pytest.raises(ValidationError):
        make(tmp_path, database_url=BASE + "?x=1;user=evil")
    with pytest.raises(ValidationError):
        make(tmp_path, database_url=BASE + "?ssl=require;user=evil")


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "url",
    [
        "postgresql+asyncpg://aegis_app:pw@h:5432/aegissoc",
        "postgresql+asyncpg://aegis_app:@h:5432/aegissoc",
        "postgresql+asyncpg://aegis_app:p%40ss@h/aegissoc",
        "postgresql+asyncpg://x@aegis_app:pw@h/aegissoc",
        "postgresql+asyncpg://:pw@h/aegissoc",
        "postgresql+asyncpg://aegis_app:pw@h:5432/aegissoc?ssl=require",
    ],
)
def test_userinfo_password_variants_still_rejected(tmp_path: Path, url: str) -> None:
    with pytest.raises(ValidationError):
        make(tmp_path, database_url=url)


@pytest.mark.req("SR-16")
def test_userinfo_without_password_accepted(tmp_path: Path) -> None:
    make(tmp_path, database_url="postgresql+asyncpg://aegis_app@h:5432/aegissoc")
    make(
        tmp_path,
        database_url="postgresql+asyncpg://aegis_app@h:5432/aegissoc?ssl=verify-full",
    )


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "url",
    [
        "",
        "x",
        "postgresql",
        "://",
        "postgresql+asyncpg://",
        "postgresql+asyncpg:///",
        "postgresql+asyncpg://[::1",
        "postgresql+asyncpg://h:notaport/db",
    ],
)
def test_unparseable_urls_are_a_clean_validation_error(
    tmp_path: Path, url: str
) -> None:
    """No raw ArgumentError / ValueError traceback with the value."""
    try:
        make(tmp_path, database_url=url)
    except ValidationError as exc:
        assert (
            url == ""
            or url not in str(exc)
            or url in {"x", "postgresql", "://"}
            and "input_value" not in str(exc)
        )
    except Exception as exc:  # noqa: BLE001
        pytest.fail(f"non-ValidationError {type(exc).__name__} for {url!r}")


@pytest.mark.req("SR-16")
def test_default_urls_and_documented_values_are_accepted() -> None:
    from aegissoc.core.config import Settings as S

    f = Path(os.environ.get("TMPDIR", "/tmp")) / "qa-default-pw"
    f.write_text("pw\n")
    f.chmod(0o600)
    try:
        s = S(_env_file=None, env="ci", database_password_file=f, redis_password_file=f)  # type: ignore[call-arg]
        assert s.database_url == "postgresql+asyncpg://aegis_app@postgres:5432/aegissoc"
        assert s.redis_url == "redis://redis:6379/0"
        S(
            _env_file=None,
            env="ci",
            redis_url="rediss://redis:6380/1",
            database_password_file=f,
            redis_password_file=f,
        )  # type: ignore[call-arg]
    finally:
        f.unlink()


# ---- differential fuzz: whatever is accepted must yield only allowed driver arguments -------------

ALPHABET = [
    "?",
    "&",
    "=",
    "#",
    ";",
    "%",
    "%23",
    "%26",
    "%3F",
    "%3D",
    "%00",
    "%25",
    " ",
    "+",
    "/",
    "@",
    ":",
    "\\",
    "[",
    "]",
    "ssl",
    "SSL",
    "user",
    "host",
    "password",
    "dbname",
    "options",
    "port",
    "require",
    "disable",
    "verify-full",
    "x",
    "1",
    "evil",
    "\u200b",
    "\u0430",
    "\n",
    "%73sl",
    "%75ser",
    ".",
    ",",
    "'",
    '"',
    "{",
    "}",
    "|",
    "~",
]


def _fuzz_urls(n: int) -> list[tuple[str, bool]]:
    import random

    rng = random.Random(20261123)
    out: list[tuple[str, bool]] = []  # (url, authority_untouched)
    for _ in range(n):
        suffix = "".join(rng.choice(ALPHABET) for _ in range(rng.randint(1, 9)))
        cut = rng.choice([0, 0, 0, 1, 2, 3])
        base = [
            BASE,
            "postgresql+asyncpg://aegis_app@h:5432/aegissoc",
            "postgresql+asyncpg://aegis_app@h:5432",
            "postgresql+asyncpg://aegis_app@h",
        ][cut if cut < 4 else 0]
        out.append((base + suffix, cut < 2))
    # mutate inside the authority too
    for _ in range(n // 4):
        mid = "".join(rng.choice(ALPHABET) for _ in range(rng.randint(1, 4)))
        out.append(
            (
                f"postgresql+asyncpg://aegis_app{mid}@h:5432/aegissoc"
                + rng.choice(["", "?ssl=require"]),
                False,
            )
        )
        out.append(
            (
                f"postgresql+asyncpg://aegis_app@h{mid}:5432/aegissoc"
                + rng.choice(["", "?ssl=require"]),
                False,
            )
        )
    return out


@pytest.mark.req("SR-16")
def test_fuzz_accepted_urls_never_override_connection_parameters(
    tmp_path: Path,
) -> None:
    accepted = 0
    for url, authority_untouched in _fuzz_urls(6000):
        try:
            s = make(tmp_path, database_url=url)
        except ValidationError:
            continue
        except Exception as exc:  # noqa: BLE001
            pytest.fail(f"non-ValidationError {type(exc).__name__} for {url!r}")
        accepted += 1
        for fn, role in (
            (build_app_url, "aegis_app"),
            (build_owner_url, "aegis_owner"),
        ):
            u = fn(s)
            try:
                _, kw = u.get_dialect()().create_connect_args(u)
            except Exception:  # noqa: BLE001, S112  unusable URL fails at connect time, never silently re-targets
                continue
            assert set(kw) <= {"host", "port", "user", "password", "database", "ssl"}, (
                url,
                set(kw),
            )
            if authority_untouched:
                assert kw.get("user") == role, (url, kw.get("user"))
            assert kw.get("password") == "synthetic-QA-pw", url
            if authority_untouched and "host" in kw:
                assert kw["host"] == "h", (url, kw["host"])
            if "ssl" in kw:
                assert kw["ssl"] in ALLOWED_SSL, (url, kw["ssl"])
    assert accepted > 50  # the fuzz really exercised the accept path


@pytest.mark.req("SR-16")
def test_fuzz_redis_accepted_urls_have_no_query_or_fragment(tmp_path: Path) -> None:
    from urllib.parse import urlsplit

    for suffix in (
        "".join(x)
        for x in [
            ["?", "x"],
            ["&", "x"],
            ["#", "x"],
            ["?x=1"],
            ["/1"],
            ["/1/2"],
            [";a=b"],
            ["%3Fa=b"],
        ]
    ):
        try:
            s = make(tmp_path, redis_url="redis://r:6379/0" + suffix)
        except ValidationError:
            continue
        sp = urlsplit(s.redis_url)
        assert not sp.query and not sp.fragment, suffix
