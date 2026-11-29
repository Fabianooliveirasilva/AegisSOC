"""core.config: AEGIS_-prefixed settings, *_FILE secret loading, fail fast outside ci."""

import contextlib
import ipaddress
import os
import signal
from collections.abc import Iterator
from pathlib import Path

import pytest
from pydantic import ValidationError

from aegissoc.core.config import Settings, read_secret_file


def _secrets(
    tmp_path: Path, db: str = "db-secret-value", redis: str = "redis-secret-value"
) -> dict[str, str]:
    db_file = tmp_path / "db"
    redis_file = tmp_path / "redis"
    db_file.write_text(db)
    redis_file.write_text(redis)
    return {
        "AEGIS_DATABASE_PASSWORD_FILE": str(db_file),
        "AEGIS_REDIS_PASSWORD_FILE": str(redis_file),
    }


def _load(monkeypatch: pytest.MonkeyPatch, env: dict[str, str]) -> Settings:
    for key in [k for k in list(__import__("os").environ) if k.startswith("AEGIS_")]:
        monkeypatch.delenv(key)
    for key, value in env.items():
        monkeypatch.setenv(key, value)
    return Settings()


@pytest.mark.req("AC-QA-07")
def test_defaults_follow_the_deployment_table(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    s = _load(monkeypatch, _secrets(tmp_path))
    assert s.env == "local"
    assert s.database_url == "postgresql+asyncpg://aegis_app@postgres:5432/aegissoc"
    assert s.redis_url == "redis://redis:6379/0"


@pytest.mark.req("AC-QA-07")
def test_environment_variables_override_defaults(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env = _secrets(tmp_path) | {"AEGIS_REDIS_URL": "redis://elsewhere:6380/1"}
    assert _load(monkeypatch, env).redis_url == "redis://elsewhere:6380/1"


@pytest.mark.req("SR-16")
def test_secrets_are_read_from_files(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    s = _load(monkeypatch, _secrets(tmp_path))
    assert s.database_password is not None
    assert s.database_password.get_secret_value() == "db-secret-value"
    assert s.redis_password is not None
    assert s.redis_password.get_secret_value() == "redis-secret-value"


@pytest.mark.req("SR-18")
def test_secret_values_never_appear_in_repr_or_dump(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    s = _load(monkeypatch, _secrets(tmp_path))
    rendered = repr(s) + str(s) + s.model_dump_json() + str(s.model_dump())
    assert "db-secret-value" not in rendered
    assert "redis-secret-value" not in rendered


@pytest.mark.req("SR-16")
def test_secret_cannot_be_supplied_directly_through_the_environment(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env = _secrets(tmp_path) | {"AEGIS_DATABASE_PASSWORD": "plain-text-in-env"}
    s = _load(monkeypatch, env)
    assert s.database_password is not None
    assert s.database_password.get_secret_value() == "db-secret-value"


@pytest.mark.req("SR-16")
def test_missing_secret_file_setting_fails_fast_outside_ci(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValidationError, match="AEGIS_DATABASE_PASSWORD_FILE"):
        _load(monkeypatch, {})


@pytest.mark.req("SR-16")
def test_unreadable_secret_file_fails_fast(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    env = _secrets(tmp_path) | {"AEGIS_REDIS_PASSWORD_FILE": str(tmp_path / "does-not-exist")}
    with pytest.raises(ValidationError, match="AEGIS_REDIS_PASSWORD_FILE"):
        _load(monkeypatch, env)


@pytest.mark.req("SR-16")
def test_empty_secret_file_fails_fast(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    env = _secrets(tmp_path, db="")
    with pytest.raises(ValidationError, match="empty"):
        _load(monkeypatch, env)


@pytest.mark.req("SR-16")
def test_ci_environment_may_omit_secret_files(monkeypatch: pytest.MonkeyPatch) -> None:
    s = _load(monkeypatch, {"AEGIS_ENV": "ci"})
    assert s.env == "ci"
    assert s.database_password is None
    assert s.redis_password is None


@pytest.mark.req("AC-QA-07")
def test_unknown_environment_name_is_rejected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with pytest.raises(ValidationError):
        _load(monkeypatch, _secrets(tmp_path) | {"AEGIS_ENV": "production"})


@pytest.mark.req("SR-16")
def test_read_secret_file_strips_one_trailing_newline_only(tmp_path: Path) -> None:
    path = tmp_path / "s"
    path.write_text("abc \n")
    assert read_secret_file(path).get_secret_value() == "abc "


@pytest.mark.req("SR-16")
def test_read_secret_file_error_does_not_leak_content(tmp_path: Path) -> None:
    path = tmp_path / "s"
    path.write_bytes(b"\xff\xfe-not-utf8-secret")
    with pytest.raises(ValueError, match="UTF-8") as exc:
        read_secret_file(path)
    assert "not-utf8-secret" not in str(exc.value)


@contextlib.contextmanager
def _deadline(seconds: int) -> Iterator[None]:
    def on_alarm(_signum: int, _frame: object) -> None:
        raise TimeoutError("operation blocked")

    previous = signal.signal(signal.SIGALRM, on_alarm)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


@pytest.mark.req("SR-18")
def test_validation_errors_never_echo_the_submitted_value(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env = _secrets(tmp_path) | {"AEGIS_ENV": "bogus-PWLEAK"}
    with pytest.raises(ValidationError) as exc:
        _load(monkeypatch, env)
    assert "PWLEAK" not in str(exc.value)
    # errors() still carries `input` unless asked otherwise: callers that serialise it must
    # pass include_input=False (documented on Settings).
    assert all("input" not in e for e in exc.value.errors(include_input=False))


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    ("variable", "url"),
    [
        ("AEGIS_REDIS_URL", "redis://:PWLEAK@r:6379/0"),
        ("AEGIS_REDIS_URL", "redis://user:PWLEAK@r:6379/0"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://u:PWLEAK@h:5432/db"),
    ],
)
def test_urls_with_embedded_passwords_are_rejected_without_echoing_them(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, variable: str, url: str
) -> None:
    with pytest.raises(ValidationError, match=variable) as exc:
        _load(monkeypatch, _secrets(tmp_path) | {variable: url})
    assert "PWLEAK" not in str(exc.value)
    assert "_FILE" in str(exc.value)


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    ("variable", "url"),
    [
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h:5432/db?password=PWLEAK"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h:5432/db?PassFile=/x/PWLEAK"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h:5432/db?user=PWLEAK"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h:5432/db?host=PWLEAK"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h:5432/db?port=1&ssl=x"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h:5432/db?dbname=PWLEAK"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h:5432/db?options=PWLEAK"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h:5432/db?%70assword=PWLEAK"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h:5432/db?password="),
        ("AEGIS_REDIS_URL", "redis://r:6379/0?password=PWLEAK"),
        ("AEGIS_REDIS_URL", "redis://r:6379/0?username=PWLEAK"),
    ],
)
def test_urls_cannot_override_connection_parameters_through_the_query_string(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, variable: str, url: str
) -> None:
    with pytest.raises(ValidationError, match=variable) as exc:
        _load(monkeypatch, _secrets(tmp_path) | {variable: url})
    assert "PWLEAK" not in str(exc.value)
    assert "query string" in str(exc.value)


@pytest.mark.req("SR-16")
def test_harmless_query_parameters_are_still_accepted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env = _secrets(tmp_path) | {
        "AEGIS_DATABASE_URL": "postgresql+asyncpg://aegis_app@h/db?ssl=require"
    }
    assert _load(monkeypatch, env).database_url.endswith("?ssl=require")


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    ("variable", "url"),
    [
        # fragment smuggling (QA-S1T04-012 / SEC-02): urlsplit and make_url disagreed
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h/db#?user=PWLEAK"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h/db?ssl=require#&host=PWLEAK"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h/db#"),
        ("AEGIS_REDIS_URL", "redis://r:6379/0#&password=PWLEAK"),
        ("AEGIS_DATABASE_URL", "postgresql+asyncpg://aegis_app@h/db?ssl=require\n"),
    ],
)
def test_fragment_and_control_characters_are_rejected_outright(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, variable: str, url: str
) -> None:
    with pytest.raises(ValidationError, match=variable) as exc:
        _load(monkeypatch, _secrets(tmp_path) | {variable: url})
    assert "PWLEAK" not in str(exc.value)


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    "query",
    [
        "ssl=disable",
        "ssl=prefer",
        "ssl=require&ssl=disable",
        "SSL=require",
        "sslmode=disable",
        "direct_tls=true",
        "server_settings=x",
        "command_timeout=1",
        "dsn=postgresql://evil/x",
        "application_name=x",
        "connect_timeout=5",
        "x=1",
    ],
)
def test_database_url_query_is_an_allow_list_not_a_deny_list(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, query: str
) -> None:
    url = "postgresql+asyncpg://aegis_app@h/db?" + query
    with pytest.raises(ValidationError, match="AEGIS_DATABASE_URL") as exc:
        _load(monkeypatch, _secrets(tmp_path) | {"AEGIS_DATABASE_URL": url})
    assert "query string" in str(exc.value)
    assert query not in str(exc.value)


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("mode", ["require", "verify-ca", "verify-full"])
def test_database_url_accepts_only_encrypting_ssl_modes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, mode: str
) -> None:
    env = _secrets(tmp_path) | {
        "AEGIS_DATABASE_URL": f"postgresql+asyncpg://aegis_app@h/db?ssl={mode}"
    }
    assert _load(monkeypatch, env).database_url.endswith(f"ssl={mode}")


@pytest.mark.req("SR-16")
def test_redis_url_takes_no_query_string(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    with pytest.raises(ValidationError, match="AEGIS_REDIS_URL"):
        _load(monkeypatch, _secrets(tmp_path) | {"AEGIS_REDIS_URL": "redis://r:6379/0?db=3"})


@pytest.mark.req("SR-16")
def test_urls_with_a_username_but_no_password_are_accepted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env = _secrets(tmp_path) | {"AEGIS_DATABASE_URL": "postgresql+asyncpg://aegis_app@h:5432/db"}
    assert _load(monkeypatch, env).database_url.endswith("@h:5432/db")


@pytest.mark.req("SR-16")
def test_fifo_secret_file_is_rejected_instead_of_blocking(tmp_path: Path) -> None:
    fifo = tmp_path / "fifo"
    os.mkfifo(fifo)
    with _deadline(5), pytest.raises(ValueError, match="not a regular file"):
        read_secret_file(fifo)


@pytest.mark.req("SR-16")
def test_directory_and_device_secret_files_are_rejected(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="not a regular file"):
        read_secret_file(tmp_path)
    with pytest.raises(ValueError, match="not a regular file"):
        read_secret_file(Path("/dev/null"))


@pytest.mark.req("SR-16")
def test_oversized_secret_file_is_rejected(tmp_path: Path) -> None:
    path = tmp_path / "big"
    path.write_text("x" * 5000)
    with pytest.raises(ValueError, match="too large"):
        read_secret_file(path)
    path.write_text("x" * 4096)
    assert len(read_secret_file(path).get_secret_value()) == 4096


@pytest.mark.req("SR-16")
def test_secret_file_symlink_to_a_regular_file_is_followed(tmp_path: Path) -> None:
    target = tmp_path / "real"
    target.write_text("linked-secret")
    link = tmp_path / "link"
    link.symlink_to(target)
    assert read_secret_file(link).get_secret_value() == "linked-secret"


@pytest.mark.req("SR-16")
@pytest.mark.parametrize(
    ("content", "expected"), [("abc\r\n", "abc"), ("abc\n", "abc"), ("abc", "abc")]
)
def test_secret_file_line_endings_are_stripped_once(
    tmp_path: Path, content: str, expected: str
) -> None:
    path = tmp_path / "s"
    path.write_bytes(content.encode())
    assert read_secret_file(path).get_secret_value() == expected


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("content", ["\n", "\n\n", "  ", " \n", "\r\n", "\t"])
def test_whitespace_only_secret_files_are_rejected(tmp_path: Path, content: str) -> None:
    path = tmp_path / "s"
    path.write_text(content)
    with pytest.raises(ValueError, match="empty"):
        read_secret_file(path)


@pytest.mark.req("SR-16")
def test_malformed_url_is_rejected_without_echoing_it(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    with pytest.raises(ValidationError, match="not a valid URL") as exc:
        _load(monkeypatch, _secrets(tmp_path) | {"AEGIS_REDIS_URL": "redis://[PWLEAK"})
    assert "PWLEAK" not in str(exc.value)


@pytest.mark.req("SR-16")
def test_io_error_while_reading_a_secret_names_the_file_not_the_content(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    path = tmp_path / "s"
    path.write_text("never-shown")

    def failing_read(_fd: int, _size: int) -> bytes:
        raise OSError(5, "Input/output error")

    monkeypatch.setattr(os, "read", failing_read)
    with pytest.raises(ValueError, match="cannot be read: Input/output error") as exc:
        read_secret_file(path)
    assert "never-shown" not in str(exc.value)


@pytest.mark.req("SR-16")
def test_owner_password_is_optional_and_not_loaded_by_default(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    s = _load(monkeypatch, _secrets(tmp_path))
    assert s.database_owner_password_file is None
    assert s.database_owner_password is None


@pytest.mark.req("SR-16")
def test_owner_password_is_read_from_its_file_and_never_rendered(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    owner = tmp_path / "owner"
    owner.write_text("owner-secret-value\n")
    s = _load(monkeypatch, _secrets(tmp_path) | {"AEGIS_DATABASE_OWNER_PASSWORD_FILE": str(owner)})
    assert s.database_owner_password is not None
    assert s.database_owner_password.get_secret_value() == "owner-secret-value"
    rendered = repr(s) + str(s) + s.model_dump_json() + str(s.model_dump())
    assert "owner-secret-value" not in rendered


@pytest.mark.req("SR-16")
def test_owner_password_cannot_come_from_a_plain_variable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    env = _secrets(tmp_path) | {"AEGIS_DATABASE_OWNER_PASSWORD": "plain-text-in-env"}
    assert _load(monkeypatch, env).database_owner_password is None


@pytest.mark.req("SR-16")
def test_unreadable_or_empty_owner_password_file_fails_fast(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    missing = _secrets(tmp_path) | {"AEGIS_DATABASE_OWNER_PASSWORD_FILE": str(tmp_path / "nope")}
    with pytest.raises(ValidationError, match="AEGIS_DATABASE_OWNER_PASSWORD_FILE"):
        _load(monkeypatch, missing)
    empty = tmp_path / "empty"
    empty.write_text("")
    with pytest.raises(ValidationError, match="empty"):
        _load(monkeypatch, _secrets(tmp_path) | {"AEGIS_DATABASE_OWNER_PASSWORD_FILE": str(empty)})


@pytest.mark.req("SR-16")
@pytest.mark.parametrize("query", ["ssl", "ssl=", "ssl=&x=1"])
def test_database_url_ssl_without_a_value_is_rejected(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, query: str
) -> None:
    """QA-S1T04-018: make_url drops a blank value and the driver would fall back to prefer."""
    with pytest.raises(ValidationError, match="allow-list"):
        _load(
            monkeypatch,
            _secrets(tmp_path)
            | {"AEGIS_DATABASE_URL": "postgresql+asyncpg://aegis_app@h/db?" + query},
        )


@pytest.mark.req("SR-41")
@pytest.mark.parametrize("raw", ["", "  "])
def test_trusted_proxy_cidrs_default_trusts_nobody(raw: str) -> None:
    assert Settings(env="ci").trusted_proxy_networks == ()
    assert Settings(env="ci", trusted_proxy_cidrs=raw).trusted_proxy_networks == ()


@pytest.mark.req("SR-41")
def test_trusted_proxy_cidrs_parses_comma_separated_v4_and_v6() -> None:
    s = Settings(env="ci", trusted_proxy_cidrs="172.20.0.0/16, 10.0.0.5 ,fd00::/8")
    assert s.trusted_proxy_networks == (
        ipaddress.IPv4Network("172.20.0.0/16"),
        ipaddress.IPv4Network("10.0.0.5/32"),
        ipaddress.IPv6Network("fd00::/8"),
    )


@pytest.mark.req("SR-41")
@pytest.mark.parametrize(
    "raw",
    [
        "not-an-ip",
        "10.0.0.1/33",
        "10.0.0.1/24",
        "10.0.0.0/8,",
        "0.0.0.0/0",
        "::/0",
        "::ffff:0:0/96",
        "::ffff:10.0.0.0/104",
        "fe80::%eth0/64",
        "fe80::1%1/128",
    ],
)
def test_trusted_proxy_cidrs_refuses_invalid_entries(raw: str) -> None:
    with pytest.raises(ValidationError, match="AEGIS_TRUSTED_PROXY_CIDRS") as info:
        Settings(env="ci", trusted_proxy_cidrs=raw)
    assert raw not in str(info.value)


@pytest.mark.req("SR-18")
@pytest.mark.parametrize(
    ("overrides", "variable"),
    [
        ({"AEGIS_TRUSTED_PROXY_CIDRS": "not-a-cidr"}, "AEGIS_TRUSTED_PROXY_CIDRS"),
        ({"AEGIS_DATABASE_PASSWORD_FILE": "/nonexistent/x"}, "AEGIS_DATABASE_PASSWORD_FILE"),
        ({"AEGIS_REDIS_PASSWORD_FILE": "/nonexistent/x"}, "AEGIS_REDIS_PASSWORD_FILE"),
        (
            {"AEGIS_DATABASE_OWNER_PASSWORD_FILE": "/nonexistent/x"},
            "AEGIS_DATABASE_OWNER_PASSWORD_FILE",
        ),
    ],
)
def test_model_level_errors_are_typed_after_the_failing_variable(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, overrides: dict[str, str], variable: str
) -> None:
    with pytest.raises(ValidationError) as info:
        _load(monkeypatch, _secrets(tmp_path) | overrides)
    (error,) = info.value.errors(include_input=False)
    assert error["type"] == f"{variable.lower()}_invalid"
    assert error["msg"].startswith(variable)


@pytest.mark.req("SR-18")
def test_unset_required_secret_file_is_typed_after_its_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    with pytest.raises(ValidationError) as info:
        _load(monkeypatch, {})
    (error,) = info.value.errors(include_input=False)
    assert error["type"] == "aegis_database_password_file_invalid"
    assert error["msg"] == "AEGIS_DATABASE_PASSWORD_FILE must be set unless AEGIS_ENV=ci"
