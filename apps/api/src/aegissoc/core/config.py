"""Application settings (DEPLOYMENT §2).

All settings come from environment variables prefixed ``AEGIS_``. Secrets are never
read from plain environment variables: a ``*_FILE`` variable points at a file (a Docker
secret mounted under ``/run/secrets``) and the value is loaded from it (SR-16).

Only the settings Sprint 1 uses are declared here; later tasks add theirs.
"""

import ipaddress
import os
import stat
from pathlib import Path
from typing import Literal, Self
from urllib.parse import parse_qsl, urlsplit

from pydantic import PrivateAttr, SecretStr, ValidationInfo, field_validator, model_validator
from pydantic_core import PydanticCustomError
from pydantic_settings import BaseSettings, SettingsConfigDict
from sqlalchemy.engine import make_url
from sqlalchemy.exc import ArgumentError

MAX_SECRET_BYTES = 4096

type ProxyNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network


def _parse_proxy_cidrs(value: str) -> tuple[ProxyNetwork, ...]:
    """Parse ``AEGIS_TRUSTED_PROXY_CIDRS`` (SR-41). Empty or whitespace trusts no proxy.

    Entries are comma-separated, stripped, and parsed strictly (no host bits set; a bare
    address is a /32 or /128). An empty element is refused, so is an IPv6 zone id (matching
    would ignore it), and so is prefix length 0: a catch-all would trust every peer. Errors
    never echo the submitted value.
    """
    variable = "AEGIS_TRUSTED_PROXY_CIDRS"
    if not value.strip():
        return ()
    networks: list[ProxyNetwork] = []
    for entry in value.split(","):
        entry = entry.strip()
        if not entry:
            raise ValueError(f"{variable} must not contain an empty entry")
        if "%" in entry:
            raise ValueError(f"{variable} must not contain an IPv6 zone id")
        try:
            network = ipaddress.ip_network(entry, strict=True)
        except ValueError:
            raise ValueError(f"{variable} has an entry that is not a valid CIDR") from None
        if (
            isinstance(network, ipaddress.IPv6Network)
            and network.network_address.ipv4_mapped is not None
        ):
            # Peers are normalised to IPv4, so an IPv4-mapped network could never match.
            raise ValueError(f"{variable} must not contain an IPv4-mapped IPv6 network")
        if network.prefixlen == 0:
            raise ValueError(f"{variable} must not trust every address (prefix length 0)")
        networks.append(network)
    return tuple(networks)


# Query-string allow-list per URL setting (SR-16). Anything not listed is rejected, so no
# user, host, port, database, options, credential, ``dsn``, ``server_settings``,
# ``command_timeout``, ``direct_tls`` ... can be smuggled in through the URL: the secret-file
# password is attached to the parsed URL and would be sent wherever an override points.
# database_url: only ``ssl`` and only with a verifying/encrypting mode (no ``disable``,
# ``allow`` or ``prefer``, which can fall back to plaintext). redis_url: no query at all
# (TLS is chosen by the ``rediss://`` scheme). Keys are compared exactly after percent
# decoding (``%73sl`` decodes to ``ssl`` and is accepted, as the engine reads it the same way);
# ``SSL`` is not ``ssl`` and is rejected like any other unknown key. A key without a value
# (``?ssl``, ``?ssl=``) is rejected: ``make_url`` drops it and the driver would fall back to
# ``prefer`` (QA-S1T04-018).
_ALLOWED_URL_QUERY: dict[str, dict[str, frozenset[str]]] = {
    "database_url": {"ssl": frozenset({"require", "verify-ca", "verify-full"})},
    "redis_url": {},
}


def _check_url(value: str, field: str, variable: str) -> None:
    """Validate with the parser the engine uses (SQLAlchemy ``make_url``), never ``urlsplit``.

    Two parsers disagreeing about where the query string ends was QA-S1T04-012: ``urlsplit``
    drops everything after ``#`` while ``make_url`` reads it as query keys. So a ``#`` is
    rejected outright, and the query is judged from ``make_url(value).query``. No error
    message includes the key or the value.
    """
    if "#" in value or any(ord(c) < 0x20 or ord(c) == 0x7F for c in value):
        raise ValueError(f"{variable} must not contain '#' or control characters")
    try:
        url = make_url(value)
        raw_pairs = parse_qsl(urlsplit(value).query, keep_blank_values=True)
    except (ArgumentError, ValueError):
        raise ValueError(f"{variable} is not a valid URL") from None
    allowed = _ALLOWED_URL_QUERY[field]
    # make_url silently drops blank values (``?password=``, ``?ssl=``); judge the raw pairs
    # too, so nothing outside the allow-list is accepted even when it would be inert today.
    if any(k not in allowed or v not in allowed[k] for k, v in raw_pairs):
        names = ", ".join(sorted(allowed)) or "none"
        raise ValueError(
            f"{variable} query string is restricted to an allow-list (allowed keys: {names})"
        )
    if url.password is not None:
        file_variable = variable.removesuffix("_URL") + "_PASSWORD_FILE"
        raise ValueError(f"{variable} must not contain a password; use {file_variable}")
    for key, val in url.query.items():
        if not isinstance(val, str) or key not in allowed or val not in allowed[key]:
            names = ", ".join(sorted(allowed)) or "none"
            raise ValueError(
                f"{variable} query string is restricted to an allow-list (allowed keys: {names})"
            )


def _setting_error(variable: str, reason: str) -> PydanticCustomError:
    """A model-level error typed after its environment variable.

    Such errors have an empty ``loc``, and the startup log keeps only ``loc`` and ``type``
    (SR-18), so the type is what tells the operator which setting failed.
    """
    return PydanticCustomError(f"{variable.lower()}_invalid", "{reason}", {"reason": reason})


def read_secret_file(path: Path) -> SecretStr:
    """Read a secret from ``path``.

    The file must be a regular file of at most ``MAX_SECRET_BYTES`` (a FIFO or device would
    block startup, a huge file would be loaded into memory). One trailing newline (LF or
    CRLF) is removed; nothing else is stripped. A value that is empty or only whitespace is
    rejected. Errors name the file but never include its content.
    """
    try:
        # O_NONBLOCK so that opening a FIFO cannot block; the type is checked on the fd.
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError as exc:
        reason = exc.strerror or "I/O error"
        raise ValueError(f"secret file {path} cannot be read: {reason}") from None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            raise ValueError(f"secret file {path} is not a regular file")
        raw = os.read(fd, MAX_SECRET_BYTES + 1)
    except OSError as exc:
        reason = exc.strerror or "I/O error"
        raise ValueError(f"secret file {path} cannot be read: {reason}") from None
    finally:
        os.close(fd)
    if len(raw) > MAX_SECRET_BYTES:
        raise ValueError(f"secret file {path} is too large (limit {MAX_SECRET_BYTES} bytes)")
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ValueError(f"secret file {path} is not valid UTF-8") from None
    if text.endswith("\r\n"):
        text = text[:-2]
    elif text.endswith("\n"):
        text = text[:-1]
    if not text.strip():
        raise ValueError(f"secret file {path} is empty or only whitespace")
    return SecretStr(text)


class Settings(BaseSettings):
    """Process configuration. Immutable once created.

    A ``ValidationError`` raised here does not echo submitted values in its message. Code
    that serialises ``exc.errors()`` must pass ``include_input=False``.
    """

    # hide_input_in_errors: a ValidationError must never echo what was submitted (SR-18).
    model_config = SettingsConfigDict(
        env_prefix="AEGIS_", extra="forbid", frozen=True, hide_input_in_errors=True
    )

    env: Literal["local", "ci"] = "local"
    database_url: str = "postgresql+asyncpg://aegis_app@postgres:5432/aegissoc"
    database_password_file: Path | None = None
    # Password of aegis_owner (DDL). Used ONLY by the migrations (alembic env.py). It is
    # optional everywhere: the api and worker are deployed without it and never read it
    # (DATABASE_DESIGN section 6), so a runtime process that is handed it by mistake is the
    # only way it is ever loaded. Same file rules as every other secret (SR-16).
    database_owner_password_file: Path | None = None
    redis_url: str = "redis://redis:6379/0"
    redis_password_file: Path | None = None
    # Comma-separated CIDRs of the reverse proxies whose X-Forwarded-* headers are honoured
    # (SR-41). Empty trusts no proxy. Parsed once into ``trusted_proxy_networks``.
    trusted_proxy_cidrs: str = ""

    # Loaded from the *_FILE settings; private so no environment variable can set them.
    _database_password: SecretStr | None = PrivateAttr(default=None)
    _database_owner_password: SecretStr | None = PrivateAttr(default=None)
    _redis_password: SecretStr | None = PrivateAttr(default=None)
    _trusted_proxy_networks: tuple[ProxyNetwork, ...] = PrivateAttr(default=())

    @field_validator("database_url", "redis_url")
    @classmethod
    def _no_password_in_url(cls, value: str, info: ValidationInfo) -> str:
        name = str(info.field_name)
        _check_url(value, name, f"AEGIS_{name.upper()}")
        return value

    @model_validator(mode="after")
    def _parse_trusted_proxies(self) -> Self:
        try:
            self._trusted_proxy_networks = _parse_proxy_cidrs(self.trusted_proxy_cidrs)
        except ValueError as exc:
            raise _setting_error("AEGIS_TRUSTED_PROXY_CIDRS", str(exc)) from None
        return self

    @model_validator(mode="after")
    def _load_secrets(self) -> Self:
        self._database_password = self._load(
            "AEGIS_DATABASE_PASSWORD_FILE", self.database_password_file
        )
        self._redis_password = self._load("AEGIS_REDIS_PASSWORD_FILE", self.redis_password_file)
        if self.database_owner_password_file is not None:
            variable = "AEGIS_DATABASE_OWNER_PASSWORD_FILE"
            try:
                self._database_owner_password = read_secret_file(self.database_owner_password_file)
            except ValueError as exc:
                raise _setting_error(variable, f"{variable}: {exc}") from None
        return self

    def _load(self, variable: str, path: Path | None) -> SecretStr | None:
        if path is None:
            if self.env == "ci":
                return None
            raise _setting_error(variable, f"{variable} must be set unless AEGIS_ENV=ci")
        try:
            return read_secret_file(path)
        except ValueError as exc:
            raise _setting_error(variable, f"{variable}: {exc}") from None

    @property
    def database_password(self) -> SecretStr | None:
        return self._database_password

    @property
    def database_owner_password(self) -> SecretStr | None:
        """aegis_owner password; ``None`` unless the migrations were given the file."""
        return self._database_owner_password

    @property
    def redis_password(self) -> SecretStr | None:
        return self._redis_password

    @property
    def trusted_proxy_networks(self) -> tuple[ProxyNetwork, ...]:
        """Networks whose peers may set X-Forwarded-*; empty trusts nobody (SR-41)."""
        return self._trusted_proxy_networks
