"""ORM models mirror DATABASE_DESIGN section 2.1 (DB-free checks; DB checks are integration)."""

import pytest
from sqlalchemy import CheckConstraint

from aegissoc.platform.audit.models import ACTOR_TYPES, OUTCOMES, AuditLog
from aegissoc.platform.auth.models import ROLES, User


def _checks(model: type) -> dict[str, str]:
    return {
        str(c.name): str(c.sqltext)
        for c in model.__table__.constraints  # type: ignore[attr-defined]
        if isinstance(c, CheckConstraint)
    }


@pytest.mark.req("AC-PLAT-08")
def test_users_columns_follow_the_design() -> None:
    cols = User.__table__.c
    assert set(cols.keys()) == {
        "id", "username", "display_name", "email", "password_hash", "role", "is_active",
        "last_failed_login_at", "last_login_at", "password_changed_at", "created_at",
        "updated_at",
    }  # fmt: skip
    assert not cols.username.nullable
    assert cols.email.nullable
    assert not cols.password_hash.nullable
    assert User.__table__.c.id.default is not None  # UUIDv7 generated app side


@pytest.mark.req("AC-PLAT-08")
def test_users_checks_cover_every_role_and_the_username_format() -> None:
    checks = _checks(User)
    assert all(role in checks["ck_users_role"] for role in ROLES)
    assert "username::text" in checks["ck_users_username_format"]
    assert "{3,64}" in checks["ck_users_username_format"]


@pytest.mark.req("AC-PLAT-08")
def test_audit_log_has_no_updated_at_and_an_identity_primary_key() -> None:
    cols = AuditLog.__table__.c
    assert "updated_at" not in cols
    assert cols.id.primary_key
    assert cols.id.identity is not None
    assert not cols.actor_type.nullable
    assert cols.actor_id.nullable


@pytest.mark.req("AC-PLAT-08")
def test_audit_log_checks_cover_every_actor_type_and_outcome() -> None:
    checks = _checks(AuditLog)
    assert all(t in checks["ck_audit_log_actor_type"] for t in ACTOR_TYPES)
    assert all(o in checks["ck_audit_log_outcome"] for o in OUTCOMES)
