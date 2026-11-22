"""platform.auth.models: the ``users`` table (DATABASE_DESIGN section 2.1).

Mirrors migration ``0001_platform``. Only ``platform.auth`` imports this module
(import-linter). The application role has SELECT/INSERT/UPDATE and no DELETE: users are
deactivated (``is_active``), never removed, so audit rows keep a resolvable actor.
"""

import uuid
from datetime import datetime

from sqlalchemy import Boolean, CheckConstraint, DateTime, Text, UniqueConstraint, func, text
from sqlalchemy.dialects.postgresql import CITEXT, UUID
from sqlalchemy.orm import Mapped, mapped_column

from aegissoc.core.db import Base
from aegissoc.core.ids import new_id

ROLES = ("admin", "detection_engineer", "analyst", "viewer")
USERNAME_PATTERN = "^[a-z0-9._-]{3,64}$"
# citext compares case-insensitively, including the regex operator, so the check casts to
# text: without it "ADMIN" would satisfy [a-z]. Usernames are stored lower-case.
USERNAME_CHECK = "username::text ~ '" + USERNAME_PATTERN + "'"


class User(Base):
    __tablename__ = "users"
    __table_args__ = (
        UniqueConstraint("username", name="uq_users_username"),
        UniqueConstraint("email", name="uq_users_email"),
        CheckConstraint(USERNAME_CHECK, name="username_format"),
        CheckConstraint(
            "role IN ('admin', 'detection_engineer', 'analyst', 'viewer')", name="role"
        ),
        CheckConstraint("email IS NULL OR length(email::text) > 0", name="email_not_empty"),
    )

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=new_id)
    username: Mapped[str] = mapped_column(CITEXT, nullable=False)
    display_name: Mapped[str] = mapped_column(Text, nullable=False)
    email: Mapped[str | None] = mapped_column(CITEXT, nullable=True)
    password_hash: Mapped[str] = mapped_column(Text, nullable=False)
    role: Mapped[str] = mapped_column(Text, nullable=False)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default=text("true"))
    last_failed_login_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    password_changed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now(), onupdate=func.now()
    )
