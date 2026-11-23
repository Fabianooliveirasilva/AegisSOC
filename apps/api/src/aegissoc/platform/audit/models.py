"""platform.audit.models: the append-only ``audit_log`` table (DATABASE_DESIGN section 2.1).

Mirrors migration ``0001_platform``. Only ``platform.audit`` imports this module
(import-linter). Immutability is enforced in the database (grants and triggers, SR-17), not
here: the ORM has no update or delete path for this table and none must be added.
"""

import uuid
from datetime import datetime
from typing import Any

from sqlalchemy import BigInteger, CheckConstraint, DateTime, Identity, Text, func
from sqlalchemy.dialects.postgresql import INET, JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from aegissoc.core.db import Base

ACTOR_TYPES = ("user", "api_key", "system", "ai_suggested_user")
OUTCOMES = ("success", "denied", "failure")
# Lower-case dotted identifiers (auth.login.success); mirrors migration 0001_platform.
ACTION_PATTERN = r"^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$"
ACTION_CHECK = "action ~ '" + ACTION_PATTERN + "' AND length(action) <= 100"


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (
        CheckConstraint(
            "actor_type IN ('user', 'api_key', 'system', 'ai_suggested_user')", name="actor_type"
        ),
        CheckConstraint("outcome IN ('success', 'denied', 'failure')", name="outcome"),
        CheckConstraint(ACTION_CHECK, name="action_format"),
    )

    id: Mapped[int] = mapped_column(BigInteger, Identity(always=True), primary_key=True)
    occurred_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, server_default=func.now()
    )
    actor_type: Mapped[str] = mapped_column(Text, nullable=False)
    actor_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    actor_label: Mapped[str | None] = mapped_column(Text, nullable=True)
    action: Mapped[str] = mapped_column(Text, nullable=False)
    target_type: Mapped[str | None] = mapped_column(Text, nullable=True)
    target_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    outcome: Mapped[str] = mapped_column(Text, nullable=False)
    ip: Mapped[str | None] = mapped_column(INET, nullable=True)
    request_id: Mapped[str | None] = mapped_column(Text, nullable=True)
    details: Mapped[dict[str, Any]] = mapped_column(JSONB, nullable=False, server_default="{}")
