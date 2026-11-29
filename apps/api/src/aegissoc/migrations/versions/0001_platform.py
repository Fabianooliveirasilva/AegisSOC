r"""platform: users and audit_log with database-enforced immutability.

data_loss: none   (creates objects only; downgrade drops them, which is safe on the empty
                   or disposable database this revision is validated on, protocol section 6)

Implements S1-T04, AC-PLAT-08, SR-17 (DATABASE_DESIGN sections 2.1, 5, 6; audit B-5).

Security model of the objects created here (HC-3 privilege model):

* Run as ``aegis_owner`` only. A guard aborts otherwise, because every object below must be
  owned by ``aegis_owner``: the audit triggers allow exactly that role, and the purge
  function runs as its owner.
* ``aegis_app`` gets SELECT/INSERT/UPDATE on ``users`` (no DELETE: users are deactivated,
  see the sprint text; DATABASE_DESIGN section 6 lists DELETE for module tables in general)
  and SELECT/INSERT only on ``audit_log``. It has no DDL and no TRUNCATE.
* ``audit_log_immutable`` (row level, BEFORE UPDATE OR DELETE) and ``audit_log_no_truncate``
  (statement level, BEFORE TRUNCATE) raise unless ``current_user = 'aegis_owner'``. The
  check uses ``current_user`` only, so no GUC or session variable can switch it off. The
  triggers are ``ENABLE ALWAYS`` so they also fire under
  ``session_replication_role = replica`` (changing that setting is superuser-only anyway).
* ``aegis_purge_audit_before`` is SECURITY DEFINER (so ``current_user`` is ``aegis_owner``
  inside it and the triggers let the delete through), pins ``search_path`` to
  ``public, pg_temp`` (``pg_temp`` last, so a temporary object created by the caller cannot
  shadow a real one), schema-qualifies every name, refuses a cutoff inside the 90-day
  floor, and records an ``audit.retention.purge`` summary row. Execute is revoked from
  PUBLIC and granted to ``aegis_app`` only.
* TEMP on the database is revoked from PUBLIC (``aegis_app`` creates no temporary objects);
  ``downgrade`` grants it back so the base state equals the pre-upgrade state.
* ``audit_log.action`` is constrained to ``^[a-z][a-z0-9_]*(\.[a-z0-9_]+)+$`` and at most 100
  characters (lower-case dotted identifiers such as ``auth.login.success``), so no
  upper-case, whitespace, tab or zero-width lookalike of the reserved action can exist.
* ``downgrade`` takes ACCESS EXCLUSIVE locks on both tables before its emptiness check (no
  insert can slip in between check and drop) and refuses to drop ``users``/``audit_log``
  while they hold rows, unless the environment variable
  ``AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE=1`` is set (a deliberate opt-in
  that no code path sets by itself; only the disposable-DB test harness does).
* ``audit_log_insert_guard`` (row level, BEFORE INSERT, ``ENABLE ALWAYS``, SECURITY INVOKER,
  ``search_path`` pinned) makes ``id`` and ``occurred_at`` server-controlled. For any caller
  other than ``aegis_owner`` it OVERRIDES a supplied ``id`` (taken from the identity
  sequence, so ``OVERRIDING SYSTEM VALUE`` cannot forge or pre-claim ids) and sets
  ``occurred_at = clock_timestamp()`` (no backdating; wall clock, so rows inserted by one
  long transaction still get increasing timestamps, unlike ``now()``); it rejects the reserved
  action
  ``audit.retention.purge`` (only the purge function, which runs as the owner, may write
  it). Choice: override rather than reject, so a mapper that sends values still works and
  the stored row is always the trusted one. ``aegis_app`` has USAGE on the identity sequence
  only because the trigger calls ``nextval`` as the invoker; USAGE does not allow
  ``setval``.
* ``aegis_app`` cannot disable or drop any of these triggers (not the table owner).
* The owner itself is not restricted by the triggers (it runs migrations and the purge
  function); protecting against a compromised owner credential is out of scope here and is
  why only the migrate job ever receives that password.
"""

import os
from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

# Lower-case dotted identifiers; ``$`` matches only at the very end of the string in
# PostgreSQL, so a trailing newline does not slip through.
ACTION_CHECK = "action ~ '^[a-z][a-z0-9_]*(\\.[a-z0-9_]+)+$' AND length(action) <= 100"

_GUARD = """
DO $$
BEGIN
    IF current_user <> 'aegis_owner' THEN
        RAISE EXCEPTION 'migration 0001_platform must run as aegis_owner, not %', current_user;
    END IF;
END
$$
"""

_TRIGGER_FUNCTION = """
CREATE FUNCTION public.audit_log_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    -- current_user, not session_user: inside aegis_purge_audit_before (SECURITY DEFINER)
    -- it is aegis_owner, which is the only sanctioned deletion path.
    IF current_user = 'aegis_owner' THEN
        IF TG_OP = 'DELETE' THEN
            RETURN OLD;
        ELSIF TG_OP = 'UPDATE' THEN
            RETURN NEW;
        END IF;
        RETURN NULL;
    END IF;
    RAISE EXCEPTION 'audit_log is append-only: % denied for role %', TG_OP, current_user
        USING ERRCODE = 'insufficient_privilege';
END
$$
"""

_INSERT_GUARD_FUNCTION = """
CREATE FUNCTION public.audit_log_insert_guard() RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, pg_temp
AS $$
BEGIN
    -- current_user is aegis_owner inside aegis_purge_audit_before (a definer-rights function) and
    -- during migrations; those are the only trusted writers of id/occurred_at/purge rows.
    IF current_user = 'aegis_owner' THEN
        RETURN NEW;
    END IF;
    -- Compared on a normalised form so a case/whitespace lookalike gets the clear reserved
    -- error; the ck_audit_log_action_format CHECK (evaluated after this trigger) guarantees
    -- that no lookalike can be stored anyway (QA-S1T04-011, SEC-14).
    IF pg_catalog.lower(pg_catalog.btrim(NEW.action, E' \t\r\n')) = 'audit.retention.purge' THEN
        RAISE EXCEPTION 'audit action audit.retention.purge is reserved for the purge function'
            USING ERRCODE = 'insufficient_privilege';
    END IF;
    NEW.id := pg_catalog.nextval('public.audit_log_id_seq'::pg_catalog.regclass);
    NEW.occurred_at := pg_catalog.clock_timestamp();
    RETURN NEW;
END
$$
"""

_PURGE_FUNCTION = """
CREATE FUNCTION public.aegis_purge_audit_before(cutoff timestamptz) RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = public, pg_temp
AS $$
DECLARE
    batch_size CONSTANT integer := 5000;
    batch_deleted bigint;
    total_deleted bigint := 0;
BEGIN
    IF cutoff IS NULL THEN
        RAISE EXCEPTION 'audit purge cutoff must not be null'
            USING ERRCODE = 'null_value_not_allowed';
    END IF;
    -- Hard floor, independent of retention_policies (which the app can edit).
    IF cutoff > pg_catalog.now() - interval '90 days' THEN
        RAISE EXCEPTION 'audit purge cutoff is inside the 90-day retention floor'
            USING ERRCODE = 'invalid_parameter_value';
    END IF;
    LOOP
        DELETE FROM public.audit_log
        WHERE id IN (
            SELECT a.id FROM public.audit_log AS a
            WHERE a.occurred_at < cutoff
            ORDER BY a.id
            LIMIT batch_size
        );
        GET DIAGNOSTICS batch_deleted = ROW_COUNT;
        total_deleted := total_deleted + batch_deleted;
        EXIT WHEN batch_deleted < batch_size;
    END LOOP;
    -- occurred_at from the wall clock: the column default now() is the transaction start, so
    -- a caller holding a transaction open could backdate this record (S1-T04-SEC-16).
    INSERT INTO public.audit_log (
        occurred_at, actor_type, actor_label, action, target_type, outcome, details
    )
    VALUES (
        pg_catalog.clock_timestamp(),
        'system', 'aegis_purge_audit_before', 'audit.retention.purge', 'audit_log', 'success',
        pg_catalog.jsonb_build_object(
            'deleted_count', total_deleted,
            'cutoff', cutoff,
            'invoked_by', session_user
        )
    );
    RETURN total_deleted;
END
$$
"""


def upgrade() -> None:
    op.execute(_GUARD)
    op.execute("CREATE EXTENSION IF NOT EXISTS citext WITH SCHEMA public")

    op.create_table(
        "users",
        sa.Column("id", postgresql.UUID(as_uuid=True), nullable=False),  # UUIDv7, app side
        sa.Column("username", postgresql.CITEXT(), nullable=False),
        sa.Column("display_name", sa.Text(), nullable=False),
        sa.Column("email", postgresql.CITEXT(), nullable=True),
        sa.Column("password_hash", sa.Text(), nullable=False),
        sa.Column("role", sa.Text(), nullable=False),
        sa.Column("is_active", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column("last_failed_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("password_changed_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column(
            "updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("username", name=op.f("uq_users_username")),
        sa.UniqueConstraint("email", name=op.f("uq_users_email")),
        # op.f(): names are final, the naming convention must not prefix them again.
        # ::text because citext's regex match is case-insensitive.
        sa.CheckConstraint(
            "username::text ~ '^[a-z0-9._-]{3,64}$'", name=op.f("ck_users_username_format")
        ),
        sa.CheckConstraint(
            "role IN ('admin', 'detection_engineer', 'analyst', 'viewer')",
            name=op.f("ck_users_role"),
        ),
        # Rejects '' and whitespace-only (\s covers space, tab, newline...).
        sa.CheckConstraint(
            "email IS NULL OR email::text !~ '^\\s*$'", name=op.f("ck_users_email_not_empty")
        ),
    )

    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column(
            "occurred_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("actor_type", sa.Text(), nullable=False),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_label", sa.Text(), nullable=True),
        sa.Column("action", sa.Text(), nullable=False),
        sa.Column("target_type", sa.Text(), nullable=True),
        sa.Column("target_id", sa.Text(), nullable=True),
        sa.Column("outcome", sa.Text(), nullable=False),
        sa.Column("ip", postgresql.INET(), nullable=True),
        sa.Column("request_id", sa.Text(), nullable=True),
        sa.Column("details", postgresql.JSONB(), server_default="{}", nullable=False),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_log")),
        sa.CheckConstraint(
            "actor_type IN ('user', 'api_key', 'system', 'ai_suggested_user')",
            name=op.f("ck_audit_log_actor_type"),
        ),
        sa.CheckConstraint(
            "outcome IN ('success', 'denied', 'failure')", name=op.f("ck_audit_log_outcome")
        ),
        sa.CheckConstraint(ACTION_CHECK, name=op.f("ck_audit_log_action_format")),
    )

    op.execute(_TRIGGER_FUNCTION)
    op.execute("REVOKE ALL ON FUNCTION public.audit_log_guard() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER audit_log_immutable BEFORE UPDATE OR DELETE ON public.audit_log "
        "FOR EACH ROW EXECUTE FUNCTION public.audit_log_guard()"
    )
    op.execute(
        "CREATE TRIGGER audit_log_no_truncate BEFORE TRUNCATE ON public.audit_log "
        "FOR EACH STATEMENT EXECUTE FUNCTION public.audit_log_guard()"
    )
    # ALWAYS: fire even when session_replication_role = replica.
    op.execute("ALTER TABLE public.audit_log ENABLE ALWAYS TRIGGER audit_log_immutable")
    op.execute("ALTER TABLE public.audit_log ENABLE ALWAYS TRIGGER audit_log_no_truncate")

    op.execute(_INSERT_GUARD_FUNCTION)
    op.execute("REVOKE ALL ON FUNCTION public.audit_log_insert_guard() FROM PUBLIC")
    op.execute(
        "CREATE TRIGGER audit_log_insert_guard BEFORE INSERT ON public.audit_log "
        "FOR EACH ROW EXECUTE FUNCTION public.audit_log_insert_guard()"
    )
    op.execute("ALTER TABLE public.audit_log ENABLE ALWAYS TRIGGER audit_log_insert_guard")

    op.execute(_PURGE_FUNCTION)
    op.execute("REVOKE ALL ON FUNCTION public.aegis_purge_audit_before(timestamptz) FROM PUBLIC")
    op.execute(
        "GRANT EXECUTE ON FUNCTION public.aegis_purge_audit_before(timestamptz) TO aegis_app"
    )

    op.execute("REVOKE ALL ON TABLE public.users, public.audit_log FROM PUBLIC")
    op.execute("GRANT SELECT, INSERT, UPDATE ON TABLE public.users TO aegis_app")
    op.execute("GRANT SELECT, INSERT ON TABLE public.audit_log TO aegis_app")
    # The insert-guard trigger runs as the invoker and calls nextval on this one sequence.
    op.execute("REVOKE ALL ON SEQUENCE public.audit_log_id_seq FROM PUBLIC")
    op.execute("GRANT USAGE ON SEQUENCE public.audit_log_id_seq TO aegis_app")
    op.execute(
        "DO $$ BEGIN EXECUTE pg_catalog.format("
        "'REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC', pg_catalog.current_database()); "
        "END $$"
    )


_REFUSAL = (
    "downgrade of 0001_platform refused: users or audit_log contain rows and dropping them "
    "is irreversible; set AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE=1 only on a disposable database"
)


def downgrade() -> None:
    # Race-free: nobody can insert between the emptiness check and the drops.
    op.execute("LOCK TABLE public.users, public.audit_log IN ACCESS EXCLUSIVE MODE")
    if os.environ.get("AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE") != "1":
        bind = op.get_bind()
        has_rows = bind.execute(
            sa.text(
                "SELECT EXISTS (SELECT 1 FROM public.users) "
                "OR EXISTS (SELECT 1 FROM public.audit_log)"
            )
        ).scalar()
        if has_rows:
            raise RuntimeError(_REFUSAL)
    op.execute("DROP TRIGGER audit_log_insert_guard ON public.audit_log")
    op.execute("DROP FUNCTION public.audit_log_insert_guard()")
    op.execute("DROP FUNCTION public.aegis_purge_audit_before(timestamptz)")
    op.execute("DROP TRIGGER audit_log_no_truncate ON public.audit_log")
    op.execute("DROP TRIGGER audit_log_immutable ON public.audit_log")
    op.execute("DROP FUNCTION public.audit_log_guard()")
    op.drop_table("audit_log")
    op.drop_table("users")
    op.execute("DROP EXTENSION IF EXISTS citext")
    op.execute(
        "DO $$ BEGIN EXECUTE pg_catalog.format("
        "'GRANT TEMPORARY ON DATABASE %I TO PUBLIC', pg_catalog.current_database()); "
        "END $$"
    )
