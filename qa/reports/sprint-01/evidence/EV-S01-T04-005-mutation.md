# EV-S01-T04-005 mutation check on 0001_platform.py (commit a7614f4)

Method: a mutated copy of the migration in a clean `git archive a7614f4` export; per mutant the disposable DB is reset (owner DROPs), `alembic upgrade head` is run with the mutant, then (a) the implementer's `tests/integration` + `tests/unit/migrations` and (b) the QA suite `qa/api/db_s1t04` (minus the slow db.py tests, `-x`, perf test deselected) are run. KILLED = at least one test fails. Driver: scratchpad `mutate.py` (not committed; mutation list is the table below).

| ID | Mutation | Implementer tests | QA tests | First QA failing test |
|---|---|---|---|---|
| M01 | drop trigger audit_log_immutable | KILLED (3 failed, 49 passed) | KILLED | `test_app_cannot[DROP TRIGGER audit_log_immutable ON audit_log]` |
| M02 | drop trigger audit_log_no_truncate | KILLED (2 failed, 50 passed) | KILLED | `test_app_cannot[DROP TRIGGER audit_log_no_truncate ON audit_log]` |
| M03 | grant UPDATE on audit_log | KILLED (1 failed, 51 passed) | KILLED | `test_table_privilege_matrix` |
| M04 | grant DELETE on audit_log | KILLED (1 failed, 51 passed) | KILLED | `test_table_privilege_matrix` |
| M05 | grant TRUNCATE on audit_log | KILLED (1 failed, 51 passed) | KILLED | `test_table_privilege_matrix` |
| M06 | remove floor check | KILLED (3 failed, 49 passed) | KILLED | `test_floor_refuses_and_changes_nothing[now()]` |
| M07 | floor > becomes >= | SURVIVED (52 passed) | KILLED | `test_exact_boundary_inside_one_transaction` |
| M08 | floor 90 -> 89 days | KILLED (2 failed, 50 passed) | KILLED | `test_floor_refuses_and_changes_nothing[now() - interval '89 days']` |
| M09 | remove search_path from purge | KILLED (2 failed, 50 passed) | KILLED | `test_function_attributes` |
| M10 | search_path = pg_temp, public | KILLED (2 failed, 50 passed) | KILLED | `test_function_attributes` |
| M11 | users.password_hash nullable | KILLED (2 failed, 50 passed) | KILLED | `test_users_columns_match_design` |
| M12 | users.display_name nullable | KILLED (2 failed, 50 passed) | KILLED | `test_users_columns_match_design` |
| M13 | audit_log.action nullable | KILLED (2 failed, 50 passed) | KILLED | `test_audit_columns_match_design` |
| M14 | username regex without ::text cast | KILLED (1 failed, 51 passed) | KILLED | `test_constraint_inventory_and_definitions` |
| M15 | username min length 3 -> 1 | KILLED (1 failed, 51 passed) | KILLED | `test_constraint_inventory_and_definitions` |
| M16 | username max length 64 -> 65 | KILLED (1 failed, 51 passed) | KILLED | `test_constraint_inventory_and_definitions` |
| M17 | username check dropped | KILLED (4 failed, 48 passed) | KILLED | `test_constraint_inventory_and_definitions` |
| M18 | purge not revoked from PUBLIC | KILLED (1 failed, 51 passed) | KILLED | `test_function_attributes` |
| M19 | triggers not ENABLE ALWAYS | KILLED (1 failed, 51 passed) | KILLED | `test_trigger_inventory_and_enablement` |
| M20 | purge not SECURITY DEFINER | KILLED (5 failed, 47 passed) | KILLED | `test_function_privileges` |
| M21 | guard uses session_user | KILLED (4 failed, 48 passed) | KILLED | `test_allowed_purge_deletes_only_older_and_writes_summary` |
| M22 | purge summary row action renamed | KILLED (3 failed, 49 passed) | KILLED | `test_allowed_purge_deletes_only_older_and_writes_summary` |
| M23 | purge summary deleted_count wrong | KILLED (1 failed, 51 passed) | KILLED | `test_allowed_purge_deletes_only_older_and_writes_summary` |
| M24 | purge deletes <= cutoff | SURVIVED (52 passed) | KILLED | `test_exact_boundary_inside_one_transaction` |
| M25 | users DELETE granted | KILLED (1 failed, 51 passed) | KILLED | `test_table_privilege_matrix` |
| M26 | users role check dropped | KILLED (1 failed, 51 passed) | KILLED | `test_constraint_inventory_and_definitions` |
| M27 | users email unique dropped | KILLED (3 failed, 49 passed) | KILLED | `test_constraint_inventory_and_definitions` |
| M28 | users.username plain text (case-sensitive) | KILLED (2 failed, 50 passed) | KILLED | `test_users_columns_match_design` |
| M29 | purge loop stops after first batch | KILLED (1 failed, 51 passed) | KILLED | `test_batches[5001]` |
| M30 | no sequence USAGE grant | KILLED (1 failed, 51 passed) | KILLED | `test_acl_text_has_no_public_or_extra_grantee` |
| M31 | purge EXECUTE granted to PUBLIC | KILLED (1 failed, 51 passed) | KILLED | `test_function_attributes` |
| M32 | owner guard removed | SURVIVED (52 passed) | KILLED | `test_migration_guard_refuses_other_roles` |
| M33 | trigger guard allows aegis_app too | KILLED (4 failed, 48 passed) | SURVIVED, then KILLED after adding test_trigger_layer_blocks_even_if_grants_were_wrong | `test_trigger_layer_blocks_even_if_grants_were_wrong[UPDATE...]` |
| M34 | audit id identity BY DEFAULT | KILLED (1 failed, 51 passed) | KILLED | `test_audit_columns_match_design` |
| M35 | audit occurred_at default removed | KILLED (5 failed, 47 passed) | KILLED | `test_app_cannot[UPDATE audit_log SET action = 'tampered']` |
| M36 | audit outcome check dropped | KILLED (1 failed, 51 passed) | KILLED | `test_constraint_inventory_and_definitions` |
| M37 | audit actor_type check drops api_key | SURVIVED (52 passed) | KILLED | `test_constraint_inventory_and_definitions` |
| M38 | purge not granted to aegis_app | KILLED (6 failed, 46 passed) | KILLED | `test_floor_refuses_and_changes_nothing[now()]` |
| M39 | guard function no search_path | SURVIVED (52 passed) | KILLED | `test_guard_function_attributes` |
| M40 | downgrade leaves citext extension | KILLED (2 failed, 50 passed) | KILLED | `test_zz_full_cycle_with_independent_inventory` |
| M41 | downgrade leaves purge function | KILLED (2 failed, 50 passed) | KILLED | `test_zz_full_cycle_with_independent_inventory` |
| M42 | audit_log_guard executable by PUBLIC (revoke dropped) | KILLED (1 failed, 51 passed) | KILLED | `test_function_privileges` |

Mutants: 42. Implementer suite: killed 37, survived 5 (M07, M24, M32, M37, M39). QA suite: killed 42 after one added test (M33 initially survived because grants alone stopped the statement before the trigger ran).

Survivors of the implementer's suite: M07 (floor `>` to `>=`) and M24 (purge `<` to `<=`) are boundary mutants (a cutoff exactly equal to now()-90 days, a row exactly at the cutoff); M32 (migration owner guard removed) is not observable through alembic because env.py always connects as aegis_owner; M37 (actor_type CHECK drops api_key) and M39 (audit_log_guard loses its search_path) are caught by neither behaviour nor catalog checks there.
M13 note: the first run of M13 hit a crashed disposable DB (tmpfs full, see validation note 'infrastructure observation') and was re-run; the row above is the valid re-run.
M19 (ENABLE ALWAYS removed) is also killed behaviourally by `test_superuser_is_also_blocked_even_under_replica_role` (verified in the full-suite run, not with -x).
