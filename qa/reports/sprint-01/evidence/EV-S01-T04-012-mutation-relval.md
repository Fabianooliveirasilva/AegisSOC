# EV-S01-T04-012 mutation check of the fix-cycle-1 rules (commit 3f85acc)

Method: clean `git archive 3f85acc` export, one mutant at a time, files restored after each (verified byte-identical to the commit at the end). Migration mutants: disposable DB reset (superuser drop of the objects and `GRANT TEMPORARY ... TO PUBLIC` to restore the fresh-cluster baseline), `alembic upgrade head` with the mutant, then (a) implementer suites `tests/integration` + `tests/unit/migrations`, then DB reset + upgrade, then (b) QA suite `qa/api/db_s1t04` with `-x` (minus the slow db.py tests, the Makefile and the URL files, which have their own mutants). Config mutants: implementer `tests/unit/core/test_core_config.py` vs QA `test_qa_url_validator.py`. db.py mutants: implementer `test_core_db.py` + `test_db_session_and_models.py` vs QA `test_qa_db_py.py`. Makefile mutants: no implementer test drives the Makefile (n/a); QA `test_qa_makefile_cycle.py` (real recipe, fake make/uv). Driver: scratchpad `mutate3.py` (not committed). Raw log: `EV-S01-T04-012-mutation-relval.log`.

| ID | Mutation | Implementer tests | QA tests |
|---|---|---|---|
| G01 | guard: id override removed | KILLED | KILLED `test_app_cannot_choose_audit_ids` |
| G02 | guard: occurred_at override removed | KILLED | KILLED `test_app_cannot_backdate_occurred_at` |
| G03 | guard: reserved-action refusal removed | KILLED | KILLED `test_reserved_action_refused_and_whole_statement_rolls_back` |
| G04 | guard trigger not ENABLE ALWAYS | KILLED | KILLED `test_trigger_inventory_and_enablement` |
| G05 | guard function without search_path | KILLED | KILLED `test_trigger_function_cannot_be_called_directly_or_by_other_roles` (attribute check) |
| G06 | guard uses session_user | KILLED | KILLED |
| G07 | guard trusts aegis_app too | KILLED | KILLED |
| G08 | guard trigger AFTER INSERT | KILLED | KILLED |
| G09 | guard: unqualified nextval('audit_log_id_seq') | KILLED | KILLED |
| G10 | guard function executable by PUBLIC | KILLED | KILLED `test_function_privileges` |
| G11 | guard trigger never created | KILLED | KILLED |
| G12 | downgrade leaves guard trigger + function | KILLED | KILLED `test_zz_full_cycle_with_independent_inventory` |
| D01 | downgrade guard removed | KILLED | KILLED |
| D02 | any non-empty value opts in | KILLED | KILLED |
| D03 | value starting with "1" opts in ("1 ", "10") | **SURVIVED** | KILLED (`bad` values loop) |
| D04 | guard ignores audit_log rows | KILLED | KILLED |
| D05 | guard ignores users rows | KILLED | SURVIVED, then KILLED after adding `test_zz_downgrade_refusal_covers_each_table_separately` |
| D06 | guard never refuses | KILLED | KILLED |
| T01 | REVOKE TEMPORARY dropped | KILLED | KILLED `test_TEMP_is_revoked_from_PUBLIC` |
| T02 | GRANT ALL on all sequences | KILLED | KILLED |
| T03 | no sequence grant | KILLED | KILLED |
| T04 | sequence USAGE granted to PUBLIC | **SURVIVED** | KILLED `test_acl_text_has_no_public_or_extra_grantee` |
| T05 | REVOKE ALL ON SEQUENCE FROM PUBLIC dropped | SURVIVED | SURVIVED (equivalent: PUBLIC has no default sequence privilege) |
| C01 | CHECK ck_users_email_not_empty removed | KILLED | KILLED |
| C02 | CHECK weakened to length >= 0 | **SURVIVED** | KILLED (definition assertion + '' insert) |
| C03 | CHECK without the IS NULL arm | SURVIVED | KILLED only by the definition text (behaviourally equivalent: NULL passes a CHECK) |
| U-user, U-username, U-password, U-passfile, U-host, U-port, U-dbname, U-options | key removed from the list | KILLED (8/8) | KILLED (8/8) |
| U-sslpassword, U-hostaddr, U-database, U-db, U-service, U-unix_socket_path | key removed from the list | **SURVIVED (6/6)** | KILLED (6/6) |
| U-lower | `.lower()` removed | KILLED | KILLED |
| U-blank | keep_blank_values off | KILLED | KILLED |
| U-check | check removed | KILLED | KILLED |
| U-echo | message echoes the value | KILLED | KILLED |
| S01 | session_depends without scope="function" | KILLED | KILLED `test_commit_happens_before_the_response_is_sent` |
| S02 | scope="request" | KILLED | KILLED |
| S03 | session_dependency without commit | KILLED | KILLED `test_commit_on_success` |
| F01 | Makefile: "passed" summary check removed | n/a | KILLED |
| F02 | Makefile: skipped/failed/error/deselected check removed | n/a | KILLED |
| F03 | Makefile: AEGIS_REQUIRE_DB export removed | n/a | KILLED |
| F04 | Makefile: trap armed after test-db-up | n/a | KILLED |
| F05 | Makefile: `|| rc=1` after test-db-down removed | n/a | SURVIVED (equivalent: `set -e` is active inside the trap, a failing down still exits non-zero; `test_down_failure_fails_the_target` passes with the mutant) |
| F06 | Makefile: missing-variable check removed | n/a | KILLED |
| F07 | Makefile: pytest exit status ignored | n/a | KILLED |
| F08 | Makefile: values eval'd again | n/a | KILLED |
| F09 | Makefile: first line of the output instead of the last | n/a | KILLED |

Totals (56 mutants): implementer tests kill 36 of the 47 that they can reach (survivors: D03, T04, T05, C02, C03, six URL keys); QA tests kill 54 of 56; the 2 QA survivors (T05, F05) are equivalent mutants. Implementer gaps are not defects but should be closed with the QA tests as reference: exact-value opt-in (D03), PUBLIC grant on the sequence (T04), six forbidden keys (parametrise over the whole frozenset), CHECK definition (C02).
