# EV-S01-T04-020 mutation check of the fix-cycle-2 rules (commit 8f4221f)

Harness: `mutate4.py` (scratchpad, not committed): one textual mutant at a time applied to a clean `git archive 8f4221f` export,
disposable DB reset (drop schema, re-create, `alembic upgrade head`), implementer tests (selected per file, `-x`) and QA tests
(selected per file, `-x`) run. Raw log: EV-S01-T04-020-mutation.log. 38 mutants, 1 inapplicable (A18, pattern did not match).

Result: QA tests kill 36 of 37 applicable mutants; the survivor (C10) is an equivalent mutant (a tuple value from a duplicated
key is also rejected by `val not in allowed[key]`). The implementer tests kill 21 of 37; the 16 they miss are the gaps below.

| Mutant | Rule | Implementer | QA |
|---|---|---|---|
| A01-A06, A16 | `ck_audit_log_action_format`: drop `$`, drop `^`, upper-case first char, `+`->`*`, length 1000, no length clause, unescaped dot | all SURVIVE | all KILLED |
| A07 | CHECK not created | KILLED | KILLED |
| A08, A09, A15 | guard comparison without `lower()` / without `btrim()` / `btrim` of spaces only | SURVIVE | KILLED (error code and message of the reserved case) |
| A10 | `now()` instead of `clock_timestamp()` | KILLED | KILLED |
| A11 | email CHECK back to `length>0` | SURVIVES | KILLED |
| A12, A13 | downgrade without LOCK / with ACCESS SHARE (does not block writers) | SURVIVE | KILLED (`test_zz_downgrade_waits_for_inflight_writer_*`, confirmed alone for A12) |
| A14 | TEMPORARY not restored by downgrade | KILLED | KILLED |
| A17, A19 | guard: owner not exempt / id not overridden | KILLED | KILLED |
| C01-C07, C09, C11 | `#` accepted, control chars accepted, ssl=disable/prefer allowed, raw-key check removed, password check removed, sslmode allowed, value allow-list removed, hide_input_in_errors removed | KILLED | KILLED |
| C08 | redis_url allows a query key | SURVIVES | KILLED |
| C10 | tuple-value (duplicate key) check removed | SURVIVES | SURVIVES (equivalent mutant) |
| D01, D03 | hide_parameters removed; idle timeout 300 s | KILLED | KILLED |
| D02 | idle timeout not set | SURVIVES | KILLED |
| F01-F04 | no INT / TERM / HUP trap; EXIT trap not cleared | KILLED | KILLED |
