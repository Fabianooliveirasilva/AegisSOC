# Mutation check, commit 79f8e1f (re-validation 3)

Script `mutate5.py` (scratchpad, derived from `mutate4.py`): one textual mutant at a time on a clean `git archive 79f8e1f` export, DB reset and `alembic upgrade head` per mutant, then (a) implementer tests for that file, (b) QA tests for that file. KILLED = the suite fails.

| Mutant | Description | Implementer | QA | Note |
|---|---|---|---|---|
| S01 | summary occurred_at = now() (the reverted fix) | KILLED | KILLED | |
| S02 | occurred_at NULL | KILLED | KILLED | |
| S03 | statement_timestamp() | survived | survived | equivalent for the requirement: still wall clock of the purge statement, not the transaction start |
| S04 | unqualified clock_timestamp() | survived | survived | equivalent: pg_catalog is searched first by the function's search_path |
| S05 | clock_timestamp() - 1 day | KILLED | KILLED | |
| S06 | stamped with the cutoff | KILLED | KILLED | |
| V01 | blank ssl accepted (value check removed) | KILLED | KILLED | |
| V02 | blank value skipped in check | KILLED | KILLED | |
| V03 | raw pairs parsed with keep_blank_values=False | KILLED | KILLED | |
| V04 | blank explicitly allowed | KILLED | KILLED | |
| V05 | raw value .strip() before check | survived | survived | equivalent: the second loop over make_url(...).query still rejects the unstripped value (defence in depth) |
| V06 | raw value .lower() before check | survived | survived | equivalent for the same reason |
| M01 | remove `trap "" INT TERM HUP;` (the requested mutation) | KILLED | KILLED | |
| M02 | ignore INT only | KILLED | KILLED | |
| M03 | ignore TERM and HUP only | KILLED | KILLED | |
| M04 | HUP not ignored | KILLED | KILLED | |
| M05 | ignore signals after the teardown (too late) | KILLED | KILLED | |
| M06 | `trap - EXIT` removed | KILLED | survived | behaviourally equivalent (exit inside an EXIT trap does not re-run it); implementer text test kills it |

Result: 18 mutants, 4 equivalent, 14 behavioural mutants killed by the QA suite; the implementer tests also kill all 14 (and M06). The requested three (revert clock_timestamp = S01, accept blank ssl = V01/V02/V04, remove trap line = M01) are killed by both suites.

Raw log: EV-S01-T04-029-mutation-79f8e1f.log
