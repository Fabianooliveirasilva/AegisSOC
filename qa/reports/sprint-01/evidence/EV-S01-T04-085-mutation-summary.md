# EV-S01-T04-085 mutation summary, re-validation 7 (commit 413fea6)
Makefile (21 mutants of the lines changed in 413fea6; drivers EV-079): implementer tests (marker, lock_wait, signals unit files) kill 21/21.
QA rig tests (test_qa_cycle_lockskip.py, test_qa_makefile_cycle.py) first killed 17/21: survivors M02 (-ef check dropped), M03 (flock -n 9 dropped),
M15, M16 (fd 9 kept in `docker inspect`). QA tests added (EV-083); rerun of the 4: all KILLED, so QA 21/21.
Ported-test mutants (migration 0001_platform.py, implementer tests/integration + tests/unit/migrations, fresh DB per mutant; EV-080):
baseline 82 passed; A08, A09, A15, A11, A12, A13, D03: all 7 KILLED.
