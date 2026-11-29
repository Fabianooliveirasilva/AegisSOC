import subprocess, sys, os
S = os.path.dirname(os.path.abspath(__file__))
ROOT = S + "/ex11p"
MK = ROOT + "/Makefile"
orig = open(MK).read()
Q = "/home/fabiano/Área de Trabalho/FreeLancer/AegisSOC/qa/api/db_s1t04"
M = [
 ("M01 marker test inverted", 'if [ "$${AEGIS_CYCLE_LOCK:-}" = 1 ]; then \\\n    if [ ! /proc', 'if [ "$${AEGIS_CYCLE_LOCK:-}" != 1 ]; then \\\n    if [ ! /proc'),
 ("M02 -ef check dropped", 'if [ ! /proc/self/fd/9 -ef .aegissoc-test.lock ] || ! flock -n 9;', 'if ! flock -n 9;'),
 ("M03 flock -n 9 dropped", 'if [ ! /proc/self/fd/9 -ef .aegissoc-test.lock ] || ! flock -n 9;', 'if [ ! /proc/self/fd/9 -ef .aegissoc-test.lock ];'),
 ("M04 marker trusted (check never fails)", 'if [ ! /proc/self/fd/9 -ef .aegissoc-test.lock ] || ! flock -n 9; then echo', 'if false; then echo'),
 ("M05 refusal does not exit", "unset it and retry' >&2; exit 1; fi; \\\n  else", "unset it and retry' >&2; fi; \\\n  else"),
 ("M06 -ef compares fd 8", '/proc/self/fd/9 -ef', '/proc/self/fd/8 -ef'),
 ("M07 -ef compares another file", '-ef .aegissoc-test.lock', '-ef .aegissoc-other.lock'),
 ("M08 teardown closes fd 9 (SEC-20 undone)", 'AEGIS_CYCLE_LOCK=1 test-db-down; }', 'AEGIS_CYCLE_LOCK=1 test-db-down 9>&-; }'),
 ("M09 pytest keeps fd 9", '2>&1 9>&-)" || rc', '2>&1)" || rc'),
 ("M10 compose up keeps fd 9", '--wait-timeout 120 9>&-', '--wait-timeout 120'),
 ("M11 compose down (test-db-down) keeps fd 9", '--remove-orphans 9>&-;', '--remove-orphans;'),
 ("M12 compose down (up pre-clean) keeps fd 9", '>/dev/null 2>&1 9>&- || true', '>/dev/null 2>&1 || true'),
 ("M13 env: ps postgres keeps fd 9", 'ps -q postgres 9>&-)', 'ps -q postgres)'),
 ("M14 env: ps redis keeps fd 9", 'ps -q redis 9>&-)', 'ps -q redis)'),
 ("M15 env: inspect cid keeps fd 9", '"$$cid" 9>&-)', '"$$cid")'),
 ("M16 env: inspect rid keeps fd 9", '"$$rid" 9>&-)', '"$$rid")'),
 ("M17 sub-make up closes fd 9", 'AEGIS_CYCLE_LOCK=1 test-db-up;', 'AEGIS_CYCLE_LOCK=1 test-db-up 9>&-;'),
 ("M18 sub-make env closes fd 9", 'AEGIS_CYCLE_LOCK=1 test-db-env)"', 'AEGIS_CYCLE_LOCK=1 test-db-env 9>&-)"'),
 ("M19 teardown setsid removed", 'down() { setsid -w $(MAKE)', 'down() { $(MAKE)'),
 ("M20 teardown retry removed", 'down || down ||', 'down ||'),
 ("M21 marker not passed to up", 'AEGIS_CYCLE_LOCK=1 test-db-up;', 'test-db-up;'),
]
which = sys.argv[1] if len(sys.argv) > 1 else "all"
sel = sys.argv[2:]
T = ROOT + "/apps/api/tests/unit/tooling/"
impl = [T + "test_makefile_cycle_lock_marker.py", T + "test_makefile_lock_wait.py", T + "test_makefile_cycle_signals.py"]
qa = [Q + "/test_qa_cycle_lockskip.py", Q + "/test_qa_makefile_cycle.py"]


def run(files):
    env = {k: v for k, v in os.environ.items() if not k.startswith("AEGIS_") and k != "XDG_RUNTIME_DIR"}
    env["AEGIS_QA_API_DIR"] = ROOT + "/apps/api"
    cmd = [ROOT + "/apps/api/.venv/bin/python", "-m", "pytest", "-q", "--no-cov", "-p", "no:cacheprovider", "-x",
           "-c", ROOT + "/apps/api/pyproject.toml", "--rootdir", ROOT + "/apps/api"] + files
    r = subprocess.run(cmd, cwd=ROOT + "/apps/api", env=env, capture_output=True, text=True, timeout=900)
    fl = [l for l in r.stdout.splitlines() if l.startswith("FAILED")]
    return r.returncode, (fl[0].split("::", 1)[-1][:110] if fl else "")


try:
    for name, old, new in M:
        if sel and name.split()[0] not in sel:
            continue
        n = orig.count(old)
        if n != 1:
            print(name, "APPLY-FAIL count", n, flush=True)
            continue
        open(MK, "w").write(orig.replace(old, new))
        res = {}
        if which in ("all", "impl"):
            res["impl"] = run(impl)
        if which in ("all", "qa"):
            res["qa"] = run(qa)
        print(name, {k: ("KILLED" if v[0] != 0 else "SURVIVED") for k, v in res.items()},
              {k: v[1] for k, v in res.items() if v[0] != 0}, flush=True)
finally:
    open(MK, "w").write(orig)
