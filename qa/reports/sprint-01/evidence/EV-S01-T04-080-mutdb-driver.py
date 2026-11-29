import subprocess, sys, os, re
S = os.path.dirname(os.path.abspath(__file__))
E = S + "/ex11"
MIG = E + "/apps/api/src/aegissoc/migrations/versions/0001_platform.py"
orig = open(MIG).read()
G = "pg_catalog.lower(pg_catalog.btrim(NEW.action, E' \\t\\r\\n'))"
M = [
 ("A08 guard without lower()", G, "pg_catalog.btrim(NEW.action, E' \\t\\r\\n')"),
 ("A09 guard without btrim()", G, "pg_catalog.lower(NEW.action)"),
 ("A15 guard btrim of spaces only", G, "pg_catalog.lower(pg_catalog.btrim(NEW.action, ' '))"),
 ("A11 email CHECK reverted to length>0", "\"email IS NULL OR email::text !~ '^\\\\s*$'\"", "\"email IS NULL OR length(email::text) > 0\""),
 ("A12 downgrade without LOCK", 'op.execute("LOCK TABLE public.users, public.audit_log IN ACCESS EXCLUSIVE MODE")', 'pass'),
 ("A13 downgrade lock does not block writers", "IN ACCESS EXCLUSIVE MODE", "IN ROW SHARE MODE"),
 ("D03 any value starting with 1 opts in", 'os.environ.get("AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE") != "1"', '(os.environ.get("AEGIS_ALLOW_DESTRUCTIVE_DOWNGRADE") or "").startswith("1") is False'),
]
sel = sys.argv[1:]
base = {k: v for k, v in os.environ.items()}
base["XDG_RUNTIME_DIR"] = S + "/xdg11"


def mk(*args):
    return subprocess.run(["make", "--no-print-directory", "-C", E, *args], env=base, capture_output=True, text=True, timeout=300)


def run_tests():
    up = mk("test-db-up")
    if up.returncode != 0:
        return None, "up failed " + up.stderr[-200:]
    envout = mk("-s", "test-db-env").stdout
    env = dict(base)
    for line in envout.splitlines():
        m = re.match(r"^(AEGIS_TEST_[A-Z_]+)=([A-Za-z0-9_./:-]+)$", line)
        if m:
            env[m.group(1)] = m.group(2)
    env["AEGIS_REQUIRE_DB"] = "1"
    r = subprocess.run([E + "/apps/api/.venv/bin/python", "-m", "pytest", "tests/integration", "tests/unit/migrations", "-q", "--no-cov",
                        "-p", "no:cacheprovider", "-x"], cwd=E + "/apps/api", env=env, capture_output=True, text=True, timeout=900)
    fl = [l for l in r.stdout.splitlines() if l.startswith("FAILED")]
    return r.returncode, (fl[0].split("::", 1)[-1][:120] if fl else r.stdout.strip().splitlines()[-1])


try:
    if "BASE" in sel:
        print("BASELINE", run_tests(), flush=True)
    for name, old, new in M:
        if sel and name.split()[0] not in sel:
            continue
        if orig.count(old) != 1:
            print(name, "APPLY-FAIL count", orig.count(old), flush=True)
            continue
        open(MIG, "w").write(orig.replace(old, new))
        rc, info = run_tests()
        print(name, "SURVIVED" if rc == 0 else ("KILLED" if rc else "ERROR"), info, flush=True)
finally:
    open(MIG, "w").write(orig)
    mk("test-db-down")
