import os, signal, subprocess, sys, time
S = os.path.dirname(os.path.abspath(__file__)); E = S + "/ex11"
env = dict(os.environ); env["XDG_RUNTIME_DIR"] = S + "/xdg11"
def cnt(): return len(subprocess.run(["docker","ps","-aq","--filter","name=aegissoc-qa11"],capture_output=True,text=True).stdout.split())
for name in ("TERM","INT","HUP"):
    out = open(f"{S}/sig-{name}.txt","w")
    p = subprocess.Popen(["make","--no-print-directory","-C",E,"test-db-migrate-cycle"],env=env,stdout=out,stderr=subprocess.STDOUT,start_new_session=True)
    time.sleep(17)
    before = cnt()
    os.killpg(p.pid, getattr(signal,"SIG"+name))
    rc = p.wait(timeout=120)
    time.sleep(1)
    free = subprocess.run(["flock","-n",S+"/xdg11/.aegissoc-test.lock","true"]).returncode == 0
    print(name, "before_containers", before, "rc", rc, "after_containers", cnt(), "secrets", len([x for x in os.listdir(S+"/xdg11") if "secrets" in x]), "lockfree", free, flush=True)
