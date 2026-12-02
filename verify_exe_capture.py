#!/usr/bin/env python3
"""Verify the PACKAGED Scan Suite+ exe carries the new work (not just the source).

A frozen build is its own artifact: it can ship without a module the source imports, and a
stale exe once made me report features that weren't in it. So: start the exe, prove the
selftest passes inside the frozen process, run a REAL scan with capture_data=true, and assert
the job carries exposure proof, an evidence card, and per-case H1 files.
"""
import json
import os
import subprocess
import sys
import time
import urllib.request

EXE = r"C:\Users\voodo\Desktop\Scan Suite+\Scan-Suite-Plus.exe"
BASE = "http://127.0.0.1:5000"
fails = []


def check(cond, label, detail=""):
    print("   %-4s %-58s %s" % ("PASS" if cond else "FAIL", label, detail))
    if not cond:
        fails.append(label)


def get(path, timeout=30):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


def post(path, payload, timeout=60):
    req = urllib.request.Request(BASE + path, method="POST",
                                 data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


print("=== killing any running instance (a onefile exe locks its own image)")
subprocess.run('MSYS_NO_PATHCONV=1 cmd /c "taskkill /F /IM Scan-Suite-Plus.exe"',
               shell=True, capture_output=True)
time.sleep(2)
# PRECONDITION: the port must be FREE. Five leaked child processes were once all bound to
# :5000 at the same time (Windows allowed it), so requests landed on a STALE server and this
# harness reported the old build's behaviour as the new build's. Refuse to run in that state.
subprocess.run('MSYS_NO_PATHCONV=1 cmd /c "taskkill /F /IM Scan-Suite-Plus.exe"',
               shell=True, capture_output=True)
for pid in set(subprocess.run('MSYS_NO_PATHCONV=1 cmd /c "netstat -ano | findstr :5000 '
                              '| findstr LISTENING"', shell=True, capture_output=True)
              .stdout.decode().split()):
    if pid.isdigit():
        subprocess.run('MSYS_NO_PATHCONV=1 cmd /c "taskkill /F /PID %s"' % pid,
                       shell=True, capture_output=True)
time.sleep(2)
busy = subprocess.run('MSYS_NO_PATHCONV=1 cmd /c "netstat -ano | findstr :5000 '
                      '| findstr LISTENING"', shell=True, capture_output=True).stdout.strip()
if busy:
    print("   FAIL port 5000 is still bound by another process — refusing to measure a\n"
          "        server I did not start:\n%s" % busy.decode()[:200])
    sys.exit(1)
print("   PASS port 5000 is free (the build under test is the one answering)")

print("=== starting the packaged exe")
env = dict(os.environ, SCANSUITE_NO_BROWSER="1")
proc = subprocess.Popen([EXE], env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

up = False
for _ in range(40):
    time.sleep(1.5)
    try:
        with urllib.request.urlopen(BASE + "/", timeout=5) as r:
            up = r.status == 200
        if up:
            break
    except Exception:
        continue
check(up, "exe serving the UI")
if not up:
    proc.kill()
    print("RESULT: FAILED (exe never came up)")
    sys.exit(1)

try:
    st = get("/api/selftest")
    out = st.get("output") or ""
    pc = out.count("PASS")
    fc = out.count("FAIL")
    check(st.get("exit") == 0, "selftest inside the PACKAGED build",
          "exit=%s, %d PASS / %d FAIL" % (st.get("exit"), pc, fc))

    job = post("/api/scan", {"target": "http://127.0.0.1:8138", "authorized": True,
                             "deep": True, "capture_data": True})
    jid = job.get("job") or job.get("id")
    print("=== scan job %s" % jid)
    f = {}
    for _ in range(80):
        time.sleep(4)
        f = get("/api/job/" + str(jid))
        if f.get("status") in ("done", "error", "failed"):
            break
    check(f.get("status") == "done", "scan completed in the packaged build", f.get("status"))

    exp = f.get("exposure") or []
    proof = [e for r in exp for e in (r.get("exposures") or []) if e.get("proof")]
    check(bool(exp), "job carries exposure rows", "%d row(s)" % len(exp))
    check(bool(proof), "capture_data=true produced masked proof",
          proof[0]["proof"][0]["masked"] if proof else "none")
    cards = f.get("exposure_cards") or []
    check(bool(cards), "evidence card(s) written by the exe",
          ", ".join(os.path.basename(c) for c in cards)[:70])
    cases = f.get("h1_cases") or []
    check(bool(cases), "per-case H1 files written (one per finding)",
          "%d case(s): %s" % (len(cases), os.path.basename(cases[0]) if cases else ""))
    check(bool(f.get("h1_index")), "case index (README) written",
          os.path.basename(f.get("h1_index") or ""))

    # PROVE which build answered. Five leaked child processes were all bound to :5000 and
    # Windows let the requests land on a STALE one, which made this check pass/fail at
    # random. New code logs "HackerOne case files"; the retired path logged
    # "HackerOne triage: hackerone_triage.md".
    log = " | ".join(f.get("log") or [])
    check("HackerOne case files" in log, "the NEW code answered (not a stale server)")
    check("hackerone_triage.md" not in log, "the retired combined-file path is gone")

    # and the artifacts are on disk where the exe says they are
    disk_cases = [c for c in cases if os.path.exists(c)]
    check(len(disk_cases) == len(cases) and bool(cases),
          "case files exist on disk", "%d/%d" % (len(disk_cases), len(cases)))
    disk_cards = [c for c in cards if os.path.exists(c)]
    check(len(disk_cards) == len(cards) and bool(cards),
          "evidence cards exist on disk",
          "%.0f KB" % (sum(os.path.getsize(c) for c in disk_cards) / 1024.0))
finally:
    # Cleanup must kill the CHILD too: a onefile exe spawns a child that outlives a
    # parent terminate(), which is how five stale servers ended up sharing :5000.
    subprocess.run('MSYS_NO_PATHCONV=1 cmd /c "taskkill /F /IM Scan-Suite-Plus.exe"',
                   shell=True, capture_output=True)
    try:
        proc.terminate()
        proc.wait(timeout=10)
    except Exception:
        proc.kill()

print("\n" + "=" * 78)
print("RESULT: %s" % ("ALL CHECKS PASS" if not fails else "FAILED: %s" % fails))
sys.exit(1 if fails else 0)
