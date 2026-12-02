#!/usr/bin/env python3
"""Why does the packaged exe produce no exposure rows / case files when source does?

Dumps the FULL job JSON (all keys), the job log verbatim, and where artifacts landed.
"""
import json
import os
import subprocess
import time
import urllib.request

EXE = r"C:\Users\voodo\Desktop\Scan Suite+\dist\Scan-Suite-Plus.exe"
BASE = "http://127.0.0.1:5000"
subprocess.run('MSYS_NO_PATHCONV=1 cmd /c "taskkill /F /IM Scan-Suite-Plus.exe"',
               shell=True, capture_output=True)
time.sleep(2)
proc = subprocess.Popen([EXE], env=dict(os.environ, SCANSUITE_NO_BROWSER="1"),
                        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
for _ in range(40):
    time.sleep(1.5)
    try:
        urllib.request.urlopen(BASE + "/", timeout=5)
        break
    except Exception:
        continue


def get(p, t=30):
    with urllib.request.urlopen(BASE + p, timeout=t) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


def post(p, payload, t=60):
    req = urllib.request.Request(BASE + p, method="POST", data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=t) as r:
        return json.loads(r.read().decode("utf-8", "ignore"))


try:
    job = post("/api/scan", {"target": "http://127.0.0.1:8138", "authorized": True,
                             "deep": True, "capture_data": True})
    jid = job.get("job")
    print("job = %s" % jid)
    f = {}
    for _ in range(80):
        time.sleep(4)
        f = get("/api/job/" + str(jid))
        if f.get("status") in ("done", "error", "failed"):
            break
    print("\nstatus: %s | capture_data: %r" % (f.get("status"), f.get("capture_data")))
    print("ALL job keys: %s" % sorted(f.keys()))
    for k in ("exposure", "exposure_cards", "exposure_index", "h1_cases", "h1_index",
              "h1_triage", "scan_video", "exploits_html", "validation"):
        v = f.get(k)
        print("   %-16s -> %s" % (k, (str(v)[:110] if v else repr(v))))
    print("\nfindings: %d" % len(f.get("findings") or []))
    print("\nJOB LOG (tail 30):")
    for line in (f.get("log") or [])[-30:]:
        print("   %s" % line[:170])
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except Exception:
        proc.kill()
