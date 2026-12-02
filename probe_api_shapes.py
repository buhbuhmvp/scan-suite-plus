#!/usr/bin/env python3
"""Print the REAL API shapes of the packaged exe (stop guessing response keys)."""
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

def raw(path, payload=None):
    req = urllib.request.Request(BASE + path,
                                 data=json.dumps(payload).encode() if payload else None,
                                 headers={"Content-Type": "application/json"} if payload else {})
    with urllib.request.urlopen(req, timeout=60) as r:
        body = r.read().decode("utf-8", "ignore")
    return r.status, body

try:
    s, b = raw("/api/selftest")
    print("/api/selftest -> HTTP %s" % s)
    print("  raw: %s" % b[:400])
    try:
        d = json.loads(b)
        print("  keys: %s" % sorted(d.keys()))
    except Exception as e:
        print("  (not json: %s)" % e)

    s, b = raw("/api/scan", {"target": "http://127.0.0.1:8138", "authorized": True,
                             "deep": False, "capture_data": True})
    print("\n/api/scan -> HTTP %s" % s)
    print("  raw: %s" % b[:400])
    try:
        d = json.loads(b)
        print("  keys: %s" % sorted(d.keys()))
        # follow whatever id-ish key exists
        for k in ("id", "job", "job_id", "jobId"):
            if k in d:
                print("  -> job id key: %r = %r" % (k, d[k]))
    except Exception as e:
        print("  (not json: %s)" % e)
finally:
    proc.terminate()
    try:
        proc.wait(timeout=10)
    except Exception:
        proc.kill()
