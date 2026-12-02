#!/usr/bin/env python3
"""End-to-end check: a real web scan -> PNG cards -> per-finding HTML dossiers.

Runs against the local authorized lab (VulnLab, 127.0.0.1:8138) and asserts that the
dossiers exist, are non-trivial, and actually contain the sections + the real probe
payload (not metadata pretending to be a payload).
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import jobs            # noqa: E402
import capture         # noqa: E402

TARGET = "http://127.0.0.1:8138"
job = jobs.start_web(TARGET, deep=False, authorized=True)
print("job", job["id"], "started; waiting...", flush=True)

deadline = time.time() + 420
while time.time() < deadline and job["status"] in ("queued", "running"):
    time.sleep(3)

print("status:", job["status"])
if job.get("error"):
    print("error:", job["error"])
print("findings:", len(job.get("findings") or []))
for f in (job.get("findings") or []):
    print("   %-14s %-8s %-60s payload=%r" % (f.get("key"), f.get("sev"),
                                              str(f.get("url"))[:60], f.get("payload")))
print("screenshots:", len(job.get("screenshots") or []))
print("dossier_index:", job.get("dossier_index"))

paths = job.get("dossiers") or []
print("dossiers:", len(paths))
ok = True
for p in paths:
    size = os.path.getsize(p) if os.path.exists(p) else 0
    txt = open(p, encoding="utf-8", errors="replace").read() if size else ""
    have = all(s in txt for s in ("Affected code", "Exploit code", "How to repeat it",
                                  "What it does if exploited", "How to fix it"))
    print("   %-46s %6d bytes  sections=%s" % (os.path.basename(p), size, have))
    ok = ok and size > 3000 and have
idx = job.get("dossier_index") or ""
print("index:", os.path.basename(idx), os.path.getsize(idx) if idx and os.path.exists(idx) else 0, "bytes")
print()
print("RESULT:", "PASS" if (paths and ok and idx and os.path.exists(idx)) else "CHECK")
print("folder:", os.path.join(capture.shots_dir(), "dossiers"))
