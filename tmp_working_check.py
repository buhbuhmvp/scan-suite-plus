#!/usr/bin/env python3
"""Is it working SOFTWARE? Drive the running instance through its own API and check the
artifacts it produces actually exist on disk."""
import json
import os
import time
import urllib.request

BASE = "http://127.0.0.1:5000"
TARGET = "http://127.0.0.1:8138"


def get(path, timeout=60):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as r:
        body = r.read().decode("utf-8", "replace")
    try:
        return json.loads(body)
    except Exception:
        return body


def post(path, payload, timeout=120):
    req = urllib.request.Request(BASE + path, method="POST",
                                data=json.dumps(payload).encode(),
                                headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


print("=" * 90)
print("1) the UI answers")
print("=" * 90)
html = get("/")
print("   GET /            -> %d chars, title: %s"
      % (len(html), html.split("<title>")[1].split("</title>")[0] if "<title>" in html else "?"))

print()
print("=" * 90)
print("2) its own self-test")
print("=" * 90)
try:
    st = get("/api/selftest", timeout=180)
    if isinstance(st, dict):
        print("   %s" % json.dumps({k: v for k, v in list(st.items())[:6]}, default=str)[:500])
    else:
        print("   %s" % str(st)[:400])
except Exception as e:
    print("   selftest endpoint failed: %s: %s" % (type(e).__name__, str(e)[:160]))

print()
print("=" * 90)
print("3) the authorization gate (must REFUSE an unauthorized sweep)")
print("=" * 90)
try:
    r = post("/api/scan", {"target": TARGET})
    print("   unauthorized request -> %s" % json.dumps(r, default=str)[:200])
except urllib.error.HTTPError as e:
    print("   unauthorized request -> HTTP %s (refused) %s" % (e.code, e.read()[:120]))
except Exception as e:
    print("   -> %s: %s" % (type(e).__name__, str(e)[:120]))

print()
print("=" * 90)
print("4) a real authorized scan")
print("=" * 90)
job = post("/api/scan", {"target": TARGET, "authorized": True, "deep": True})
jid = job.get("id") or job.get("job_id") or job.get("job")
print("   job: %s | %s" % (jid, json.dumps(job, default=str)[:160]))
final = {}
for _ in range(90):
    time.sleep(4)
    final = get("/api/job/%s" % jid) or {}
    if final.get("status") in ("done", "error", "failed"):
        break
print("   status: %s | findings: %d | pages: %s"
      % (final.get("status"), len(final.get("findings") or []),
         (final.get("pages") if not isinstance(final.get("pages"), list) else len(final.get("pages")))))

print()
print("=" * 90)
print("5) the artifacts it claims, checked ON DISK")
print("=" * 90)
SHOTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Screenshots")


def real_path(p):
    """The API returns capture filenames bare — resolve them against Screenshots/."""
    if not p:
        return None
    if os.path.exists(p):
        return p
    cand = os.path.join(SHOTS, os.path.basename(str(p)))
    return cand if os.path.exists(cand) else None


for label, path in (("evidence cards", final.get("screenshots")),
                    ("dossiers", final.get("dossiers")),
                    ("validation proofs", [v.get("html") for v in (final.get("validation") or [])]),
                    ("scan video", [final.get("scan_video")] if final.get("scan_video") else []),
                    ("exploit code html", [final.get("exploits_html")] if final.get("exploits_html") else []),
                    ("hackerone triage", [final.get("h1_triage")] if final.get("h1_triage") else [])):
    items = path or []
    if isinstance(items, str):
        items = [items]
    real = [p for p in (real_path(x) for x in items) if p]
    sizes = sum(os.path.getsize(p) for p in real)
    print("   %-20s %d/%d exist  (%.0f KB)" % (label, len(real), len(items), sizes / 1024.0))
    for p in real[:3]:
        print("        %s" % os.path.basename(p))

print()
print("   findings:")
for f in (final.get("findings") or [])[:8]:
    print("     %-22s %-46s %s" % (str(f.get("key"))[:22], str(f.get("url"))[:46],
                                   str(f.get("confidence") or "")[:20]))
print()
print("   log tail:")
for line in (final.get("log") or [])[-8:]:
    print("     %s" % str(line)[:110])
