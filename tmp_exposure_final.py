#!/usr/bin/env python3
"""Final end-to-end check of the exposed-data capture, on the real lab target.

Invariant tested on the WRITTEN FILES (not on objects in memory):
    no case file, in EITHER mode, contains a raw PII/secret pattern.
Masked forms (`dana....com`, `078-...1120`) do not match those patterns, so the assertion is
exact: if a raw value leaked into a case file, this fails.

Also asserts the evidence CARD (the "screenshot of data exposed") is actually written.
"""
import glob
import os
import re
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import capture
import exposure as expo
import jobs

RAW = {name: rx for name, rx, _sev in expo.CATEGORIES
       if name in ("email", "ssn", "credit_card", "jwt", "api_key", "private_key",
                   "session_id", "generic_secret")}

fails = []


def check(cond, label, detail=""):
    print("   %-4s %-56s %s" % ("PASS" if cond else "FAIL", label, detail))
    if not cond:
        fails.append(label)


for mode in (False, True):
    label = "ON (masked proof)" if mode else "OFF (default)"
    print("\n" + "=" * 92)
    print("SCAN — capture %s" % label)
    j = jobs.start_web("http://127.0.0.1:8138", deep=True, authorized=True, capture_data=mode)
    jid = j.get("id") or j.get("job_id")
    f = {}
    for _ in range(90):
        time.sleep(4)
        f = jobs.get(jid) or {}
        if f.get("status") in ("done", "error", "failed"):
            break
    check(f.get("status") == "done", "scan completed", f.get("status"))
    rows = f.get("exposure") or []
    print("   exposure rows: %d | job capture_data=%s" % (len(rows), f.get("capture_data")))
    for r in rows:
        for e in r.get("exposures") or []:
            print("      %s: %s x%d%s" % (r.get("finding"), e["category"], e["count"],
                                          " +proof" if e.get("proof") else " (no proof)"))
    if mode:
        check(any(e.get("proof") for r in rows for e in r.get("exposures") or []),
              "capture ON wrote masked proof")
    else:
        check(not any(e.get("proof") for r in rows for e in r.get("exposures") or []),
              "capture OFF wrote NO proof")

    # the evidence card = the screenshot of the exposed data
    cards = sorted(glob.glob(os.path.join(capture.shots_dir(), "exposure", "*.png")))
    tot = sum(os.path.getsize(c) for c in cards)
    check(len(cards) >= 1, "exposure evidence card(s) written",
          "%d card(s), %.0f KB" % (len(cards), tot / 1024.0))
    for c in cards[:3]:
        print("      %s (%.0f KB)" % (os.path.basename(c), os.path.getsize(c) / 1024.0))

    # THE INVARIANT: no raw PII/secret in any artifact, in either mode
    arts = []
    for pat in ("hackerone/case_*.md", "hackerone/case_*_form.txt", "exposure/*.json",
                "exposure/*.html"):
        arts += glob.glob(os.path.join(capture.shots_dir(), pat))
    dirty = {}
    for a in arts:
        try:
            text = open(a, encoding="utf-8", errors="ignore").read()
        except Exception:
            continue
        hits = []
        for name, rx in RAW.items():
            for m in rx.finditer(text):
                val = m.group(1) if (m.groups() and m.group(1)) else m.group(0)
            # ignore the masked previews themselves
                if "..." in val or "REDACTED" in val:
                    continue
                hits.append("%s:%s" % (name, val[:24]))
        if hits:
            dirty[os.path.basename(a)] = hits[:3]
    check(not dirty, "NO raw PII/secret in any written artifact",
          "%d artifact(s) checked" % len(arts))
    for k, v in list(dirty.items())[:4]:
        print("      LEAK in %s -> %s" % (k, v))

    # case files exist, one per finding, and say which mode they are in
    cases = sorted(glob.glob(os.path.join(capture.shots_dir(), "hackerone", "case_*.md")))
    check(len(cases) == len([x for x in (f.get("h1_cases") or [])]), "one case file per finding",
          "%d case(s)" % len(cases))
    modes_seen = set()
    for c in cases:
        t = open(c, encoding="utf-8", errors="ignore").read()
        if "MASKED PROOF (capture on)" in t:
            modes_seen.add("on")
        elif "CATEGORIES AND COUNTS ONLY (capture off)" in t:
            modes_seen.add("off")
    print("      case files declare capture mode: %s" % (sorted(modes_seen) or "(none)"))

print("\n" + "=" * 92)
print("RESULT: %s" % ("ALL CHECKS PASS" if not fails else "FAILED: %s" % fails))
sys.exit(1 if fails else 0)
