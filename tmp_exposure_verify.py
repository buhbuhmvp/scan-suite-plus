#!/usr/bin/env python3
"""Verify the exposed-data capture two ways:
  A. directly on VulnLab's union-dump response (a REAL secret-leaking page)
  B. through the full scan pipeline in both modes, asserting the safety property holds
     end-to-end: OFF stores no values, ON stores masked proof only.
"""
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
TARGET = "http://127.0.0.1:8138"


def canaries():
    """Pull the real secret values VulnLab exposes, to use as canaries."""
    import requests
    r = requests.get(TARGET + "/sqli_union?q=1%20UNION%20SELECT%201%2C2%2Csecret%20FROM%20users%20--%20",
                     timeout=15)
    body = r.text or ""
    found = set()
    for rx in (r"\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b", r"[0-9a-f]{16,}",
               r"\b[A-Za-z0-9_\-]{20,}\b"):
        found |= set(re.findall(rx, body))
    return body, sorted(found)[:12]


def main():
    import exposure as expo

    body, cans = canaries()
    print("=" * 94)
    print("A. direct analysis of VulnLab's real secret-leaking response")
    print("=" * 94)
    print("   response: %d bytes | canary values extracted: %d" % (len(body), len(cans)))
    for c in cans[:4]:
        print("      canary: %s... (%d chars)" % (c[:14], len(c)))

    off = expo.find_exposures(body, capture=False)
    on = expo.find_exposures(body, capture=True)
    blob_off, blob_on = json.dumps(off), json.dumps(on)
    print()
    print("   capture OFF -> %d category(ies): %s" % (len(off), expo.summarise(off)))
    leaked_off = [c for c in cans if c and c in blob_off]
    print("      canaries present in the OFF record: %s" % (leaked_off or "NONE ✓"))
    print("   capture ON  -> %d category(ies)" % len(on))
    leaked_on = [c for c in cans if c and c in blob_on]
    print("      canaries present in the ON record:  %s" % (leaked_on or "NONE ✓"))
    for e in on[:3]:
        if e.get("proof"):
            print("      proof[%s]: %s" % (e["category"], e["proof"][0]["masked"]))
    adv = expo.stop_advice(on)
    if adv:
        print("   advice: %s" % adv[:110])

    print()
    print("=" * 94)
    print("B. through the scan pipeline, both modes")
    print("=" * 94)
    import jobs
    import time

    for mode, flag in (("OFF (default)", None), ("ON (masked proof)", True)):
        job = jobs.start_web(TARGET, deep=True, authorized=True, capture_data=flag)
        jid = job.get("id") or job.get("job_id") or job.get("job")
        final = {}
        for _ in range(70):
            time.sleep(4)
            final = jobs.get(jid) or {}
            if final.get("status") in ("done", "error", "failed"):
                break
        rows = final.get("exposure") or []
        idx = final.get("exposure_index") or ""
        print()
        print("   %-20s status=%s | exposure rows=%d | capture_data=%s"
              % (mode, final.get("status"), len(rows), final.get("capture_data")))
        print("      exposure.json: %s" % (os.path.basename(idx) if idx else "not written"))
        if idx and os.path.exists(idx):
            blob = open(idx, encoding="utf-8").read()
            leaked = [c for c in cans if c and c in blob]
            print("      canaries in the JSON: %s" % (leaked or "NONE ✓"))
            print("      has 'proof' key: %s" % ('"proof"' in blob))
        cards = final.get("exposure_cards") or []
        print("      evidence cards: %d %s" % (len(cards),
                                               [os.path.basename(c) for c in cards[:3]]))
        for r in rows[:4]:
            cats = ", ".join("%s x%d" % (e["category"], e["count"]) for e in r["exposures"][:4])
            print("      %-14s %s" % (r["finding"][:14], cats))


if __name__ == "__main__":
    main()
