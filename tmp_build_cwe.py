#!/usr/bin/env python3
"""Build cwe_catalog.json for Scan Suite+ from MITRE's own CWE API.

The scanner emits 34 distinct CWEs, and the evidence dossiers/reports reference them by
ID. Rather than write definitions from memory, fetch them from the authoritative source
(cwe-api.mitre.org) and bundle the result so the app still works offline.

    python tmp_build_cwe.py            # fetch everything the app can report
"""
import json
import os
import re
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "cwe_catalog.json")
API = "https://cwe-api.mitre.org/api/v1/cwe/weakness/%s"
UA = {"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ScanSuite+/1.0"}


def ids_from_source(path="knowledge.py"):
    ids = set()
    with open(os.path.join(HERE, path), encoding="utf-8", errors="replace") as fh:
        for m in re.finditer(r"CWE-(\d+)", fh.read()):
            ids.add(int(m.group(1)))
    return sorted(ids)


def fetch(cid):
    req = urllib.request.Request(API % cid, headers=UA)
    with urllib.request.urlopen(req, timeout=40) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def main():
    ids = ids_from_source()
    print("CWEs referenced by the scanner: %d -> %s" % (len(ids), ids))
    cat = {"_source": "MITRE CWE API (cwe-api.mitre.org)",
           "_note": "Definitions fetched from the authoritative source, bundled for offline use.",
           "weaknesses": {}}
    try:
        v = fetch("79")
        pass
    except Exception:
        pass
    ok = fail = 0
    for cid in ids:
        try:
            d = fetch(cid)
            w = (d.get("Weaknesses") or [{}])[0]
            entry = {
                "id": "CWE-%s" % w.get("ID", cid),
                "name": w.get("Name") or "",
                "abstraction": w.get("Abstraction") or "",
                "status": w.get("Status") or "",
                "likelihood": w.get("LikelihoodOfExploit") or "",
                "description": (w.get("Description") or "").strip(),
                "extended": (w.get("ExtendedDescription") or "").strip(),
                # MITRE returns these as OBJECTS, not strings: PotentialMitigations is
                # {MitigationID, Phase[], Strategy, Description} and CommonConsequences is
                # {Scope[], Impact[], Note}. The first builder filtered for strings and
                # silently kept ZERO mitigations — caught by the self-test, not by eye.
                "mitigations": [
                    {"id": m.get("MitigationID", ""),
                     "phase": m.get("Phase") or [],
                     "strategy": m.get("Strategy") or "",
                     "description": " ".join((m.get("Description") or "").split())}
                    for m in (w.get("PotentialMitigations") or []) if isinstance(m, dict)
                ],
                "consequences": [
                    {"scope": c.get("Scope") or [],
                     "impact": c.get("Impact") or [],
                     "note": " ".join((c.get("Note") or "").split())}
                    for c in (w.get("CommonConsequences") or []) if isinstance(c, dict)
                ],
                "detection": [
                    {"method": d.get("Method") or "",
                     "description": " ".join((d.get("Description") or "").split())}
                    for d in (w.get("DetectionMethods") or []) if isinstance(d, dict)
                ],
                "url": "https://cwe.mitre.org/data/definitions/%s.html" % cid,
            }
            cat["weaknesses"]["CWE-%s" % cid] = entry
            ok += 1
            print("  %-9s %s" % (entry["id"], entry["name"][:64]))
        except Exception as e:
            fail += 1
            print("  CWE-%-6s FETCH FAILED: %s" % (cid, str(e)[:70]))
        time.sleep(0.3)
    cat["_fetched"] = time.strftime("%Y-%m-%d %H:%M")
    cat["_counts"] = {"ok": ok, "failed": fail}
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(cat, fh, indent=1)
    print()
    print("wrote %s (%d entries, %d failed)" % (OUT, ok, fail))


if __name__ == "__main__":
    sys.exit(main())
