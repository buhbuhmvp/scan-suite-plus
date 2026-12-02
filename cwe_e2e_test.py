#!/usr/bin/env python3
"""True end-to-end test: real scan -> dossier -> CWE definition actually present.

Asserts (and prints each result) rather than describing:
  1. a live scan of the authorized lab produces findings
  2. a dossier is written per finding
  3. each dossier contains section 10 (CWE definition)
  4. each dossier contains the MITRE NAME of its finding's CWE
  5. the markdown report contains a CWE reference appendix
  6. the catalog resolves every CWE the findings reference
"""
import os
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

TARGET = "http://127.0.0.1:8138"
RESULTS = []


def t(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print("  %s %-52s %s" % ("PASS" if ok else "FAIL", name, detail), flush=True)


def lab_is_up(url, timeout=5.0):
    """Reachability pre-flight: without the lab the scan silently returns 0 findings and the
    CWE/dossier assertions below fail for a reason that has nothing to do with the catalog."""
    import urllib.error
    import urllib.request

    try:
        urllib.request.urlopen(url, timeout=timeout)
        return True
    except urllib.error.HTTPError:
        return True  # answering with an error status is still "up"
    except Exception:
        return False


import jobs            # noqa: E402
import cwe_catalog     # noqa: E402
import reporting       # noqa: E402

print("live scan of %s ..." % TARGET, flush=True)
if not lab_is_up(TARGET):
    t("lab target reachable (%s)" % TARGET, False, "start E:/Projects/VulnLab/vulnlab.py")
    print()
    print("RESULT: cannot run the E2E scan — the authorized lab target is not answering.")
    print("Start the lab first:  python3 E:/Projects/VulnLab/vulnlab.py   (127.0.0.1:8138)")
    sys.exit(1)

job = jobs.start_web(TARGET, deep=True, authorized=True)
deadline = time.time() + 600
while time.time() < deadline and job["status"] in ("queued", "running"):
    time.sleep(3)
print("scan status:", job["status"], flush=True)

findings = job.get("findings") or []
t("live scan produced findings", len(findings) > 0, "%d finding(s)" % len(findings))

paths = job.get("dossiers") or []
t("a dossier was written per finding", len(paths) == len(findings),
  "dossiers=%d findings=%d" % (len(paths), len(findings)))

all_have_s10 = all_have_def = True
detail = []
for f, p in zip(findings, paths):
    txt = open(p, encoding="utf-8", errors="replace").read() if os.path.exists(p) else ""
    if "CWE definition" not in txt:
        all_have_s10 = False
    cid = f.get("cwe") or ""
    d = cwe_catalog.get(cid) or {}
    name = (d.get("name") or "")[:24]
    present = bool(name) and name in txt
    if not present:
        all_have_def = False
    detail.append("%s:%s=%s" % (os.path.basename(p)[:14], cid or "none",
                                "yes" if present else "NO"))
t("every dossier has section 10 (CWE definition)", all_have_s10 and bool(paths))
t("every dossier quotes the MITRE definition name", all_have_def, " ".join(detail))

rep = job.get("report") or ""
t("report carries a CWE reference appendix", "## CWE reference" in rep,
  "%d chars" % len(rep))

unresolved = [f.get("cwe") for f in findings if f.get("cwe") and not cwe_catalog.get(f.get("cwe"))]
t("catalog resolves every finding CWE", not unresolved, "unresolved: %s" % unresolved)

# the definitions must be the real MITRE text, not a placeholder
xss_def = cwe_catalog.get("CWE-79") or {}
t("definition text is MITRE's own wording",
  "does not neutralize or incorrectly neutralizes user-controllable input" in (xss_def.get("description") or ""),
  "CWE-79 description matches MITRE")
t("mitigations present (MITRE's fix guidance)",
  len(xss_def.get("mitigations") or []) > 0, "%d mitigation(s)" % len(xss_def.get("mitigations") or []))

print()
bad = [n for n, ok, _ in RESULTS if not ok]
print("RESULT: %s (%d/%d)" % ("ALL PASS" if not bad else "FAILURES: %s" % bad,
                              len(RESULTS) - len(bad), len(RESULTS)))
print("dossier folder:", os.path.join(os.path.dirname(paths[0]), "") if paths else "n/a")
sys.exit(1 if bad else 0)
