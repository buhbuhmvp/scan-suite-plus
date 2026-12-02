"""fp_test.py — prove the false-positive logic works, against real endpoints.

VulnLab (E:/Projects/VulnLab) deliberately serves BOTH vulnerable and fixed
versions of each challenge. That makes it the perfect control group:

    /xss          raw echo            -> must be flagged
    /xss_fixed    html-escaped        -> must NOT be flagged
    /sqli         concatenated SQL    -> must be flagged
    /sqli_fixed   parameterized       -> must NOT be flagged

It also shows what the OLD keyword/status logic would have reported on the same
pages, so the reduction is visible rather than asserted.
"""
import sys
import urllib.request

import requests

import recon
import verify

BASE = "http://127.0.0.1:8138"
CASES = [
    ("/xss?name=probe", True, "raw echo — vulnerable"),
    ("/xss_fixed?name=probe", False, "html-escaped — fixed"),
    ("/sqli?q=probe", True, "concatenated SQL — vulnerable"),
    ("/sqli_fixed?q=probe", False, "parameterized — fixed"),
    ("/stored?author=a&message=m", False, "stored XSS needs POST — no reflection on GET"),
    ("/stored_fixed?author=a&message=m", False, "escaped stored — fixed"),
]


def crude_old_logic(url):
    """What the naive rules would have said: keyword/status only (the old code)."""
    say = []
    for param in ("q", "name", "message", "author"):
        u = recon._with_param(url, param, "<script>alert(1)</script>")
        try:
            r = requests.get(u, timeout=6)
        except Exception:
            continue
        body = r.text or ""
        if "alert" in body:
            say.append("%s: 'alert' present -> old rule said XSS" % param)
        if "SELECT" in body or "WHERE" in body:
            say.append("%s: 'SELECT' present -> old rule said SQLi" % param)
        u2 = recon._with_param(url, param, "../../../../etc/passwd")
        try:
            r2 = requests.get(u2, timeout=6)
            if r2.status_code == 200:
                say.append("%s: traversal path returned 200 -> old rule said LFI" % param)
        except Exception:
            pass
        break
    return say


def main():
    fails = []
    print("=" * 74)
    print("  FALSE-POSITIVE TEST — vulnerable vs fixed endpoints")
    print("=" * 74)

    try:
        requests.get(BASE, timeout=5)
    except Exception as e:
        print("VulnLab is not running (%s) — start E:/Projects/VulnLab/vulnlab.py" % e)
        return 1

    baseline = verify.Baseline(BASE + "/", emit=lambda s: print("   " + s)).build()
    pages = [{"url": BASE + path, "forms": []} for path, _, _ in CASES]
    guard = verify.FindingGuard(min_confidence="likely")
    findings = recon.active_probes(pages, recon.Scope(BASE), baseline, guard,
                                   emit=lambda s: print("   " + s))
    by_url = {}
    for f in findings:
        by_url.setdefault(f["url"].split("?")[0], []).append(f)

    print()
    for path, expect_hit, why in CASES:
        url = BASE + path
        stem = url.split("?")[0]
        got = by_url.get(stem, [])
        kinds = ", ".join(sorted({g["key"] for g in got})) or "none"
        status = "OK " if bool(got) == expect_hit else "FAIL"
        if bool(got) != expect_hit:
            fails.append("%s (expected %s, got %s)" % (path, "hit" if expect_hit else "no hit", kinds))
        print("%s %-26s expected=%-7s got=%-22s %s" % (status, path.split("?")[0],
                                                       "finding" if expect_hit else "clean", kinds, why))
        if not expect_hit:
            old = crude_old_logic(url)
            for line in old:
                print("      naive rule would have reported -> %s" % line)

    for f in findings:
        print("   evidence: [%s/%s] %s :: %s" % (f.get("confidence"), f.get("sev"), f["key"],
                                                 (f.get("evidence") or "")[:90]))
    print()
    print("FP TEST: %s" % ("ALL PASS" if not fails else "FAILURES -> " + "; ".join(fails)))
    print("filter summary: %s" % guard.summary())
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
