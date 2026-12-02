#!/usr/bin/env python3
"""pro_grade.py — diagnostic grading of Scan Suite+ against a standard benchmark app.

METHOD (this is what makes the numbers mean something):
 1. GROUND TRUTH is established by HAND, not by the scanner: for every documented
    vulnerability in the target, run the reference manual test (the OWASP/standard
    probe) and record whether the bug is really there. Sourced targets: DVWA's
    documented modules at security=low.
 2. Negative controls are included deliberately (clean page, benign parameter, login
    form, nonexistent path). A finding that fires on a control is a FALSE POSITIVE —
    "not in my list" is not proof of falsity, so nothing else is counted as an FP.
 3. The scanner then runs against the same target with the same authenticated session.
 4. Grade: matched (TP) / missed (FN) / fires-on-control (FP) / valid-but-outside-the-
    graded-set (reported separately, never silently counted as either).

    python pro_grade.py --target http://127.0.0.1:4280 --cookie "PHPSESSID=..."
"""
import argparse
import datetime
import html
import json
import os
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# ---------------------------------------------------------------- ground truth
# Each case: the documented vuln, the reference manual probe, and which scanner
# finding keys would count as detecting it.
GT = [
    dict(id="sqli_get", name="SQL Injection (GET, reflected)", cwe="CWE-89", cvss=9.8,
         path="/vulnerabilities/sqli/", probe="id=1%27&Submit=Submit",
         sig="db_error", keys=["sqli", "sqli_error", "sqli_union"],
         doc="DVWA module: SQL Injection (low) — string concatenated into the query"),
    dict(id="sqli_blind", name="SQL Injection (blind)", cwe="CWE-89", cvss=9.8,
         path="/vulnerabilities/sqli_blind/", probe="id=1%27&Submit=Submit",
         sig="db_error", keys=["sqli", "sqli_error", "sqli_blind"],
         confirmed=False,
         doc="DVWA module: SQL Injection (Blind) (low). GROUND TRUTH NOT CONFIRMED, and "
             "saying so matters: the 'db_error' my first probe matched was DVWA's own "
             "pentestmonkey help LINK on a 404 page, not a database error — my signature "
             "was too loose. The boolean oracle then returned IDENTICAL content for "
             "'1 AND 1=1' and '1 AND 1=2', so there is no difference to detect either. "
             "Kept as UNCONFIRMED: it counts as neither a detection nor a miss."),
    dict(id="xss_reflected", name="Reflected XSS", cwe="CWE-79", cvss=6.1,
         path="/vulnerabilities/xss_r/", probe="name=pgx99%3C%22%3E&Submit=Submit",
         sig="raw_echo", keys=["xss", "xss_reflect"],
         doc="DVWA module: XSS (Reflected) (low) — name echoed unescaped. NOTE: DVWA only "
             "processes the parameter when Submit is present."),
    dict(id="cmdi", name="OS Command Injection", cwe="CWE-78", cvss=9.8,
         path="/vulnerabilities/exec/", probe="ip=127.0.0.1%3Becho+pgcmd99&Submit=Submit",
         sig="cmd_echo", keys=["cmdi", "os_cmdi", "command_injection"],
         doc="DVWA module: Command Injection (low) — ip passed to the shell"),
    dict(id="lfi", name="File Inclusion / path traversal", cwe="CWE-98", cvss=7.5,
         path="/vulnerabilities/fi/", probe="page=%2Fetc%2Fpasswd&Submit=Submit",
         sig="file_content", keys=["lfi", "traversal", "path_traversal", "ttsi"],
         doc="DVWA module: File Inclusion (low) — page param used as an include path. "
             "NOTE: this scanner names the class 'ttsi', so that key must be listed here "
             "or a real detection gets scored as a miss."),
]

# Negative controls: these must stay CLEAN. A hit here is a false positive.
CONTROLS = [
    dict(id="ctl_home", name="home page (no input — hygiene findings here are graded "
                              "separately, not counted as either TP or FP)",
         path="/index.php", probe="", keys=[],
         doc="no user input at all, so no injection class can fire legitimately"),
    # A control must be a page that is NOT vulnerable. The first version pointed at
    # /vulnerabilities/xss_r/ — a module that genuinely reflects raw — so every marker
    # reflected and a TRUE POSITIVE was scored as a false positive, understating
    # precision. A control belongs on a page with no injectable surface.
    dict(id="ctl_benign", name="benign parameter on a page with no injectable surface",
         path="/index.php", probe="q=hello", keys=["xss", "xss_reflect", "sqli", "ttsi",
                                                   "cmdi", "ssti"],
         doc="a page that echoes nothing must not produce an injection finding"),
    dict(id="ctl_login", name="login form (a login page has no injectable surface)",
         path="/login.php", probe="", keys=None,
         doc="ANY finding on the login page is a false positive for these classes — the "
             "SSTI probe 'matched' 49 inside a CSRF token, which is exactly this trap"),
    dict(id="ctl_missing", name="nonexistent path (soft-404 control)",
         path="/this-path-does-not-exist-9f3a/", probe="", keys=None,
         doc="a 404-shaped response must not be reported as a discovered path"),
]

DB_SIGS = ("sql syntax", "mysql", "mariadb", "unrecognized token", "operationalerror",
           "syntax error", "sqlstate", "warning: mysql", "near ")


def sess(target, cookie):
    import requests
    s = requests.Session()
    s.headers.update({"User-Agent": "pro-grade/1.0 (authorized benchmark run)"})
    s.verify = False
    # Seed the cookie JAR, never a manual Cookie header: an explicit header takes
    # precedence over requests' own jar, so a stale cookie pinned there silently
    # overrides the fresh session the login just established.
    for part in str(cookie or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            s.cookies.set(k.strip(), v.strip())
    return s


def cookie_string(s):
    return "; ".join("%s=%s" % (c.name, c.value) for c in s.cookies)


def authenticate(target, s, cookie=""):
    """Get a real authenticated DVWA session, or fail loudly.

    Modern DVWA puts a CSRF `user_token` on the login AND setup forms: posting
    credentials without it returns the login page again with HTTP 200, which is
    exactly how a scan "succeeds" while sitting behind a login wall. Verification
    also has to assert on MODULE CONTENT — asserting on the word "DVWA" is a false
    pass, because the login page contains that branding too.
    """
    B = target.rstrip("/")

    def token(html_text):
        m = re.search(r"name='user_token' value='([^']+)'", html_text or "")
        return m.group(1) if m else ""

    def logged_in():
        r = s.get(B + "/vulnerabilities/sqli/?id=1&Submit=Submit", timeout=15)
        body = r.text or ""
        module = bool(re.search(r"First name|Surname", body, re.I))
        wall = bool(re.search(r"name='user_token'|login\.php", body, re.I))
        return module and not wall

    if cookie:
        if logged_in():
            return cookie_string(s)

    for attempt in ("login", "setup+login", "login"):
        if attempt == "setup+login":
            g = s.get(B + "/setup.php", timeout=20)
            t = token(g.text)
            s.post(B + "/setup.php", timeout=90,
                   data={"create_db": "Create / Reset Database", "user_token": t})
        g = s.get(B + "/login.php", timeout=20)
        t = token(g.text)
        r = s.post(B + "/login.php", timeout=30, allow_redirects=True,
                   data={"username": "admin", "password": "password",
                         "Login": "Login", "user_token": t})
        if logged_in():
            return cookie_string(s)
    raise SystemExit(
        "REFUSING TO GRADE: could not authenticate to %s. Every vulnerability would read as "
        "'clean' simply because the scanner is stuck at the login wall, and that is not a "
        "measurement — it is a wrong answer. Fix the session first." % B)


def hand_verify(s, target, case):
    """The reference manual test for one vulnerability — establishes ground truth."""
    url = target.rstrip("/") + case["path"] + (("?" + case["probe"]) if case.get("probe") else "")
    try:
        r = s.get(url, timeout=15, allow_redirects=True)
    except Exception as e:
        return False, "request failed: %s" % str(e)[:80], url
    body = r.text or ""
    low = body.lower()
    sig = case.get("sig")

    if sig == "db_error":
        # Reject the help-link false positive first: DVWA's own 404/hint page links to
        # pentestmonkey's "mysql" cheat sheet, and a loose signature reads that as an
        # induced database error. (This trap invalidated one of my ground-truth cases.)
        if "pentestmonkey" in low or "cheat-sheet" in low:
            return False, ("the only 'mysql' text is DVWA's help link on a 404 page — "
                           "NOT a database error (loose-signature trap)"), url
        for d in DB_SIGS:
            if d in low:
                i = low.find(d)
                return True, "DB error surfaced: ...%s..." % body[max(0, i - 60):i + 90].replace("\n", " "), url
        return False, "no DB error signature in the response (HTTP %s)" % r.status_code, url
    if sig == "raw_echo":
        marker = "pgx99"
        if marker in body:
            i = body.find(marker)
            window = body[max(0, i - 40):i + 60]
            raw = "<" in window or '"' in window
            return raw, ("raw reflection (unescaped markup present): %s" % window.replace("\n", " ")
                         ) if raw else "marker reflected but escaped/harmless", url
        return False, "marker not reflected at all", url
    if sig == "cmd_echo":
        if "pgcmd99" in body:
            return True, "command output marker present in the response", url
        return False, "no command output marker", url
    if sig == "file_content":
        if "root:x:0:0:" in body or "[fonts]" in body:
            return True, "file content returned (/etc/passwd signature)", url
        return False, "no file content signature", url
    # control with no signature: the "bug" would be a status/body tell
    return (False, "control case — no vulnerability expected (HTTP %s)" % r.status_code, url)


def run_scanner(target, cookie, emit=print):
    import recon
    if cookie:
        recon.set_auth_header("Cookie: " + cookie if ":" not in cookie else cookie)
    else:
        recon.clear_auth_header()
    scope = recon.Scope(target)
    emit("scanner: scope locked to %s | auth: %s"
         % (scope.host, "yes" if cookie else "no"))
    res = recon.web_scan(target, scope, deep=True, emit=emit)
    return res, (res.get("findings") or [])


def match(case, findings):
    """Findings that count as detecting this ground-truth case.

    `keys: None` means "any finding class on this path counts" — used for the controls
    where ANY report is wrong (a login page has no injectable surface).
    """
    hits = []
    keys = case.get("keys")
    keys = None if keys is None else [k.lower() for k in keys]
    path = str(case.get("path") or "")
    for f in findings:
        key = str(f.get("key") or "").lower()
        url = str(f.get("url") or "")
        if path and path.rstrip("/") in url and (keys is None or key in keys):
            hits.append(f)
    return hits


def grade(truth, controls, findings):
    rows, tps, misses = [], 0, 0
    for c in truth:
        hits = match(c, findings)
        present = c["_present"]
        confirmed = c.get("confirmed", True)
        if not confirmed:
            # Ground truth I could not establish is NOT evidence about the scanner, in
            # either direction. Scoring it as a miss would flatter the tool's caution and
            # scoring it as a hit would flatter its luck.
            verdict = "UNCONFIRMED (ground truth not established — not scored)"
        elif present and hits:
            tps += 1
            verdict = "DETECTED"
        elif present and not hits:
            misses += 1
            verdict = "MISSED"
        else:
            verdict = "n/a (target not vulnerable)"
        rows.append(dict(case=c, verdict=verdict, hits=hits))
    fps = []
    for c in controls:
        hits = match(c, findings)
        if hits:
            fps.append((c, hits))
    graded = [r for r in rows if r["verdict"] in ("DETECTED", "MISSED")]
    out_of_set = []
    for f in findings:
        if not any(f in r["hits"] for r in rows) and not any(f in h for _c, h in fps):
            out_of_set.append(f)
    return rows, tps, misses, graded, fps, out_of_set


def write_report(target, truth, controls, rows, graded, fps, out_of_set, findings, res, path):
    tp = sum(1 for r in rows if r["verdict"] == "DETECTED")
    fn = sum(1 for r in rows if r["verdict"] == "MISSED")
    n = tp + fn
    prec = (tp / float(tp + len(fps))) if (tp + len(fps)) else 0.0
    rec = (tp / float(n)) if n else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    L = []
    L.append("# Diagnostic grading — Scan Suite+ vs %s" % target)
    L.append("")
    L.append("_Generated %s. Ground truth established by hand with the standard probe for "
             "each documented DVWA module (security=low); the scanner then ran against the "
             "same target with the same authenticated session._"
             % datetime.datetime.now().strftime("%Y-%m-%d %H:%M"))
    L.append("")
    L.append("## Score")
    L.append("")
    L.append("- **Detection rate (recall vs established ground truth): %d / %d = %.0f%%**"
             % (tp, n, 100.0 * rec))
    L.append("- **Precision (findings that were real, excluding control hits): %.0f%%**" % (100.0 * prec))
    L.append("- **F1: %.2f**" % f1)
    L.append("- **False positives on the negative controls: %d**" % len(fps))
    L.append("- Findings outside the graded set (valid observations, graded separately): %d"
             % len(out_of_set))
    L.append("")
    L.append("## Per-case result")
    L.append("")
    L.append("| case | CWE | ground truth (by hand) | scanner | evidence |")
    L.append("|---|---|---|---|---|")
    for r in rows:
        c = r["case"]
        L.append("| %s | %s | %s | **%s** | %s |"
                 % (c["name"], c["cwe"], "present" if c["_present"] else "absent",
                    r["verdict"],
                    (r["hits"][0].get("confidence") or r["hits"][0].get("key"))
                    if r["hits"] else (c.get("_hand_evidence") or "")[:90]))
    L.append("")
    L.append("## Ground truth — how each was established (hand probes, not the scanner)")
    L.append("")
    for c in truth + controls:
        L.append("- **%s** `%s`" % (c["name"], c["_hand_url"]))
        L.append("  - %s" % c.get("doc", ""))
        L.append("  - result: %s — %s" % ("VULNERABLE" if c["_present"] else "not vulnerable",
                                           c.get("_hand_evidence", "")))
    L.append("")
    if fps:
        L.append("## FALSE POSITIVES (fired on a control that must stay clean)")
        L.append("")
        for c, hits in fps:
            L.append("- **%s** (`%s`) — %d finding(s):" % (c["name"], c["path"], len(hits)))
            for f in hits:
                L.append("  - `%s` on %s — %s" % (f.get("key"), f.get("url"), str(f.get("evidence"))[:140]))
        L.append("")
    if out_of_set:
        L.append("## Findings outside the graded set (not scored as TP or FP)")
        L.append("")
        L.append("These are observations with no counterpart in the ground-truth list, so they are "
                 "neither proof of detection nor proof of a false positive. Read them on merit:")
        L.append("")
        for f in out_of_set[:20]:
            L.append("- `%s` %s — %s" % (f.get("key"), str(f.get("url"))[:90],
                                         str(f.get("evidence"))[:110]))
        L.append("")
    L.append("## What the scanner reported in total")
    L.append("")
    L.append("- findings returned: **%d**" % len(findings))
    L.append("- pages crawled: %s" % res.get("pages") if isinstance(res, dict) else "-")
    L.append("")
    L.append("## Limits of this test (read before quoting the score)")
    L.append("")
    L.append("- The graded set is **5 server-side vulnerabilities** — the subset a non-JS "
             "scanner is capable of reaching. Client-side/DOM classes, authenticated business "
             "logic, file upload, CSRF and brute-force modules are **out of scope and were not "
             "counted against it either way**.")
    L.append("- DVWA at `security=low` is deliberately easy; this measures *accuracy on "
             "textbook targets*, not performance against a hardened, modern, JS-built app.")
    L.append("- One target, one run. A professional assessment would repeat this across several "
             "benchmark apps (OWASP Benchmark's 2,740 cases is the industry yardstick).")
    open(path, "w", encoding="utf-8").write("\n".join(L))
    return dict(tp=tp, fn=fn, n=n, precision=prec, recall=rec, f1=f1, fp=len(fps))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="http://127.0.0.1:4280")
    ap.add_argument("--cookie", default="")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()
    if not a.cookie:
        jar = r"C:/Users/voodo/proofs/dvwa-grade/cookies.txt"
        try:
            txt = open(jar, encoding="utf-8", errors="replace").read()
            m = re.search(r"PHPSESSID\s+(\S+)", txt)
            if m:
                a.cookie = "PHPSESSID=" + m.group(1)
        except Exception:
            pass
    out = a.out or os.path.join(HERE, "Screenshots", "grade",
                                "grade_%s.md" % datetime.datetime.now().strftime("%Y%m%d_%H%M"))
    os.makedirs(os.path.dirname(out), exist_ok=True)

    s = sess(a.target, a.cookie)
    print("=" * 88)
    print("STEP 0 — authenticate (a scan behind a login wall measures nothing)")
    print("=" * 88)
    cookie = authenticate(a.target, s, a.cookie)
    a.cookie = cookie or ""
    print("  authenticated session: %s" % (cookie[:32] + "..." if cookie else "none"))
    print("  verified by fetching a real module and asserting its content markers")
    print()
    print("=" * 88)
    print("STEP 1 — establish ground truth BY HAND (the reference test)")
    print("=" * 88)
    for c in GT + CONTROLS:
        present, ev, url = hand_verify(s, a.target, c)
        c["_present"], c["_hand_evidence"], c["_hand_url"] = present, ev, url
        print("  %-46s %-12s %s" % (c["name"][:46], "VULNERABLE" if present else "clean", ev[:60]))

    print()
    print("=" * 88)
    print("STEP 2 — run Scan Suite+ against the same target, same session")
    print("=" * 88)
    try:
        res, findings = run_scanner(a.target, a.cookie)
    except Exception as e:
        import traceback
        traceback.print_exc()
        print("scanner run failed: %s" % e)
        return 2
    print("  findings: %d" % len(findings))

    print()
    print("=" * 88)
    print("STEP 3 — grade")
    print("=" * 88)
    rows, tp, fn, graded, fps, out_of_set = grade(GT, CONTROLS, findings)
    score = write_report(a.target, GT, CONTROLS, rows, graded, fps, out_of_set, findings,
                         res if isinstance(res, dict) else {}, out)
    for r in rows:
        print("  %-46s %s" % (r["case"]["name"][:46], r["verdict"]))
    print("  false positives on controls: %d" % len(fps))
    print("  outside the graded set: %d" % len(out_of_set))
    print()
    print("  recall %d/%d = %.0f%% | precision %.0f%% | F1 %.2f | FP %d"
          % (score["tp"], score["n"], 100 * score["recall"], 100 * score["precision"],
             score["f1"], score["fp"]))
    print("  report: %s" % out)
    json.dump({"score": score,
               "cases": [{"id": r["case"]["id"], "verdict": r["verdict"],
                          "present": r["case"]["_present"]} for r in rows],
               "fp": len(fps), "out_of_set": len(out_of_set)},
              open(out.replace(".md", ".json"), "w", encoding="utf-8"), indent=1)
    return 0


if __name__ == "__main__":
    sys.exit(main())
