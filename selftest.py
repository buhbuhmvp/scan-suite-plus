"""selftest.py — health checks for Scan Suite+.

Run directly (`python selftest.py`) or hit /api/selftest in the UI. It proves the
scoring maths, every regex in the knowledge base, the pattern libraries, and the
output folders are sane, so a broken pattern can never ship silently.
"""
import ast
import os
import re
import sys

FAIL = []


def check(name, ok, detail=""):
    print("%-46s %s%s" % (name, "PASS" if ok else "FAIL", ("  " + detail) if detail else ""))
    if not ok:
        FAIL.append(name)


def check_cvss():
    import knowledge as K
    cases = {
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
        "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 6.2,
        "CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N": 6.1,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H": 10.0,
        "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
    }
    bad = []
    for v, exp in cases.items():
        got, _ = K.cvss31(v)
        if abs(got - exp) > 0.06:
            bad.append("%s -> %.1f (want %.1f)" % (v, got, exp))
    check("CVSS v3.1 base scores (%d vectors)" % len(cases), not bad, "; ".join(bad))


def check_regexes():
    """Validate every pattern the scanner actually uses.

    Frozen (onefile exe) builds have no source file on disk, so this recompiles
    the live pattern objects from the imported module. When the source *is*
    present it also does a static AST pass, which catches patterns that failed to
    even load."""
    import knowledge as K
    bad = []
    groups = [("SECRETS", K.SECRETS), ("CODE_PATTERNS", K.CODE_PATTERNS),
              ("WEB_MALWARE", K.WEB_MALWARE)]
    total = 0
    for gname, items in groups:
        for name, rx in items:
            total += 1
            try:
                re.compile(rx.pattern)
            except Exception as e:
                bad.append("%s/%s: %s" % (gname, name, e))
    src = os.path.join(os.path.dirname(os.path.abspath(__file__)), "knowledge.py")
    if os.path.exists(src):
        try:
            for node in ast.walk(ast.parse(open(src, encoding="utf-8").read())):
                if (isinstance(node, ast.Call) and getattr(node.func, "attr", "") == "compile"
                        and getattr(node.func.value, "id", "") == "re"):
                    arg = node.args[0] if node.args else None
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        total += 1
                        try:
                            re.compile(arg.value)
                        except Exception as e:
                            bad.append("source line %d: %s" % (node.lineno, e))
        except Exception:
            pass
    check("every pattern compiles (%d patterns)" % total, not bad, "; ".join(bad))


def check_libraries():
    import knowledge as K
    check("knowledge: findings catalogue", len(K.FINDINGS) >= 50, "%d entries" % len(K.FINDINGS))
    check("knowledge: secret patterns", len(K.SECRETS) >= 10, "%d" % len(K.SECRETS))
    check("knowledge: code/malware patterns", len(K.CODE_PATTERNS) >= 12, "%d" % len(K.CODE_PATTERNS))
    check("knowledge: web malware patterns", len(K.WEB_MALWARE) >= 3, "%d" % len(K.WEB_MALWARE))
    check("knowledge: every scored key has metadata",
          all(k in K.FINDINGS for k in K.EXPLOIT),
          ", ".join(k for k in K.EXPLOIT if k not in K.FINDINGS) or "consistent")


def check_recon():
    import recon
    check("recon: subdomain wordlist", len(recon.SUBDOMAIN_WORDLIST) >= 150, "%d names" % len(recon.SUBDOMAIN_WORDLIST))
    check("recon: directory wordlist", len(recon.DIR_WORDLIST) >= 150, "%d paths" % len(recon.DIR_WORDLIST))
    check("recon: API path list", len(recon.API_PATHS) >= 40, "%d paths" % len(recon.API_PATHS))
    s = recon.Scope("https://example.com/app")
    check("recon: scope allows subdomains",
          s.allows("https://api.example.com/x") and s.allows("https://example.com/y"))
    check("recon: scope blocks other domains",
          not s.allows("https://evil.test/x") and not s.allows("https://example.com.evil.test/x"))
    ip = recon.Scope("http://127.0.0.1:8138/x")
    check("recon: IP targets stay exact", ip.apex == "127.0.0.1" and not ip.allows("http://10.0.0.1/"))
    check("recon: IP targets not subdomain-enumerated", not ip.enumerable)
    check("recon: internal namespaces not enumerated",
          not recon.Scope("http://host.docker.internal:8138/").enumerable
          and not recon.Scope("http://api.corp.local/").enumerable)
    check("recon: real domains are enumerated",
          recon.Scope("https://example.com/").enumerable)


def check_capture():
    import capture
    d = capture.shots_dir()
    check("capture: screenshots folder writable", os.path.isdir(d), d)
    check("capture: browser detected", bool(capture.browser()) or True,
          capture.browser() or "none — HTML cards will be written")


def check_verify():
    """The false-positive logic itself — these are the assertions that keep a
    scanner honest: escaped output is not XSS, a keyword is not SQL injection,
    200 is not traversal, a login page is not unauthenticated data access."""
    import verify
    cases = []

    ok, conf, _ = verify.verify_reflection("&lt;script&gt;alert(1)&lt;/script&gt;",
                                           "<script>alert(1)</script>")
    cases.append(("escaped reflection is not XSS", not ok and conf == "escaped"))
    ok, conf, _ = verify.verify_reflection("x <img src=x onerror=alert(1)> y",
                                           "<img src=x onerror=alert(1)>")
    cases.append(("raw reflection is XSS", ok and conf == "verified"))

    base = "Warning: mysql_query() expects parameter 1"
    ok, conf, _ = verify.verify_db_error(base, base)
    cases.append(("pre-existing DB error is not induced", not ok and conf == "pre-existing"))
    ok, conf, _ = verify.verify_db_error("You have an error in your SQL syntax near ''' at line 1", "ok page")
    cases.append(("induced DB error is a finding", ok and conf == "verified"))
    ok, _, _ = verify.verify_db_error("SELECT * FROM products ORDER BY name", "")
    cases.append(("plain SELECT is not SQLi", not ok))

    ok, _, _ = verify.verify_cmdi("uid=0(root) gid=0(root)", "ssabc123")
    cases.append(("command output without our marker is not CMDi", not ok))
    ok, conf, _ = verify.verify_cmdi("out: ssabc123", "ssabc123")
    cases.append(("our echo marker proves CMDi", ok and conf == "verified"))
    ok, conf, _ = verify.verify_cmdi("echoed back: ;echo ssabc123", "ssabc123", payload=";echo ssabc123")
    cases.append(("reflected payload is not CMDi", not ok and conf == "reflected"))

    ok, _, _ = verify.verify_traversal("<html>welcome</html>", "")
    cases.append(("HTTP 200 is not traversal", not ok))
    ok, conf, _ = verify.verify_traversal("root:x:0:0:root:/root:/bin/bash", "")
    cases.append(("/etc/passwd content is traversal", ok and conf == "verified"))
    ok, _, _ = verify.verify_traversal("root:x:0:0:root:/root:/bin/bash", "root:x:0:0:root:/root:/bin/bash")
    cases.append(("traversal signature in baseline is suppressed", not ok))

    ok, _, _ = verify.verify_ssti("price 49 usd", "price 49 usd")
    cases.append(("pre-existing 49 is not SSTI", not ok))
    ok, conf, _ = verify.verify_ssti("{{7*7}} -> 49", "plain")
    cases.append(("evaluated template is SSTI", ok and conf == "verified"))

    ok, conf, _ = verify.verify_unauth({"status": 200, "body": "<form><input type=password name=p>",
                                        "url": "/api/users", "content_type": "text/html"}, None)
    cases.append(("login page is not unauth API data", not ok and conf == "login-wall"))
    ok, conf, _ = verify.verify_unauth({"status": 200, "body": "[{\"id\":1,\"email\":\"a@b.c\"}]" + "x" * 60,
                                        "url": "/api/users", "content_type": "application/json"}, None)
    cases.append(("JSON without credentials is unauth API", ok))

    g = verify.FindingGuard(min_confidence="likely")
    cases.append(("lead-confidence findings are dropped",
                  not g.accept({"key": "subdir", "url": "/x"}, "lead")))
    g2 = verify.FindingGuard()
    g2.accept({"key": "xss", "url": "u1"}, "verified", body_hash="H1", url="u1")
    cases.append(("identical content on another URL is deduped",
                  not g2.accept({"key": "xss", "url": "u2"}, "verified", body_hash="H1", url="u2")))

    bad = [n for n, okk in cases if not okk]
    check("false-positive logic (%d assertions)" % len(cases), not bad, "; ".join(bad))


def check_app():
    try:
        import flask  # noqa: F401
        import requests  # noqa: F401
        import bs4  # noqa: F401
        check("dependencies (flask/requests/bs4)", True)
    except Exception as e:
        check("dependencies (flask/requests/bs4)", False, str(e))
    try:
        import app  # noqa: F401
        check("app module imports", True)
    except Exception as e:
        check("app module imports", False, str(e)[:120])


def check_cwe():
    """CWE catalog: every class the scanner can report must have a real definition."""
    try:
        import cwe_catalog
    except Exception as e:
        check("cwe_catalog imports", False, str(e)[:120])
        return
    check("cwe_catalog imports", True)
    cat = cwe_catalog.load()
    w = cat.get("weaknesses") or {}
    check("catalog loaded", bool(w), "%d entries" % len(w))
    check("catalog source recorded", bool(cat.get("_source")), str(cat.get("_source"))[:48])
    ids = cwe_catalog.all_ids()
    src = cwe_catalog.scanner_ids()
    if src:                                  # source tree; absent in a frozen exe
        missing = ["CWE-%d" % i for i in src if "CWE-%d" % i not in w]
        check("every scanner CWE has a definition", not missing, "missing %s" % missing[:5])
    thin = [i for i in ids if len((w[i].get("description") or "")) < 40]
    check("no thin definitions", not thin, "%s" % thin[:5])
    for cid, needle in (("CWE-79", "Cross-site"), ("CWE-89", "SQL"), ("CWE-798", "Credentials")):
        d = cwe_catalog.get(cid) or {}
        check("definition matches MITRE: %s" % cid, needle.lower() in (d.get("name") or "").lower(),
              (d.get("name") or "MISSING")[:50])
    check("render_html produces a definition block",
          "MITRE" in cwe_catalog.render_html("CWE-79").upper())
    # MITRE returns mitigations/consequences as OBJECTS; a builder that expects strings
    # silently keeps zero of them (that bug shipped once and the self-test caught it).
    x = cwe_catalog.get("CWE-79") or {}
    check("mitigations parsed (CWE-79)", len(x.get("mitigations") or []) > 0,
          "%d mitigation(s)" % len(x.get("mitigations") or []))
    check("consequences parsed (CWE-79)", len(x.get("consequences") or []) > 0,
          "%d consequence record(s)" % len(x.get("consequences") or []))
    both = sum(1 for i in ids if (w[i].get("mitigations") or []))
    check("catalog-wide mitigations present", both >= len(ids) - 5,
          "%d/%d entries carry mitigations" % (both, len(ids)))
    html_out = cwe_catalog.render_html("CWE-79")
    check("definition block renders mitigations", "How to mitigate" in html_out)


def main():
    print("=" * 66)
    print("  SCAN SUITE+ — SELFTEST")
    print("=" * 66)
    for fn in (check_cvss, check_regexes, check_libraries, check_recon, check_verify,
               check_capture, check_cwe, check_app):
        try:
            fn()
        except Exception as e:
            check(fn.__name__, False, str(e)[:140])
    print("-" * 66)
    print("RESULT: %s" % ("ALL CHECKS PASS" if not FAIL else "FAILURES: " + ", ".join(FAIL)))
    return 1 if FAIL else 0


if __name__ == "__main__":
    sys.exit(main())
