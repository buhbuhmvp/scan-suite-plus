#!/usr/bin/env python3
"""validation.py — proof of validation for a finding: an HTML code file + a screenshot.

What this adds beyond the dossier: evidence.py documents a finding. This PROVES it, and
leaves two artifacts a reviewer (or a bug-bounty triage) can check without re-running
anything:

    Screenshots/validation/
        01_xss.html      the standalone proof: POC code, the exact request, the response,
                         the vulnerable-vs-fixed contrast, and the verdict
        01_xss.png       a screenshot of that very file
        index.html       gallery of every proof

How the validation works (benign by construction):
  1. the probe is re-issued against the affected URL and the response searched for the
     marker the scanner relied on
  2. the same probe is fired at the `_fixed` sibling path when one exists, so the proof
     shows the behaviour disappearing once the code is fixed
  3. the verdict is stated plainly: VALIDATED (reproduced), FIXED (marker absent on the
     fixed path), or NOT REPRODUCED (with the reason)

Nothing is exploited, nothing is modified, and no data is exfiltrated — the payloads are
markers that only reveal whether input is handled unsafely.

    python validation.py --target http://127.0.0.1:8138 --demo
    python validation.py --findings findings.json --target http://host
"""
import argparse
import base64
import datetime
import html
import json
import os
import re
import sys
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)


# --------------------------------------------------------------------------- fetch
def get(url, timeout=9):
    """One benign GET. Returns (status, body, error)."""
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "ScanSuite+ validation"})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read().decode("utf-8", "replace"), None
    except urllib.error.HTTPError as e:
        try:
            return e.code, e.read().decode("utf-8", "replace"), None
        except Exception:
            return e.code, "", None
    except Exception as e:
        return None, "", "%s: %s" % (type(e).__name__, str(e)[:120])


def focus(body, marker, span=900):
    """Trim the response around what matters, dropping script/style noise."""
    body = re.sub(r"(?is)<style.*?</style>", "[…style removed…]", body or "")
    body = re.sub(r"(?is)<script.*?</script>", "[…script removed…]", body or "")
    i = body.find(marker) if marker else -1
    if i < 0:
        for kw in ("alert", "popups", "SELECT", "WHERE", "root:", "uid=0", "Exception"):
            j = body.find(kw)
            if j >= 0:
                i = j
                break
    if i < 0:
        return body[:span]
    s, e = max(0, i - span // 3), min(len(body), i + span)
    return ("…" if s else "") + body[s:e] + ("…" if e < len(body) else "")


def fixed_sibling(url):
    """The `_fixed` variant of a path, when the target offers one (VulnLab does)."""
    p = urllib.parse.urlparse(url)
    path = p.path.rstrip("/")
    if not path or path.endswith("_fixed"):
        return None
    q = ("?" + p.query) if p.query else ""
    return "%s://%s%s_fixed%s" % (p.scheme, p.netloc, path, q)


def verifier_for(key):
    """Which of the app's own verifiers applies to this finding class. Using verify.py's
    logic keeps the proof consistent with what the scanner claims — a verbatim-match test
    alone calls an escaped reflection "not reproduced" (right) but misses a DB error, whose
    evidence is an error signature rather than the payload itself."""
    key = str(key or "").lower()
    try:
        import verify
    except Exception:
        return None, "verify.py unavailable"
    if "xss" in key or "reflect" in key:
        return verify.verify_reflection, "reflection check (token echoed unescaped)"
    if "sql" in key or "union" in key:
        return verify.verify_db_error, "database-error signature check"
    if "cmdi" in key or "command" in key or "rce" in key:
        return verify.verify_cmdi, "command-execution marker check"
    if "ssti" in key or "template" in key:
        return verify.verify_ssti, "template-evaluation check"
    if "lfi" in key or "traversal" in key or "path" in key:
        return verify.verify_traversal, "path-traversal check"
    if "redirect" in key:
        return verify.verify_redirect, "open-redirect Location check"
    if "verbose" in key:
        return verify.verify_verbose, "verbose-error check"
    return None, "no verifier for this class"


def judge(f, body, payload):
    """(reproduced, how, detail) using the app's own verifier where one applies.

    verify.py's checks return a 3-tuple (ok, confidence, evidence). `bool()` on a
    non-empty tuple is ALWAYS True, which silently marked every finding VALIDATED —
    including one whose parameter does not exist on the page. Read element [0]."""
    key = str(f.get("key") or "").lower()
    fn, how = verifier_for(key)
    if fn is not None:
        for args in ((body, payload), (body,), (payload or "", None)):
            try:
                res = fn(*args)
            except TypeError:
                continue
            except Exception as e:
                return False, how, "verifier raised: %s" % str(e)[:80]
            if isinstance(res, tuple):
                ok = bool(res[0]) if res else False
                conf = str(res[1]) if len(res) > 1 else ""
                ev = str(res[2]) if len(res) > 2 else ""
                return ok, how, ("%s confidence: %s — %s" % (how, conf, ev)).strip(" —")
            if isinstance(res, dict):
                ok = bool(res.get("ok") or res.get("verified") or res.get("confirmed"))
                return ok, how, str(res.get("evidence") or res.get("reason") or "")[:220]
            return bool(res), how, ""
        return False, how, "verifier could not be called"
    ok = bool(payload) and payload in (body or "")
    return ok, "verbatim marker check", (
        "marker %r returned unescaped" % (payload or "")[:40] if ok
        else "marker %r is not present in the response" % (payload or "")[:40])


def marker_for(f):
    """What we look for in the response: the payload itself, else a class keyword."""
    for k in ("payload", "marker"):
        if f.get(k):
            return str(f[k])
    guide = {}
    try:
        import evidence
        guide = evidence._guide(f.get("key")) or {}
    except Exception:
        pass
    return str(guide.get("marker") or f.get("where") or "")


# --------------------------------------------------------------------------- page
CSS = """body{background:#0b0f14;color:#e6edf3;font:13px/1.55 Consolas,monospace;
margin:0;padding:20px}h1{font-size:17px;color:#00ff8c;margin:0 0 3px}
h2{font-size:13px;color:#f0a500;margin:20px 0 6px;text-transform:uppercase;
letter-spacing:.06em}.meta{color:#93a4b8;font-size:11.5px;margin-bottom:10px}
.box{border:1px solid #2a3341;border-radius:8px;padding:10px 12px;background:#121821;
margin:8px 0}pre{white-space:pre-wrap;word-break:break-all;margin:6px 0 0}
.hit{border-color:#f85149}mark{background:#7a1010;color:#fff;padding:0 2px}
.ok{border-color:#00ff8c}.tag{display:inline-block;border:1px solid #00ff8c;color:#00ff8c;
border-radius:20px;padding:1px 9px;font-size:10.5px}
.bad{display:inline-block;border:1px solid #f85149;color:#f85149;border-radius:20px;
padding:1px 9px;font-size:10.5px}table{border-collapse:collapse;width:100%}
th,td{border:1px solid #2a3341;padding:5px 8px;text-align:left;font-size:12px}
th{color:#93a4b8;font-weight:600}"""


def page_html(f, target, idx, vuln, fixed, verdict, why):
    guide = {}
    try:
        import evidence
        guide = evidence._guide(f.get("key")) or {}
    except Exception:
        pass
    try:
        import cwe_catalog
        cwe_d = cwe_catalog.get(f.get("cwe") or guide.get("cwe")) or {}
    except Exception:
        cwe_d = {}
    payload = str(f.get("payload") or "")
    url = str(f.get("url") or "")

    def esc(x):
        return html.escape(str(x if x is not None else ""))

    def resp_block(res, label, hl=None):
        if not res:
            return ""
        status, body, err = res
        if err:
            return ('<div class="box"><b>%s</b><pre>connection error: %s</pre></div>'
                    % (esc(label), esc(err)))
        snip = focus(body, hl or payload)
        if hl and hl in snip:
            snip = esc(snip).replace(esc(hl), "<mark>%s</mark>" % esc(hl))
        else:
            snip = esc(snip)
        return ('<div class="box%s"><b>%s</b> — HTTP %s, %d bytes<pre>%s</pre></div>'
                % (" hit" if (hl and hl in (body or "")) else "", esc(label),
                   esc(status), len(body or ""), snip))

    curl = "curl -s -i '%s'" % url
    badge = ('<span class="tag">VALIDATED</span>' if verdict == "VALIDATED"
             else '<span class="bad">NOT REPRODUCED</span>' if verdict == "NOT REPRODUCED"
             else '<span class="tag">FIX CONFIRMED</span>')
    rows = [("Target", target), ("Affected URL", url), ("Weakness", "%s — %s" % (
        f.get("cwe") or cwe_d.get("id") or "?", cwe_d.get("name") or "unclassified")),
        ("Severity", "%s%s" % (f.get("sev") or "?", (" / CVSS %.1f %s" % (
            float(f["cvss"]), f.get("rating") or "")) if f.get("cvss") is not None else "")),
        ("Scanner confidence", f.get("confidence") or "likely"),
        ("Validator verdict", badge + " " + esc(why))]
    return """<!doctype html><html><head>
<!-- gc-theme -->
<link rel="stylesheet" href="gc-theme.css">
<meta charset="utf-8">
<title>Validation proof #%d — %s</title><style>%s</style></head><body>
<h1>&#128737; Proof of validation — #%d %s</h1>
<div class="meta">Generated %s by Scan Suite+ &#183; authorized testing only</div>
<table>%s</table>

<h2>1 &#183; Exploit / validation code</h2>
<div class="box"><b>Payload sent (benign marker)</b><pre>%s</pre></div>
<div class="box"><b>Reproduce with curl</b><pre>%s</pre></div>
%s

<h2>2 &#183; Response evidence</h2>
%s
%s

<h2>3 &#183; Verdict</h2>
<div class="box%s">%s
<div class="meta">%s</div></div>

<h2>4 &#183; How to re-validate</h2>
<div class="box"><pre>python validation.py --target %s --findings findings.json
# or, by hand:
%s</pre></div>

<div class="meta">Payloads are benign markers: they reveal whether input is handled unsafely.
No exploitation, no modification, no data extraction was performed.</div>
</body></html>""" % (
        idx, esc(f.get("title") or f.get("key")), CSS, idx, esc(f.get("title") or ""),
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "".join("<tr><th>%s</th><td>%s</td></tr>" % (esc(k), v if k == "Validator verdict"
                                                     else esc(v)) for k, v in rows),
        esc(payload) or "(no parameter payload — header/behaviour finding)",
        esc(curl),
        ('<div class="box"><b>Manual step</b> %s</div>'
         % esc(guide.get("repro") or "send the request above and observe the response")),
        resp_block(vuln, "Response from the affected endpoint", hl=payload),
        resp_block(fixed, "Response from the _fixed endpoint (same probe)", hl=payload)
        if fixed else '<div class="meta">no _fixed endpoint offered by this target.</div>',
        " ok" if verdict == "VALIDATED" else " hit",
        badge, esc(why), esc(target), esc(curl))


# --------------------------------------------------------------------------- driver
def prove(target, findings, max_items=12, shots=None, emit=print):
    """Write one HTML proof + one PNG screenshot per finding. Returns artifact list."""
    try:
        import capture
        d = shots or capture.shots_dir()
    except Exception:
        d = shots or os.path.join(HERE, "Screenshots")
    out_dir = os.path.join(d, "validation")
    os.makedirs(out_dir, exist_ok=True)
    # a gallery must show one scan, not a pile of runs
    for name in os.listdir(out_dir):
        if re.match(r"^\d+_.*\.(html|png)$", name) or name == "index.html":
            try:
                os.remove(os.path.join(out_dir, name))
            except Exception:
                pass

    artifacts = []
    for i, f in enumerate(list(findings or [])[:max_items], 1):
        key = re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "finding").lower())
        url = str(f.get("url") or target)
        marker = marker_for(f)
        vuln = get(url)
        reproduced, how, detail = judge(f, vuln[1], marker)
        fx = fixed_sibling(url)
        fixed_res = get(fx) if fx else None
        fixed_clean = bool(fx) and not judge(f, fixed_res[1], marker)[0]

        if reproduced and fixed_clean:
            verdict = "FIX CONFIRMED"
            why = ("%s; the %s sibling path does not reproduce it — the probe works and "
                   "the fix holds (%s)" % (detail, fx, how))
        elif reproduced:
            verdict = "VALIDATED"
            why = ("%s (%s)%s" % (detail, how,
                                  " — note: the _fixed path still reproduces it too"
                                  if fx and not fixed_clean else ""))
        else:
            verdict = "NOT REPRODUCED"
            why = ("%s (%s, HTTP %s) — treat as a scanner candidate, not a confirmed issue"
                   % (detail, how, vuln[0]))

        doc = page_html(f, target, i, vuln, fixed_res, verdict, why)
        hp = os.path.join(out_dir, "%02d_%s.html" % (i, key))
        with open(hp, "w", encoding="utf-8") as fh:
            fh.write(doc)
        png = os.path.join(out_dir, "%02d_%s.png" % (i, key))
        shot = None
        try:
            if capture.browser():
                shot, _tmp = capture._render(doc, png, "_vcard_%02d.html" % i)
        except Exception:
            shot = None
        artifacts.append({"html": hp, "png": shot, "verdict": verdict, "slug": url,
                          "key": key})
        if emit:
            emit("  validation #%d %-10s %s" % (i, verdict, hp))
    write_gallery(out_dir, target)
    return artifacts


def write_gallery(out_dir, target):
    items = sorted(x for x in os.listdir(out_dir) if x.endswith(".png") or x.endswith(".html"))
    cards = []
    for name in items:
        if not name.endswith(".png"):
            continue
        p = os.path.join(out_dir, name)
        try:
            uri = "data:image/png;base64," + base64.b64encode(open(p, "rb").read()).decode()
        except Exception:
            uri = ""
        stem = os.path.splitext(name)[0]
        cards.append('<figure class="card"><img alt="%s" src="%s"><figcaption>%s '
                     '&nbsp;<a href="%s.html">open the proof</a></figcaption></figure>'
                     % (html.escape(stem), uri, html.escape(stem), html.escape(stem)))
    doc = """<!doctype html><html><head><meta charset="utf-8"><title>Scan Suite+ —
validation proofs</title><style>%s
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(340px,1fr));gap:14px}
.card{margin:0;background:#121821;border:1px solid #2a3341;border-radius:10px;padding:9px}
.card img{width:100%%;border-radius:6px;display:block}
figcaption{color:#93a4b8;font-size:11.5px;margin-top:7px}a{color:#00ff8c}</style>
</head><body><h1>Proof of validation — %d finding(s)</h1>
<div class="meta">Target <b>%s</b> &#183; generated %s &#183; one HTML proof + one screenshot
per finding</div><div class="grid">%s</div></body></html>""" % (
        CSS, len(cards), html.escape(str(target)),
        datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "".join(cards))
    with open(os.path.join(out_dir, "index.html"), "w", encoding="utf-8") as fh:
        fh.write(doc)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="http://127.0.0.1:8138")
    ap.add_argument("--findings", default=None)
    ap.add_argument("--demo", action="store_true")
    a = ap.parse_args()
    if a.findings:
        d = json.load(open(a.findings, encoding="utf-8"))
        fs = d.get("findings", d) if isinstance(d, dict) else d
    else:
        fs = [{"key": "xss", "sev": "HIGH", "title": "Reflected input (possible XSS)",
               "url": "http://127.0.0.1:8138/xss?q=ss9137%3C%22%3E%27", "where": "param q",
               "payload": "ss9137<\">'", "confidence": "verified", "cvss": 6.1,
               "rating": "MEDIUM", "cwe": "CWE-79",
               "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
               "evidence": "marker returned unescaped"},
              {"key": "sqli_error", "sev": "CRITICAL", "title": "Database error surfaced",
               "url": "http://127.0.0.1:8138/sqli_union?id=1%27", "where": "param id",
               "payload": "1'", "confidence": "verified", "cwe": "CWE-89"}]
    arts = prove(a.target, fs)
    print("\n%d proof(s) written" % len(arts))
    for x in arts:
        print("  %-10s html=%s png=%s" % (x["verdict"], os.path.basename(x["html"]),
                                          os.path.basename(x["png"]) if x["png"] else "none"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
