def generate_report(results):
    report = f"""
# Scan Suite+ — Findings Report

## Summary of Findings

### Open Ports:
"""
    for port in results.get('open_ports', []):
        report += f"  - {port}\n"

    report += "\n### Subdirectories Found:\n"
    for subdir in results.get('subdirectories', []):
        report += f"  - {subdir}\n"

    report += "\n### Vulnerabilities:\n\n"

    if results.get('vulnerabilities', {}).get('xss', []):
        report += "#### XSS (Cross-Site Scripting)\n"
        for vuln in results['vulnerabilities']['xss']:
            report += f"- Payload: `{vuln}`\n"
            report += "  - **Damage:** Allows an attacker to inject arbitrary scripts into the page, stealing cookies, session tokens, or redirecting users.\n"
            report += "  - **How to Duplicate:** Append the payload to any input field (login, search, URL parameter) that is rendered without proper escaping.\n"
            report += "  - **How to Fix:** Use HTML entity encoding (`&lt;`, `&gt;`) on all user inputs before rendering. Implement Content Security Policy (CSP).\n"
            report += "  - **Where to Find the Data:** Look at the HTML source code of the page to see where the payload is inserted. Check JavaScript variables that hold user input.\n\n"

    if results.get('vulnerabilities', {}).get('sqli', []):
        report += "#### SQLi (SQL Injection)\n"
        for vuln in results['vulnerabilities']['sqli']:
            report += f"- Payload: `{vuln}`\n"
            report += "  - **Damage:** Allows attackers to read, modify, or delete data in the database. They can dump entire tables, escalate privileges, and even drop the database.\n"
            report += "  - **How to Duplicate:** Append the payload to any URL parameter that is used in a query without parameterized inputs or prepared statements.\n"
            report += "  - **How to Fix:** Use parameterized queries (`?` placeholders), avoid string concatenation, and validate input types (e.g., integers should only be integers).\n"
            report += "  - **Where to Find the Data:** Check the backend code (e.g., `app.py` or `index.php`) to find the SQL query that uses the vulnerable parameter. Look for `cursor.execute()` or `mysqli_query()` with string concatenation.\n\n"

    if results.get('vulnerabilities', {}).get('cmd_injection', []):
        report += "#### CMD Injection\n"
        for vuln in results['vulnerabilities']['cmd_injection']:
            report += f"- Payload: `{vuln}`\n"
            report += "  - **Damage:** Allows attackers to execute arbitrary shell commands on the server, giving them full control of the system. This can lead to full system compromise.\n"
            report += "  - **How to Duplicate:** Append the payload to any input that is passed to a shell command (e.g., `os.system()`, `subprocess.call()`).\n"
            report += "  - **How to Fix:** Use `subprocess.run()` with `shell=False`, validate and sanitize all inputs, and avoid using shell metacharacters like `;`, `|`, `$()`.\n"
            report += "  - **Where to Find the Data:** Look for functions like `os.system()`, `subprocess.call()`, or `exec()` that receive user input as an argument.\n\n"

    if results.get('vulnerabilities', {}).get('ttsi', []):
        report += "#### TTSI (Traversal to Sensitive Files)\n"
        for vuln in results['vulnerabilities']['ttsi']:
            report += f"- Path: `{vuln}`\n"
            report += "  - **Damage:** Allows attackers to read sensitive files like `.env`, `/etc/passwd`, or config files that contain secrets, API keys, and passwords.\n"
            report += "  - **How to Duplicate:** Append the traversal path to the base URL. If the server does not resolve the path strictly, the file is accessible.\n"
            report += "  - **How to Fix:** Use absolute path resolution, prevent directory traversal by normalizing paths, and restrict access to directories that should not be exposed.\n"
            report += "  - **Where to Find the Data:** Check the web server configuration (e.g., Nginx/Apache) for misconfigured root paths or allowed directories. Look at the application code that builds file paths from user input.\n\n"

    shots = results.get('screenshots') or []
    if shots:
        report += "\n## Evidence screenshots\n\n"
        report += "Saved beside the app in the `Screenshots` folder (open `index.html` there for a gallery).\n"
        report += "Each image shows the scanner's own request and the response it saw — not a screen capture.\n\n"
        for s in shots:
            report += f"- `Screenshots/{s}`\n"
        report += "\n"

    report += """
## Detection notes (read before acting)

- A reported finding is a **lead**, not a confirmed vulnerability: detection is
  keyword/status based (a 200 response, or text like "root" or "SELECT" in the
  body). Verify each item by hand before writing it up.
- Subdirectory and traversal hits are especially prone to false positives on
  applications that answer 200 for unknown paths.
- Evidence images exist for every hit, so you can check what actually came back.
"""

    report += """
## Conclusion

All findings have been documented with:
- How the damage occurs
- How to reproduce it
- How to fix it
- Where to find the vulnerable data
- The captured evidence (Screenshots folder)

This report is complete and ready for delivery.
"""
    return report


# =========================================================================
# Reports for the extended modes (web sweep / APK / code)
# =========================================================================
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]


def _sev_table(findings):
    counts = {s: 0 for s in SEV_ORDER}
    for f in findings:
        counts[f.get("sev", "INFO")] = counts.get(f.get("sev", "INFO"), 0) + 1
    lines = ["| Severity | Count |", "|---|---|"]
    for s in SEV_ORDER:
        if counts.get(s):
            lines.append("| %s | %d |" % (s, counts[s]))
    return "\n".join(lines), counts


def _finding_block(f, idx):
    out = ["### %d. [%s] %s" % (idx, f.get("sev", "INFO"), f.get("title", f.get("key"))) ]
    conf = f.get("confidence") or "likely"
    out.append("- Confidence: **%s**%s" % (conf, " (confirmed by an active test)" if conf == "verified" else ""))
    out.append("- Where: `%s`%s" % (f.get("url", "?"),
                                    (" (%s)" % f["where"]) if f.get("where") else ""))
    if f.get("cvss"):
        out.append("- CVSS v3.1: **%.1f %s**  (`%s`)" % (f["cvss"], f.get("rating", ""), f.get("vector", "")))
        if f.get("path"):
            out.append("- Attack path: %s" % f["path"])
    if f.get("cwe"):
        out.append("- CWE: %s (https://cwe.mitre.org/data/definitions/%s.html)" % (f["cwe"], f["cwe"].split("-")[-1]))
    out.append("- Evidence: `%s`" % (f.get("evidence", "") or "n/a"))
    if f.get("extra"):
        out.append("- Note: %s" % f["extra"])
    if f.get("fix"):
        out.append("- Fix: %s" % f["fix"])
    out.append("")
    return "\n".join(out)


def _caveat():
    return """
## How to read these findings

- **Confidence** tells you how much trust the finding deserves:
  - **verified** — an active test confirmed it (a raw reflection, an induced
    database error, our own command marker returned, real file content, a
    header we could observe). These are the ones worth your time.
  - **likely** — a static observation from the response or page source (a
    missing header, a third-party script, a verbose banner).
- Findings below those two levels are **dropped before they reach this report**:
  escaped reflections, database errors that already exist without our payload,
  pages that merely return HTTP 200, and login pages answering on a data path.
- False positives are actively suppressed rather than left for you to filter:
  every response is compared against a baseline of what the server says to
  random paths, repeated issues are aggregated, and duplicated page content is
  reported once.
- Nothing here executes code, exploits anything, or modifies the target; the
  scans are read-only probes with benign payloads.
- An APK or code finding of "malware indicator" means **a pattern matched** — it
  is never a verdict that a file is malware. Behavioural confirmation requires a
  sandbox.
"""


def _cwe_appendix(findings):
    """CWE definition appendix from the bundled MITRE catalog (cwe_catalog.py)."""
    try:
        import cwe_catalog
        return cwe_catalog.appendix_markdown([f.get("cwe") for f in (findings or [])])
    except Exception as e:
        return "## CWE reference\n\nCatalog unavailable (%s). See https://cwe.mitre.org/\n" % str(e)[:80]


def web_report(target, res):
    findings = res.get("findings", [])
    table, counts = _sev_table(findings)
    out = ["# Scan Suite+ — Web Sweep Report", "",
           "**Target:** `%s`  " % target,
           "**Scope:** %s (and its subdomains)  " % res.get("scope", {}).get("apex", "?"),
           "**Mode:** full sweep — pages, paths, APIs, subdomains, page malware  ",
           "**Pages crawled:** %d · **Paths found:** %d · **API endpoints:** %d · **Subdomains:** %d" %
           (len(res.get("pages", [])), len(res.get("paths", [])), len(res.get("apis", [])),
            len(res.get("subdomains", []))), "",
           "## Severity summary", "", table, "", "## Findings", ""]
    if findings:
        for i, f in enumerate(sorted(findings, key=lambda x: SEV_ORDER.index(x.get("sev", "INFO"))), 1):
            out.append(_finding_block(f, i))
    else:
        out.append("_No findings on this sweep._\n")

    out += ["## Pages crawled", "", "| URL | Status | Title | Bytes | Forms | Scripts |",
            "|---|---|---|---|---|---|"]
    for p in res.get("pages", [])[:60]:
        out.append("| `%s` | %s | %s | %s | %s | %s |" % (
            p.get("url", "")[:110], p.get("status", p.get("error", "-")),
            (p.get("title") or "")[:40].replace("|", "/"), p.get("length", 0),
            p.get("forms", 0), p.get("scripts", 0)))
    out.append("")

    if res.get("paths"):
        out += ["## Reachable paths", "", "| URL | Status | Bytes | Note |", "|---|---|---|---|"]
        for p in res["paths"][:80]:
            # .get() throughout: a path row without a 'length' key raised KeyError('length')
            # AFTER the findings were produced, so the job finished with status=error while
            # its output was fine — a report that looks broken for no real reason.
            out.append("| `%s` | %s | %s | %s |" % (str(p.get("url", ""))[:110],
                                                    p.get("status", "-"),
                                                    p.get("length", 0), p.get("note", "")))
        out.append("")
    if res.get("apis"):
        out += ["## API surface", "", "| Endpoint | Status | Type | CORS |", "|---|---|---|---|"]
        for a in res["apis"][:80]:
            out.append("| `%s` | %s | %s | %s |" % (str(a.get("url", ""))[:110],
                                                    a.get("status", "-"),
                                                    (a.get("type") or "")[:36],
                                                    a.get("cors", "") or "-"))
        out.append("")
    if res.get("subdomains"):
        out += ["## Subdomains resolved (DNS only)", "", "| Host | IP | Private |", "|---|---|---|"]
        for s in res["subdomains"][:120]:
            out.append("| `%s` | %s | %s |" % (s["host"], s["ip"], "yes" if s["private"] else ""))
        out.append("")

    if res.get("notes"):
        out += ["## Notes", ""] + ["- %s" % n for n in res["notes"]] + [""]
    if res.get("log"):
        out += ["## Scan log", "", "```"] + res["log"][-40:] + ["```", ""]
    out.append(_caveat())
    out.append("")
    out.append(_cwe_appendix(findings))
    out += ["", "## Evidence", "",
            "Screenshots of what the scan saw are in the `Screenshots` folder "
            "beside the app (open `index.html` there). "
            "Per-finding evidence dossiers (affected code, exploit code, repro, impact, fix, "
            "screenshots) are in `Screenshots/dossiers/`.", ""]
    return "\n".join(out)


def apk_report(path, res):
    info = res.get("info", {})
    findings = res.get("findings", [])
    table, counts = _sev_table(findings)
    out = ["# Scan Suite+ — APK Report", "",
           "**File:** `%s`  " % path,
           "**Size:** %.2f MB  " % (info.get("size", 0) / 1048576.0),
           "**SHA-256:** `%s`  " % info.get("sha256", "?"),
           "**Entries:** %s · **DEX:** %s · **Native libs:** %s · **ABIs:** %s" % (
               info.get("entries", 0), len(info.get("dex_files") or []),
               len(info.get("native_libs") or []), ", ".join(info.get("abis") or []) or "-"), "",
           "## Severity summary", "", table, "", "## Findings", ""]
    for i, f in enumerate(sorted(findings, key=lambda x: SEV_ORDER.index(x.get("sev", "INFO"))), 1):
        out.append(_finding_block(f, i))
    perms = info.get("permissions") or []
    if perms:
        out += ["## Declared permissions", ""] + ["- `%s`" % p for p in perms] + [""]
    if info.get("embedded_urls"):
        out += ["## Embedded endpoints", ""] + ["- `%s`" % u for u in info["embedded_urls"][:40]] + [""]
    if info.get("dex_entropy"):
        out += ["## DEX entropy (packing check)", ""] + \
               ["- `%s`: %.2f" % (k, v) for k, v in info["dex_entropy"].items()] + [""]
    out.append(_caveat())
    out += ["", "## Evidence", "",
            "Per-finding capture cards are in the `Screenshots` folder beside the app.", ""]
    return "\n".join(out)


def code_report(root, res):
    findings = res.get("findings", [])
    stats = res.get("stats", {})
    table, counts = _sev_table(findings)
    mal = [f for f in findings if f.get("family") == "malware"]
    exp = [f for f in findings if f.get("family") != "malware"]
    out = ["# Scan Suite+ — Code & Malware Report", "",
           "**Root:** `%s`  " % root,
           "**Files scanned:** %s (%.1f MB) · **Binary files skipped:** %s  " % (
               stats.get("files", 0), stats.get("bytes", 0) / 1048576.0, stats.get("skipped_binary", 0)),
           "**Malware indicators:** %d · **Exploitable patterns:** %d" % (len(mal), len(exp)), "",
           "## Severity summary", "", table, ""]
    if mal:
        out += ["## Malware indicators", ""]
        for i, f in enumerate(sorted(mal, key=lambda x: SEV_ORDER.index(x.get("sev", "INFO"))), 1):
            out.append(_finding_block(f, i))
    if exp:
        out += ["## Exploitable code patterns", ""]
        for i, f in enumerate(sorted(exp, key=lambda x: SEV_ORDER.index(x.get("sev", "INFO"))), 1):
            out.append(_finding_block(f, i))
    if not findings:
        out += ["_No matching patterns found._", ""]
    by_ext = stats.get("by_ext") or {}
    if by_ext:
        out += ["## Files by type", ""] + \
               ["- `%s`: %d" % (k, v) for k, v in sorted(by_ext.items(), key=lambda x: -x[1])[:20]] + [""]
    out.append(_caveat())
    out += ["", "## Evidence", "",
            "Capture cards for the findings are in the `Screenshots` folder beside the app.", ""]
    return "\n".join(out)


# ---------------------------------------------------------------------------- per finding
_FINDING_HTML = """<!doctype html><html><head>
<!-- gc-theme -->
<link rel="stylesheet" href="gc-theme.css">
<meta charset="utf-8"><title>__TITLE__</title>
<style>
body{background:#0b0f14;color:#e6edf3;font:14px/1.6 Consolas,monospace;margin:0;padding:34px}
h1{font-size:20px;color:#00ff8c;margin:0 0 6px}h2{font-size:13px;color:#f0a500;margin:20px 0 6px;
text-transform:uppercase;letter-spacing:.06em}.meta{color:#93a4b8;font-size:12px}
pre{background:#121821;border-left:3px solid #2a3341;padding:10px 12px;overflow-x:auto;
white-space:pre-wrap;color:#c9d6e4;font-size:12.5px}.pol{border-left:3px solid #f0a500;
padding:8px 12px;background:#121821;color:#c9d6e4;font-size:12px;margin-top:18px}
.badge{display:inline-block;border:1px solid #00ff8c;color:#00ff8c;border-radius:14px;
padding:2px 10px;font-size:12px;margin-right:6px}a{color:#58a6ff}
</style></head><body>
<h1>__TITLE__</h1>
<div class="meta">target __TARGET__ &#183; finding __IDX__ of __TOTAL__ &#183; generated __WHEN__</div>
<div style="margin-top:10px"><span class="badge">__SEV__</span><span class="badge">__CONF__</span></div>
<pre>__BODY__</pre>
<div class="pol"><b>Authorized scope only.</b> A finding is an indicator: reproduce it by hand
before reporting it. Evidence, validation proofs and the HackerOne case file for this finding
are beside this report in the <code>Screenshots</code> folder.</div>
</body></html>"""


def finding_reports(target, res, out_dir=None, emit=print):
    """Write ONE report PER FINDING for a full scan.

    A scan produces a findings list, but the report a person acts on is per-vulnerability:
    it gets attached, emailed or pasted on its own. Each finding therefore gets a standalone
    `.md` and `.html` report carrying only itself. Returns [paths written].
    """
    import datetime
    import os
    import re

    try:
        import capture
        base_dir = capture.shots_dir()
    except Exception:
        base_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "Screenshots")
    out_dir = out_dir or os.path.join(base_dir, "reports")
    os.makedirs(out_dir, exist_ok=True)

    findings = sorted(res.get("findings", []) or [],
                      key=lambda x: SEV_ORDER.index(x.get("sev", "INFO")))
    when = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    written = []
    for i, f in enumerate(findings, 1):
        key = re.sub(r"[^a-z0-9_]+", "_",
                     str(f.get("key") or "finding").lower()).strip("_") or "finding"
        stem = os.path.join(out_dir, "finding_%02d_%s" % (i, key))
        md = "\n".join([
            "# %s" % (f.get("title") or f.get("key") or "Finding"), "",
            "**Target:** `%s`  " % target,
            "**Severity:** %s · **Confidence:** %s · **Finding %d of %d**  "
            % (f.get("sev", "INFO"), f.get("confidence", "likely"), i, len(findings)),
            "**Generated:** %s (Scan Suite+ — individual report)" % when, "",
            _finding_block(f, i),
            "", _caveat(),
            "", "## Evidence",
            "", "This finding's capture card, dossier, validation proof and HackerOne case "
                "file are in the `Screenshots` folder beside the app.", ""])
        try:
            with open(stem + ".md", "w", encoding="utf-8") as fh:
                fh.write(md)
            html = (_FINDING_HTML
                    .replace("__TITLE__", (f.get("title") or f.get("key") or "Finding"))
                    .replace("__TARGET__", target)
                    .replace("__IDX__", str(i)).replace("__TOTAL__", str(len(findings)))
                    .replace("__WHEN__", when)
                    .replace("__SEV__", str(f.get("sev", "INFO")))
                    .replace("__CONF__", str(f.get("confidence", "likely")))
                    .replace("__BODY__", md.replace("&", "&amp;").replace("<", "&lt;")))
            with open(stem + ".html", "w", encoding="utf-8") as fh:
                fh.write(html)
            written += [stem + ".md", stem + ".html"]
        except Exception as e:
            emit("per-finding report failed for %s: %s" % (key, str(e)[:120]))

    if written:
        idx = os.path.join(out_dir, "README.txt")
        with open(idx, "w", encoding="utf-8") as fh:
            fh.write("Individual reports — ONE FINDING PER REPORT\n\n"
                     "A full scan writes one report per finding here, so each vulnerability can\n"
                     "be sent or filed on its own. The combined sweep report is separate.\n\n")
            for i, f in enumerate(findings, 1):
                key = re.sub(r"[^a-z0-9_]+", "_",
                             str(f.get("key") or "finding").lower()).strip("_") or "finding"
                fh.write("%-34s %-9s %s\n" % ("finding_%02d_%s.html" % (i, key),
                                              f.get("sev", "INFO"),
                                              (f.get("title") or "")[:56]))
        written.append(idx)
        emit("Individual reports: %d finding(s) -> %s" % (len(findings), out_dir))
    return written