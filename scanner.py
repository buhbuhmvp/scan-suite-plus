"""scanner.py — legacy probe engine (kept for the v1 /api/start endpoint).

Every check here is now verification-based rather than keyword-based, because the
old rules produced exactly the false positives a scanner must not produce:
"the word SELECT appears on the page" is not SQL injection, and "HTTP 200" is
not path traversal. See verify.py for the techniques.

Findings carry a `confidence` field: verified > likely. Anything weaker is
dropped before it reaches the report.
"""
import logging
import socket
from urllib.parse import urlencode, urlparse, urlunparse, parse_qsl

import requests
from bs4 import BeautifulSoup

from logging_config import log_during
import capture
import verify


def _probe_urls(target, names=("q", "id", "search", "name", "page", "file", "cmd", "url", "path")):
    """Candidate (url, param) pairs: the target's own params first, then common ones."""
    pairs = []
    u = urlparse(target)
    own = [k for k in parse_qsl(u.query) if k[0]]
    for k, _ in own:
        pairs.append((target, k))
    base = urlunparse((u.scheme, u.netloc, u.path, "", "", ""))
    for n in names:
        if not any(n == p for _, p in pairs):
            pairs.append((base, n))
    return pairs


def _set_param(url, name, value):
    u = urlparse(url)
    q = dict(parse_qsl(u.query))
    q[name] = value
    return urlunparse((u.scheme, u.netloc, u.path, u.params, urlencode(q), u.fragment))


def _get(url):
    r = requests.get(url, headers=verify.UA, timeout=verify.TIMEOUT, allow_redirects=False)
    body = (r.text or "")[:40000]
    return {"status": r.status_code, "len": len(r.content or b""), "body": body,
            "hash": verify.sha(body), "url": url,
            "content_type": (r.headers.get("Content-Type") or ""),
            "location": r.headers.get("Location") or ""}


def run_scans(target, tasks):
    """tasks: subset of subdirs, xss, sqli, cmd_injection, ttsi."""
    results = {
        'open_ports': [],
        'subdirectories': [],
        'vulnerabilities': {'xss': [], 'sqli': [], 'cmd_injection': [], 'ttsi': []},
        'evidence': [],
        'findings': [],
        'screenshots': [],
        'screenshot_mode': '',
        'suppressed': {},
        'notes': [],
    }
    guard = verify.FindingGuard(min_confidence="likely")
    base = verify.Baseline(target, emit=lambda s: None).build()
    if base.is_catchall:
        results['notes'].append("Server answers %s for unknown paths (catch-all) — "
                               "content similarity enforced on every result."
                               % sorted(base.catchall_codes))
    ref = base.param_ref()
    ref_body = ref["body"] if ref else None

    # ---- port check ----
    try:
        host = urlparse(target).hostname
        if host:
            for p in [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 3306, 3389, 5432, 8080, 8443]:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s.settimeout(0.6)
                try:
                    if s.connect_ex((host, p)) == 0:
                        results['open_ports'].append(p)
                finally:
                    s.close()
            log_during("Port check done: %s" % (results['open_ports'] or 'none open'))
    except Exception as e:
        logging.error("Port check failed: %s", e)

    # ---- subdirectories (similarity-verified, no soft-404 counts) ----
    if 'subdirs' in tasks:
        import recon
        found, notes = recon.dirs(target, recon.Scope(target), emit=lambda s: None, baseline=base)
        for f in found:
            results['subdirectories'].append(urlparse(f["url"]).path)
            results['evidence'].append({
                'type': 'subdirectory', 'payload': urlparse(f["url"]).path, 'url': f["url"],
                'status': f["status"], 'body': f["body"], 'snippet': f["body"][:1200], 'hit': True})
            if f["status"] in (401, 403, 500, 503):
                fnd = {'key': 'subdir', 'sev': 'INFO', 'title': 'Protected or erroring path reachable',
                       'url': f["url"], 'evidence': "HTTP %s (%s bytes)" % (f["status"], f["len"]),
                       'where': 'path discovery', 'cwe': 'CWE-200',
                       'fix': 'Confirm the path is meant to be exposed and is properly protected.'}
                if guard.accept(fnd, "likely", body_hash=f.get("hash"), url=f["url"]):
                    results['findings'].append(fnd)
        results['notes'] += notes

    # ---- XSS: escaping-proof reflection token ----
    if 'xss' in tasks:
        token = "ss%s<\"'>" % verify.rand(6)
        for url, pname in _probe_urls(target):
            u = _set_param(url, pname, token)
            try:
                resp = _get(u)
            except Exception:
                continue
            ok, conf, ev = verify.verify_reflection(resp["body"], token)
            if ok:
                results['vulnerabilities']['xss'].append("%s=%s" % (pname, token))
                results['evidence'].append({'type': 'xss', 'payload': token, 'url': u,
                                            'status': resp["status"], 'body': resp["body"],
                                            'snippet': resp["body"][:1200], 'hit': True})
                fnd = {'key': 'xss', 'sev': 'HIGH', 'title': 'Reflected input (possible XSS)',
                       'url': u, 'evidence': ev, 'where': 'param %s' % pname,
                       'cwe': 'CWE-79', 'fix': 'Context-encode output; add a Content-Security-Policy.'}
                if guard.accept(fnd, conf, body_hash=resp["hash"], url=u):
                    results['findings'].append(fnd)
                break
            elif conf in ("escaped", "none"):
                results['suppressed'][conf] = results['suppressed'].get(conf, 0) + 1

    # ---- SQLi: a lone quote must INDUCE a database error ----
    if 'sqli' in tasks:
        for url, pname in _probe_urls(target):
            u = _set_param(url, pname, "'")
            try:
                resp = _get(u)
            except Exception:
                continue
            ok, conf, ev = verify.verify_db_error(resp["body"], ref_body)
            if ok:
                results['vulnerabilities']['sqli'].append("'")
                results['evidence'].append({'type': 'sqli', 'payload': "'", 'url': u,
                                            'status': resp["status"], 'body': resp["body"],
                                            'snippet': resp["body"][:1200], 'hit': True})
                fnd = {'key': 'sqli', 'sev': 'CRITICAL', 'title': 'SQL error induced by a single quote',
                       'url': u, 'evidence': ev, 'where': 'param %s' % pname,
                       'cwe': 'CWE-89', 'fix': 'Use parameterized queries.'}
                if guard.accept(fnd, conf, body_hash=resp["hash"], url=u):
                    results['findings'].append(fnd)
                break
            elif conf == "pre-existing":
                results['suppressed']["pre-existing_db_error"] = \
                    results['suppressed'].get("pre-existing_db_error", 0) + 1

    # ---- command injection: only OUR echo marker proves execution ----
    if 'cmd_injection' in tasks:
        marker = "sscmd%s" % verify.rand(8)
        for url, pname in _probe_urls(target):
            for val in (";echo %s" % marker, "| echo %s" % marker, "$(echo %s)" % marker):
                u = _set_param(url, pname, val)
                try:
                    resp = _get(u)
                except Exception:
                    continue
                ok, conf, ev = verify.verify_cmdi(resp["body"], marker, payload=val)
                if ok:
                    results['vulnerabilities']['cmd_injection'].append(val)
                    results['evidence'].append({'type': 'cmd_injection', 'payload': val, 'url': u,
                                                'status': resp["status"], 'body': resp["body"],
                                                'snippet': resp["body"][:1200], 'hit': True})
                    fnd = {'key': 'cmd_injection', 'sev': 'CRITICAL',
                           'title': 'Command execution (echo marker returned)',
                           'url': u, 'evidence': ev, 'where': 'param %s' % pname,
                           'cwe': 'CWE-78', 'fix': 'Never pass input to a shell; use argument lists.'}
                    if guard.accept(fnd, conf, body_hash=resp["hash"], url=u):
                        results['findings'].append(fnd)
                    break

    # ---- traversal: real file CONTENT required ----
    if 'ttsi' in tasks:
        for url, pname in _probe_urls(target):
            for val in ("../../../../../../etc/passwd", "..\\..\\..\\..\\windows\\win.ini",
                        "../../../../.env"):
                u = _set_param(url, pname, val)
                try:
                    resp = _get(u)
                except Exception:
                    continue
                ok, conf, ev = verify.verify_traversal(resp["body"], ref_body)
                if ok:
                    results['vulnerabilities']['ttsi'].append(val)
                    results['evidence'].append({'type': 'ttsi', 'payload': val, 'url': u,
                                                'status': resp["status"], 'body': resp["body"],
                                                'snippet': resp["body"][:1200], 'hit': True})
                    fnd = {'key': 'ttsi', 'sev': 'HIGH',
                           'title': 'Sensitive file content returned (traversal)',
                           'url': u, 'evidence': ev, 'where': 'param %s' % pname,
                           'cwe': 'CWE-22', 'fix': 'Normalize and allowlist filesystem paths.'}
                    if guard.accept(fnd, conf, body_hash=resp["hash"], url=u):
                        results['findings'].append(fnd)
                    break

    # ---- verbose errors ----
    for url, pname in _probe_urls(target)[:4]:
        u = _set_param(url, pname, "'" + verify.rand(4))
        try:
            resp = _get(u)
        except Exception:
            continue
        ok, conf, ev = verify.verify_verbose(resp["body"], ref_body)
        if ok:
            fnd = {'key': 'web_verbose', 'sev': 'MEDIUM', 'title': 'Stack trace / DB error leaked',
                   'url': u, 'evidence': ev, 'where': 'param %s' % pname, 'cwe': 'CWE-209',
                   'fix': 'Return generic errors; log details server-side.'}
            if guard.accept(fnd, conf, body_hash=resp["hash"], url=u):
                results['findings'].append(fnd)

    results['notes'].append(guard.summary())

    # ---- evidence screenshots (what the scan saw) ----
    hits = len(results['findings'])
    if hits:
        shots, mode = capture.capture_findings(target, results['evidence'] or [
            {'type': f.get('key'), 'payload': f.get('where', ''), 'url': f.get('url', ''),
             'status': f.get('sev', ''), 'snippet': "%s\n%s" % (f.get('title', ''), f.get('evidence', '')),
             'hit': True} for f in results['findings']], max_shots=10)
        results['screenshots'] = shots
        results['screenshot_mode'] = mode
        log_during("Evidence: %d shot(s) as %s" % (len(shots), mode))
    else:
        log_during("No verified findings — nothing to capture")

    return results
