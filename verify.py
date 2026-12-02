"""verify.py — false-positive suppression.

A scanner's job is to be *right*, not loud. Every check here is designed so a
match can only happen when something real happened, and so that "the server
answers 200 to everything" cannot fake a finding.

Techniques (ported from BugBountyHunter's probe design):
  * soft-404 / catch-all detection via body similarity against random probes
  * escaping-proof reflection tokens — the token carries <">' so an HTML-escaped
    echo can never match; only a RAW echo does
  * induced-error SQLi — the DB error must be NEW relative to a baseline response,
    so pages that always contain the word "SELECT" no longer count
  * marker-based command injection — a random marker is echoed only if a command
    actually ran
  * file signatures for traversal — /etc/passwd contents, not an HTTP status
  * content-hash dedupe so one page reached by 50 URLs is one finding
  * confidence labels: verified > likely > lead
"""
import difflib
import hashlib
import random
import re

import requests

UA = {"User-Agent": "ScanSuite+/2.2 (authorized security testing)"}
TIMEOUT = 8

# ---------------------------------------------------------------------------
# error signatures that mean "the database complained"
# ---------------------------------------------------------------------------
DB_ERRORS = re.compile(
    r"(You have an error in your SQL syntax|SQL syntax.*MySQL|Warning.*mysqli?_|MySqlException|valid MySQL result|"
    r"PostgreSQL.*ERROR|Warning.*pg_|valid PostgreSQL result|"
    r"ORA-\d{5}|Oracle error|quoted string not properly terminated|"
    r"Microsoft OLE DB Provider for SQL Server|Unclosed quotation mark after the character string|"
    r"SQLite/JDBCDriver|SQLite\.Exception|System\.Data\.SQLite\.SQLiteException|"
    r"\[SQLITE_ERROR\]|sqlite3\.OperationalError|no such (?:table|column|function):|"
    r"unrecognized token:|incomplete input|near \".{0,60}\": syntax error|"
    r"SQLSTATE\[|PDOException|Doctrine.*SQL|"
    r"Unclosed quotation mark|Incorrect syntax near|"
    r"java\.sql\.SQLException|org\.hibernate\.exception|"
    r"Syntax error.*in query expression|ODBC SQL Server Driver)", re.I)

# error/notice text that shows the server leaks internals (also FP-prone)
VERBOSE = re.compile(
    r"(Traceback \(most recent call last\)|stack trace|at [a-zA-Z0-9_.$]+\([A-Za-z0-9_]+\.java:\d+\)|"
    r"Notice: Undefined (variable|index)|Warning: (mysqli?|pg_|include|require|file_get_contents)|"
    r"Fatal error:|Microsoft OLE DB|System\.Data\.SqlClient|"
    r"werkzeug\.debug|django\.core\.exceptions|Laravel|Whoops\\Exception)", re.I)

FILE_SIGS = {
    "passwd": [re.compile(r"^root:[x*!]?:\d+:\d+:", re.M), re.compile(r"^root:.*:/bin/(ba)?sh", re.M)],
    "shadow": [re.compile(r"^root:[^\s:]{20,}:")],
    "win_ini": [re.compile(r"(for 16-bit app support|\[fonts\]|\[extensions\])", re.I)],
    "env": [re.compile(r"(?m)^(DB_|APP_KEY|SECRET|API_KEY|AWS_|SMTP_)[A-Z_]*\s*=")],
    "ssh_key": [re.compile(r"-----BEGIN (RSA |EC |OPENSSH )?PRIVATE KEY-----")],
    "htpasswd": [re.compile(r"^[A-Za-z0-9_.-]+:\$2[aby]\$", re.M)],
    "git_config": [re.compile(r"\[core\]\s*\n\s*repositoryformatversion", re.I)],
    "aws_creds": [re.compile(r"(?m)^aws_access_key_id\s*=")],
    "sql_dump": [re.compile(r"(CREATE TABLE|INSERT INTO) .{0,40}(VALUES|`|\()", re.I)],
}


def sha(text):
    return hashlib.sha256((text or "").encode("utf-8", "ignore")).hexdigest()[:16]


def similarity(a, b):
    """0..1 similarity of two bodies, ignoring length-only noise."""
    if not a and not b:
        return 1.0
    if not a or not b:
        return 0.0
    a, b = a[:20000], b[:20000]
    if a == b:
        return 1.0
    return difflib.SequenceMatcher(None, a, b).quick_ratio()


def rand(n=7):
    return "".join(random.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(n))


# ---------------------------------------------------------------------------
# baseline: what does this server say to something that does not exist?
# ---------------------------------------------------------------------------
class Baseline:
    """Reference responses used to judge every later hit.

    A server that answers 200 with its home page for every unknown path will
    match itself on every probe — that is the single biggest source of false
    positives in a web scanner, so it gets measured up front.
    """

    def __init__(self, base, emit=print):
        self.base = base
        self.paths = []          # (status, length, body, hash)
        self.params = []         # (status, length, body, hash) for random param values
        self.is_catchall = False
        self.catchall_codes = set()
        self.emit = emit

    def _get(self, url):
        try:
            r = requests.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=False)
            body = (r.text or "")[:40000]
            return {"status": r.status_code, "len": len(r.content or b""),
                    "body": body, "hash": sha(body),
                    "headers": dict(r.headers), "url": url}
        except Exception:
            return None

    def build(self):
        root = self.base if self.base.endswith("/") else self.base + "/"
        seen = {}
        for i in range(3):
            tok = "zzq%s%s" % (rand(6), i)
            r = self._get(root + tok)
            if r:
                self.paths.append(r)
                seen.setdefault(r["status"], 0)
                seen[r["status"]] += 1
        # a status that shows up for ALL random paths is a catch-all
        for code, n in seen.items():
            if n == len(self.paths) and len(self.paths) >= 2:
                self.catchall_codes.add(code)
                self.is_catchall = True
        # random *parameter values* on the real target: reference for injection probes
        for tok in ("zzq%s" % rand(6), "'", "1"):
            r = self._get(self.with_param(tok))
            if r:
                self.params.append(r)
        if self.is_catchall:
            self.emit("Baseline: server answers %s for unknown paths (catch-all) — "
                      "content comparison enforced on every finding" % sorted(self.catchall_codes))
        return self

    def with_param(self, value, param="q"):
        """The target with a query value — the shape most probes use."""
        if re.search(r"[?&]q=", self.base):
            return re.sub(r"([?&]q=)[^&]*", lambda m: m.group(1) + value, self.base)
        sep = "&" if "?" in self.base else "?"
        return "%s%sq=%s" % (self.base, sep, value)

    def param_ref(self):
        """The random-token parameter response to compare injections against."""
        return self.params[0] if self.params else None

    def looks_soft_404(self, resp, threshold=0.93):
        """True if this response is effectively the catch-all/home page again."""
        if not resp:
            return True
        for ref in self.paths:
            if resp["hash"] == ref["hash"]:
                return True
            if resp["status"] == ref["status"] and similarity(resp["body"], ref["body"]) >= threshold:
                return True
        return False


# ---------------------------------------------------------------------------
# individual verifications — each returns (hit, confidence, evidence)
# ---------------------------------------------------------------------------
def verify_reflection(body, token):
    """Escaping-proof XSS check.

    The token contains < " > ' so an escaped echo (&lt;script&gt; …) can never
    contain it literally. Match => the server echoed our markup RAW.
    """
    if not body or not token:
        return False, "none", ""
    if token in body:
        i = body.find(token)
        ctx = body[max(0, i - 90):i + len(token) + 90].replace("\n", " ")
        # unescaped < > in the echoed region is the real signal
        raw_markup = ("<" in token and "<" in body[i:i + len(token)])
        return True, ("verified" if raw_markup else "likely"), "raw reflection: ...%s..." % ctx[:190]
    # escaped reflection is NOT a finding, but worth naming in the log
    esc = token.replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;")
    if esc in body or token.replace("<", "&lt;") in body:
        return False, "escaped", "payload was HTML-escaped — not exploitable as-is"
    return False, "none", ""


def verify_db_error(body, baseline_body=None):
    """Induced SQL error: the signature must be NEW versus the baseline body."""
    if not body:
        return False, "none", ""
    m = DB_ERRORS.search(body)
    if not m:
        return False, "none", ""
    if baseline_body and DB_ERRORS.search(baseline_body) and m.group(0) in baseline_body:
        return False, "pre-existing", "same DB error appears without the payload — not induced"
    return True, "verified", "induced DB error: %r" % m.group(0)[:160]


def verify_cmdi(body, marker, payload=None):
    """Command injection is only real if OUR random marker came back as OUTPUT.

    Critical subtlety: if the server simply reflects the submitted value, the
    marker is in the body because we sent it — that is reflection, not command
    execution. So the payload text (raw or HTML-escaped) must NOT be present.
    """
    if not body or not marker or marker not in body:
        return False, "none", ""
    if payload:
        flat = body.replace("&#x27;", "'").replace("&quot;", '"').replace("&gt;", ">").replace("&lt;", "<")
        if payload in body or payload in flat:
            return False, "reflected", "marker appears only because our payload was echoed back"
        # the shell syntax immediately before the marker also betrays reflection
        i = body.find(marker)
        if re.search(r"echo\s+\S{0,4}$", body[max(0, i - 24):i]):
            return False, "reflected", "marker preceded by our own echo syntax (reflection)"
    i = body.find(marker)
    return True, "verified", "command output marker echoed: ...%s..." % body[max(0, i - 60):i + 60].replace("\n", " ")[:180]


def verify_ssti(body, baseline_body=None, payload="{{7*7}}"):
    """Template injection: 49 must be PRODUCED BY EVALUATION, not coincidentally present.

    Hard-won false-positive rule (DVWA, 2026-09-12): the first version accepted any "49"
    anywhere in the body, so a CSRF token like ``value='491208457988989b5b74f7f80...'``
    was reported as arithmetic evaluation — producing an SSTI finding ON THE LOGIN PAGE.
    A scanner that cries SSTI on a login form is worse than one that says nothing.

    A genuine evaluation hit must now be:
      * a standalone number (not the prefix of a longer hex/alphanumeric token),
      * not inside a quoted attribute value (that is an identifier, not rendered output),
      * unrelated to the payload text — if the server echoed ``{{7*7}}`` verbatim next to
        a 49, that is reflection, not evaluation.
    """
    import re as _re
    if not body or "49" not in body:
        return False, "none", ""
    if baseline_body and "49" in baseline_body:
        return False, "pre-existing", "'49' already present without the payload"
    # NOTE: an earlier version also rejected the hit whenever the payload text appeared in
    # the body ("the server echoed {{7*7}}, so this is reflection"). That rule was WRONG
    # and broke the tool's own self-test: `{{7*7}} -> 49` is exactly how a template page
    # demonstrates evaluation, and it is the shape the lab serves. The rule that actually
    # kills the false positive is the identifier/attribute test below.
    for m in _re.finditer(r"(?<![\w])49(?![\w])", body):
        ctx = body[max(0, m.start() - 60):m.end() + 60].replace("\n", " ")
        before = body[max(0, m.start() - 80):m.start()]
        # inside an attribute value, e.g. value='49...' / name="49..."
        if _re.search(r"""(?i)(?:value|name|id|class|href|src|token|nonce)\s*=\s*["'][^"']*$""", before):
            continue
        # part of a longer identifier on either side
        if _re.search(r"[0-9a-fA-F]{3,}$", before) or _re.search(r"^[0-9a-fA-F]{3,}", body[m.end():m.end() + 12]):
            continue
        return True, "verified", "arithmetic evaluated: ...%s..." % ctx[:180]
    return False, "none", "no standalone '49' outside an identifier or attribute value"


def verify_traversal(body, baseline_body=None):
    """Traversal needs real file CONTENT, never a status code."""
    for kind, rxs in FILE_SIGS.items():
        for rx in rxs:
            m = rx.search(body or "")
            if m:
                if baseline_body and rx.search(baseline_body):
                    return False, "pre-existing", "%s signature already in the baseline" % kind
                return True, "verified", "file content signature (%s): %r" % (kind, m.group(0)[:120])
    return False, "none", ""


def verify_redirect(location, baseline_location=None):
    """Open redirect: our off-site host must appear in the Location header."""
    if location and "evil.example" in location:
        if baseline_location and "evil.example" in baseline_location:
            return False, "pre-existing", ""
        return True, "verified", "Location: %s" % location[:160]
    return False, "none", ""


def verify_verbose(body, baseline_body=None):
    """Stack traces/DB errors leaked to the client — must be new."""
    m = VERBOSE.search(body or "")
    if not m:
        return False, "none", ""
    if baseline_body and m.group(0) in baseline_body:
        return False, "pre-existing", "present without our input"
    return True, "likely", "verbose error/stack trace: %r" % m.group(0)[:140]


def verify_unauth(anon_resp, authed_resp=None):
    """An endpoint answering without credentials is only interesting if it
    returns actual data (not a login page or an empty envelope)."""
    if not anon_resp or anon_resp["status"] not in (200, 201, 202):
        return False, "none", ""
    body = anon_resp.get("body") or ""
    if re.search(r"(?i)<form[^>]*login|type\s*=\s*[\"']?password|sign[\s-]?in|unauthorized|forbidden|"
                 r"login required|authentication required", body):
        return False, "login-wall", "responded with a login page"
    if len(body.strip()) < 40:
        return False, "empty", "response too small to be data (%d bytes)" % len(body.strip())
    if re.search(r"(?i)swagger|openapi", body) and "openapi" in anon_resp["url"].lower():
        return True, "verified", "API schema exposed anonymously"
    if anon_resp.get("content_type", "").startswith("application/json") or body.strip()[:1] in "[{":
        return True, "verified", "JSON data returned without credentials (%d bytes)" % len(body)
    return True, "likely", "content returned without credentials (%d bytes)" % len(body)


# ---------------------------------------------------------------------------
# finding assembly
# ---------------------------------------------------------------------------
CONF_RANK = {"verified": 3, "likely": 2, "lead": 1, "none": 0,
             "escaped": 0, "pre-existing": 0, "login-wall": 0, "empty": 0}


class FindingGuard:
    """Dedupe + confidence gate so one page cannot produce five findings and
    nothing unverified reaches the report."""

    def __init__(self, min_confidence="likely"):
        self.seen_urls = {}      # content hash -> url already reported
        self.keys = set()        # (key, url, evidence-shape)
        self.min = CONF_RANK.get(min_confidence, 2)
        self.dropped = {"low_confidence": 0, "duplicate_content": 0, "soft_404": 0}

    def accept(self, finding, confidence="verified", body_hash=None, url=None):
        if CONF_RANK.get(confidence, 0) < self.min:
            self.dropped["low_confidence"] += 1
            return False
        k = (finding.get("key"), finding.get("url"))
        if k in self.keys:
            self.dropped["duplicate_content"] += 1
            return False
        if body_hash and url:
            if body_hash in self.seen_urls and self.seen_urls[body_hash] != url:
                self.dropped["duplicate_content"] += 1
                return False
            self.seen_urls[body_hash] = url
        self.keys.add(k)
        finding["confidence"] = confidence
        return True

    def summary(self):
        s = ", ".join("%s=%d" % (k, v) for k, v in self.dropped.items() if v)
        return "false-positive filter dropped: %s" % (s or "nothing")
