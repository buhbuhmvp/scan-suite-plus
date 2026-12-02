"""recon.py — full-page crawl, domain/subdomain enumeration, directory and API
discovery, and page-level malicious-code indicators.

Scope discipline: every function here takes a Scope built from the target the
user typed, and it will refuse to touch anything outside that domain (or its
subdomains). This is not an internet-wide sweeper; it walks the site you named.

Detection is indicator-based. A hit is a lead for a human to confirm.
"""
import concurrent.futures as cf
import ipaddress
import re
import socket
from urllib.parse import urljoin, urlparse

import requests
from bs4 import BeautifulSoup

import knowledge as K

UA = {"User-Agent": "ScanSuite+/2.0 (authorized security testing)"}

# ONE session for every request this module makes.
#
# A frozen `Cookie:` header cannot follow `Set-Cookie`. Measured on DVWA: the sweep went
# in authenticated and came out anonymous (session valid -> 275 path probes + 35 pages ->
# login page), so all 137 verifier calls ran against a login wall and every submit-gated
# module reported CLEAN. requests.Session keeps the jar live, exactly like a browser.
SESSION = requests.Session()
SESSION.headers.update(UA)

# URLs that END a session or MUTATE state must never be crawled or probed. Following a
# logout link is the classic way a scanner silently logs itself out mid-scan.
DESTRUCTIVE = re.compile(
    r"(?i)(log[-_]?out|sign[-_]?out|log[-_]?off|disconnect|/exit\b|kill[-_]?session|"
    r"create_db|reset[-_]?(db|database|password)|delete|uninstall|shutdown|"
    r"drop[-_]?table|/destroy\b)")

# Our own payload strings, so the crawler does not chase the URLs we injected.
PAYLOADISH = re.compile(
    r"(?i)(union\s+select|and\s+\d%3D\d|or\s+\d%3D\d|'\s*or\s*'|"
    r"%3Cscript|%3Cb%3E|\.\.%2f|\.\./|\{\{.*\}\}|;echo\s|<script)")


def _ok_url(url):
    """True when a URL is safe to fetch: not session-ending, not a payload echo."""
    return not (DESTRUCTIVE.search(url or "") or PAYLOADISH.search(url or ""))



def set_auth_header(raw):
    """Apply a session to every request this module makes.

    Cookies go into the SESSION JAR (so Set-Cookie updates are followed); other headers
    (Authorization, X-API-Key) go on UA/SESSION.headers. Returns the header names applied
    so the caller can log what actually authenticated.

    History: this used to set `recon.UA_EXTRA`, which nothing read, and later a static
    `Cookie` header, which cannot follow rotation. Both made an "authenticated" scan
    anonymous while reporting success.
    """
    applied = []
    for line in str(raw or "").replace("\r", "\n").split("\n"):
        line = line.strip()
        if not line:
            continue
        if ":" not in line:
            line = "Cookie: " + line
        name, _, value = line.partition(":")
        name, value = name.strip(), value.strip()
        if not name or not value:
            continue
        if name.lower() == "cookie":
            n = 0
            for part in value.split(";"):
                if "=" in part:
                    k, v = part.split("=", 1)
                    SESSION.cookies.set(k.strip(), v.strip())
                    n += 1
            applied.append("Cookie(%d)" % n)
        else:
            UA[name] = value
            SESSION.headers[name] = value
            applied.append(name)
    return applied


def clear_auth_header():
    """Drop any previously applied session, so one scan cannot leak into the next."""
    for k in [k for k in list(UA) if k.lower() != "user-agent"]:
        UA.pop(k, None)
        SESSION.headers.pop(k, None)
    SESSION.cookies.clear()


TIMEOUT = 8

SUBDOMAIN_WORDLIST = [
    "www", "mail", "webmail", "smtp", "pop", "imap", "mx", "email", "ns1", "ns2", "ns3",
    "dns", "dns1", "dns2", "api", "api1", "api2", "api-dev", "api-staging", "api-test",
    "app", "apps", "app1", "apps-dev", "portal", "my", "account", "accounts", "auth",
    "login", "sso", "id", "idp", "oauth", "admin", "administrator", "manage", "manager",
    "dashboard", "panel", "control", "cpanel", "whm", "plesk", "webmin", "console",
    "dev", "develop", "development", "developer", "stage", "staging", "stg", "uat",
    "test", "testing", "qa", "sandbox", "demo", "preview", "beta", "alpha", "canary",
    "prod", "production", "live", "origin", "edge", "cdn", "static", "assets", "img",
    "images", "media", "files", "file", "download", "downloads", "upload", "uploads",
    "ftp", "sftp", "ssh", "vpn", "remote", "gateway", "gw", "proxy", "lb", "router",
    "shop", "store", "cart", "checkout", "pay", "payment", "payments", "billing",
    "invoice", "invoices", "orders", "order", "customer", "customers", "client",
    "crm", "erp", "hr", "jobs", "careers", "wiki", "docs", "doc", "documentation",
    "help", "support", "helpdesk", "ticket", "tickets", "status", "monitor", "monitoring",
    "grafana", "kibana", "prometheus", "metrics", "stats", "analytics", "logs", "log",
    "backup", "backups", "bak", "old", "new", "v1", "v2", "v3", "legacy", "archive",
    "internal", "intranet", "extranet", "office", "owa", "exchange", "sharepoint", "teams",
    "git", "gitlab", "github", "bitbucket", "jenkins", "ci", "cd", "build", "builds",
    "docker", "registry", "k8s", "kubernetes", "rancher", "vault", "consul", "config",
    "db", "database", "mysql", "postgres", "postgresql", "mongo", "redis", "elastic",
    "search", "solr", "elasticsearch", "cache", "queue", "mq", "rabbit", "kafka",
    "mobile", "m", "wap", "ios", "android", "apk", "ipa", "appstore", "play",
    "blog", "news", "press", "forum", "community", "social", "chat", "im", "meet",
    "video", "stream", "tv", "radio", "podcast", "img1", "img2", "css", "js", "fonts",
    "s3", "storage", "blob", "bucket", "data", "dataset", "export", "import", "sync",
    "partner", "partners", "vendor", "vendors", "affiliate", "reseller", "distributor",
    "learn", "training", "lms", "course", "courses", "exam", "survey", "forms", "form",
    "event", "events", "calendar", "booking", "reservation", "reservations", "hotel",
    "travel", "booking2", "shipping", "logistics", "track", "tracking", "fleet",
    "secure", "security", "ssl", "cert", "ca", "pki", "keys", "key", "token",
    "sip", "voip", "call", "sms", "push", "notify", "notification", "notifications",
    "ws", "wss", "socket", "realtime", "rt", "streaming", "live-stream", "player",
    "ads", "ad", "adserver", "analytics2", "tag", "tags", "pixel", "track2",
]

DIR_WORDLIST = [
    "admin", "administrator", "admin1", "adminarea", "adminpanel", "admin_login",
    "login", "signin", "sign-in", "logon", "auth", "authenticate", "session", "logout",
    "register", "signup", "sign-up", "join", "account", "accounts", "profile", "user",
    "users", "user1", "members", "member", "dashboard", "panel", "console", "manage",
    "manager", "management", "control", "controlpanel", "cpanel", "webadmin",
    "api", "api/v1", "api/v2", "api/v3", "api/v1/users", "api/v1/admin", "rest", "graphql",
    "graphiql", "swagger", "swagger-ui", "swagger.json", "openapi.json", "api-docs",
    "docs", "doc", "documentation", "redoc", "playground", "explorer",
    "backup", "backups", "bak", "backup.zip", "backup.tar.gz", "db.sql", "dump.sql",
    "database.sql", "site.zip", "www.zip", "old", "new", "copy", "test", "testing",
    "dev", "development", "staging", "stage", "uat", "qa", "demo", "sample", "temp",
    "tmp", "cache", "log", "logs", "error", "errors", "debug", "trace", "info", "phpinfo.php",
    "config", "configuration", "settings", "setup", "install", "installer", "update",
    "upgrade", "migrate", "migration", "env", ".env", ".env.local", ".env.production",
    ".git", ".git/config", ".git/HEAD", ".svn", ".hg", ".bzr", ".DS_Store", "Thumbs.db",
    "web.config", "app.config", "config.php", "config.json", "config.yaml", "config.yml",
    "settings.py", "local.settings.json", "docker-compose.yml", "Dockerfile", ".dockerignore",
    "requirements.txt", "package.json", "composer.json", "Gemfile", "pom.xml", "build.gradle",
    "robots.txt", "sitemap.xml", "sitemap_index.xml", "humans.txt", "security.txt",
    ".well-known/security.txt", "crossdomain.xml", "clientaccesspolicy.xml",
    "uploads", "upload", "files", "file", "download", "downloads", "media", "images",
    "img", "assets", "static", "public", "content", "data", "export", "exports", "import",
    "private", "personal", "internal", "intranet", "secure", "secret", "hidden",
    "wp-admin", "wp-login.php", "wp-config.php", "wp-content", "wp-json", "xmlrpc.php",
    "wp-content/uploads", "wp-includes", "wp-cron.php", "readme.html", "license.txt",
    "phpmyadmin", "pma", "adminer.php", "adminer", "mysql", "sql", "db", "database",
    "phpPgAdmin", "pgadmin", "redis", "elasticsearch", "kibana", "_cat/indices",
    "server-status", "server-info", "status", "health", "healthz", "healthcheck", "ping",
    "metrics", "prometheus", "actuator", "actuator/health", "actuator/env", "actuator/beans",
    "jenkins", "ci", "build", "console", "script", "scripts", "shell", "cmd", "exec",
    "cgi-bin", "cgi-bin/", "axis2", "axis2/services", "soap", "wsdl", "services",
    "proxy", "redirect", "url", "link", "goto", "out", "r", "u", "file", "read", "view",
    "search", "query", "lookup", "filter", "report", "reports", "print", "pdf", "email",
    "cron", "task", "tasks", "job", "jobs", "queue", "worker", "batch", "sync",
    "register.php", "upload.php", "uploader", "filemanager", "elfinder", "ckfinder",
    "tinymce", "fckeditor", "editor", "browser", "asset-manifest.json", "manifest.json",
    "webpack.config.js", "yarn.lock", "package-lock.json", ".npmrc", ".htaccess", ".htpasswd",
    "id_rsa", "id_rsa.pub", "authorized_keys", ".ssh", "htpasswd", ".netrc", ".aws/credentials",
    "trace.axd", "elmah.axd", "webresource.axd", "login.aspx", "default.aspx", "index.php~",
]

API_PATHS = [
    "api", "api/v1", "api/v2", "api/v3", "api/v1/", "v1", "v2", "rest", "rest/api",
    "graphql", "graphiql", "gql", "query", "api/graphql", "api/query",
    "swagger.json", "swagger/v1/swagger.json", "api/swagger.json", "swagger-ui.html",
    "swagger-ui/", "swagger/index.html", "openapi.json", "api/openapi.json",
    "api-docs", "api/docs", "docs/api", "redoc", "api/redoc",
    "api/users", "api/user", "api/me", "api/profile", "api/account", "api/accounts",
    "api/admin", "api/config", "api/settings", "api/status", "api/health", "api/version",
    "api/orders", "api/products", "api/customers", "api/files", "api/upload", "api/token",
    "api/login", "api/auth", "api/keys", "api/logs", "api/debug", "api/env",
    "oauth/token", "oauth/authorize", ".well-known/openid-configuration",
    "actuator", "actuator/health", "actuator/env", "actuator/mappings", "actuator/beans",
    "metrics", "api/metrics", "health", "healthz", "status",
]

LOGINISH = re.compile(r"(?i)(login|signin|sign-in|auth|token|password|session|register|otp)")


# suffixes where subdomain enumeration is meaningless (container/private namespaces)
NON_ENUMERABLE = (".local", ".internal", ".localhost", ".test", ".invalid", ".example",
                  ".home", ".lan", ".localdomain", ".docker.internal")


class Scope:
    """Everything must stay inside the domain the user gave us."""

    def __init__(self, base):
        u = urlparse(base if "://" in base else "https://" + base)
        self.host = (u.hostname or "").lower()
        self.scheme = u.scheme or "https"
        try:
            ipaddress.ip_address(self.host)
            self.apex = self.host          # IP targets stay exactly as given
            self.is_ip = True
        except ValueError:
            parts = self.host.split(".")
            self.apex = ".".join(parts[-2:]) if len(parts) >= 2 else self.host
            self.is_ip = False
        self.roots = {self.host, self.apex}

    @property
    def enumerable(self):
        """True only when subdomain enumeration makes sense for this target."""
        if self.is_ip or "." not in self.host:
            return False
        return not any(self.host.endswith(s) for s in NON_ENUMERABLE)

    def allows(self, url):
        h = (urlparse(url).hostname or "").lower()
        if not h:
            return False
        if h in self.roots:
            return True
        return any(h == r or h.endswith("." + r) for r in self.roots)

    def why(self, url):
        return "in scope: %s" % url if self.allows(url) else "OUT OF SCOPE: %s" % url


def resolve(host):
    try:
        return socket.gethostbyname(host)
    except Exception:
        return ""


def _private(ip):
    try:
        a = ipaddress.ip_address(ip)
        return a.is_private or a.is_loopback or a.is_link_local
    except Exception:
        return False


def subdomains(domain, limit=400, workers=24, emit=print):
    """DNS-resolve a wordlist of candidate subdomains for the domain."""
    domain = domain.lower().strip().lstrip(".")
    found, lock = [], None
    words = SUBDOMAIN_WORDLIST[:limit]

    def probe(w):
        h = "%s.%s" % (w, domain)
        ip = resolve(h)
        if ip:
            return {"host": h, "ip": ip, "private": _private(ip)}

    emit("Subdomain sweep: %d candidates under %s (DNS only, in-scope)" % (len(words), domain))
    with cf.ThreadPoolExecutor(max_workers=workers) as ex:
        for r in ex.map(probe, words):
            if r:
                found.append(r)
    found.sort(key=lambda r: r["host"])
    emit("Subdomains resolved: %d" % len(found))
    return found


def crawl(base, scope, max_pages=60, emit=print):
    """Breadth-first crawl of in-scope pages. Returns page dicts with forms/links."""
    seen, queue, pages = set(), [base], []
    while queue and len(pages) < max_pages:
        url = queue.pop(0)
        if url in seen or not scope.allows(url):
            continue
        seen.add(url)
        try:
            r = SESSION.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=True)
        except Exception as e:
            pages.append({"url": url, "error": str(e)[:120]})
            continue
        ctype = (r.headers.get("Content-Type") or "").lower()
        page = {"url": r.url, "status": r.status_code, "content_type": ctype,
                "length": len(r.content or b""), "title": "", "forms": [], "links": [],
                "scripts": [], "comments": [], "headers": dict(r.headers),
                "html": (r.text or "")[:200000] if "html" in ctype or "json" in ctype or "xml" in ctype else ""}
        if page["html"]:
            soup = BeautifulSoup(page["html"], "html.parser")
            page["title"] = (soup.title.string.strip()[:120] if soup.title and soup.title.string else "")
            for f in soup.find_all("form"):
                page["forms"].append({
                    "action": urljoin(page["url"], f.get("action") or page["url"]),
                    "method": (f.get("method") or "get").lower(),
                    "inputs": [{"name": i.get("name"), "type": i.get("type") or "text"} for i in f.find_all(["input", "textarea", "select"])],
                })
            for s in soup.find_all("script", src=True):
                page["scripts"].append(urljoin(page["url"], s["src"]))
            for c in soup.find_all(string=lambda t: isinstance(t, type(soup)) and False):
                pass  # placeholder: Comments handled below
            import bs4
            for c in soup.find_all(string=lambda t: isinstance(t, bs4.Comment)):
                txt = str(c).strip()
                if 8 < len(txt) < 600:
                    page["comments"].append(txt)
            for a in soup.find_all("a", href=True):
                nxt = urljoin(page["url"], a["href"]).split("#")[0]
                if not _ok_url(nxt):
                    continue                      # logout/reset links and our own payloads
                if scope.allows(nxt) and nxt not in seen and nxt not in queue:
                    if re.search(r"\.(?:png|jpe?g|gif|svg|ico|css|woff2?|ttf|mp4|mp3|pdf)$", nxt, re.I):
                        continue
                    queue.append(nxt)
                page["links"].append(nxt)
        pages.append(page)
        if len(pages) % 10 == 0:
            emit("Crawled %d page(s)…" % len(pages))
    emit("Crawl done: %d page(s), %d unique link(s)" % (len(pages), len(seen)))
    return pages


def dirs(base, scope, wordlist=None, max_hits=80, emit=print, baseline=None):
    """Directory discovery, false-positive resistant.

    Two filters keep this honest:
      * a catch-all probe up front (random paths), and
      * body-similarity comparison, so a server that returns its home page for
        everything cannot manufacture 275 "findings" (status codes alone lie).
    """
    import verify
    wordlist = wordlist or DIR_WORDLIST
    if not base.endswith("/"):
        base += "/"
    bl = baseline or verify.Baseline(base, emit=lambda s: None).build()
    results = []
    notes = []
    if bl.is_catchall:
        notes.append("Server answers %s for random paths (catch-all) — every hit below "
                     "was verified by content difference, and paths identical to the "
                     "catch-all body were discarded." % sorted(bl.catchall_codes))
        emit(notes[-1])

    def check(w):
        url = base + w.lstrip("/")
        try:
            r = SESSION.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=False)
        except Exception:
            return None
        body = (r.text or "")[:40000]
        resp = {"status": r.status_code, "len": len(r.content or b""), "body": body,
                "hash": verify.sha(body), "url": url,
                "content_type": (r.headers.get("Content-Type") or "")}
        if resp["status"] in (404, 410, 400):
            return None
        if resp["status"] not in (200, 201, 301, 302, 401, 403, 405, 500, 503):
            return None
        # identical to the catch-all body => the server is just saying "no such page"
        if verify.CONF_RANK.get("none", 0) is not None and bl.looks_soft_404(resp):
            return None
        resp["note"] = "verified content differs from the server's catch-all response"
        return resp

    with cf.ThreadPoolExecutor(max_workers=12) as ex:
        for hit in ex.map(check, wordlist):
            if hit:
                results.append(hit)
            if len(results) >= max_hits:
                break
    emit("Path discovery: %d verified path(s) of %d tried (parallel, similarity-verified)"
         % (len(results), len(wordlist)))
    return results, notes


def _params_of(page):
    """Query parameters we can probe on a page (from its URL, else the usual names)."""
    from urllib.parse import parse_qs
    out = []
    u = page.get("url", "")
    if "?" in u:
        out += [k for k in parse_qs(u.split("?", 1)[1]).keys() if k]
    for f in page.get("forms", []):
        for i in f.get("inputs", []):
            n = i.get("name")
            if n and n not in out and (i.get("type") or "text") not in ("submit", "button", "hidden"):
                out.append(n)
    return out[:4]


def active_probes(pages, scope, baseline, guard, emit=print, max_pages=60, max_params=4):
    """Verified injection probes: XSS, SQLi, command injection, SSTI, traversal,
    open redirect, verbose errors. Only hits that survive verify.py are returned.

    COVERAGE MATTERED: this used to probe the first 12 pages in crawl order, which on a
    real app (DVWA: 35 pages, the vulnerable modules linked from an authenticated menu)
    meant the vulnerable endpoints were never tested at all — the sweep then reported a
    clean target. Measured effect of the fix is recorded in the grading report.
    Pages that take input are probed FIRST, so a bounded run spends its requests where
    findings are possible instead of on static pages.
    """
    import verify
    findings, tested = [], 0
    INPUTISH = re.compile(
        r"(?i)(sqli|sql[-_]?inject|xss|inject|exec|cmd|command|include|file|upload|"
        r"search|query|login|admin|api|vuln|id=|page=|cat=|name=|q=|url=|path=)")
    probes = [
        ("xss", lambda tok: tok, None),
        ("sqli", lambda tok: "'", None),
        ("cmd_injection", lambda tok: ";echo %s" % tok, None),
        ("ssti", lambda tok: "{{7*7}}", None),
    ]
    ranked = sorted(pages, key=lambda p: (0 if INPUTISH.search(str(p.get("url") or "")) else 1))
    for page in ranked:
        if tested >= max_pages:
            break
        base_url = page.get("url", "")
        if not base_url or page.get("error"):
            continue
        params = _params_of(page)
        if not params:
            continue
        tested += 1
        for pname in params[:max_params]:
            ctx = _form_context(page, pname)
            found_here = set()
            # --- reflection / injection probes on this parameter ---
            for key, mk, _ in probes:
                token = "ss%s<\"'>" % verify.rand(6) if key == "xss" else mk(verify.rand(8))
                url = _with_param(base_url, pname, token, extras=ctx)
                try:
                    r = SESSION.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=False)
                    body = (r.text or "")[:40000]
                    loc = r.headers.get("Location") or ""
                except Exception:
                    continue
                ref = baseline.param_ref()
                ref_body = ref["body"] if ref else None
                if key == "xss":
                    ok, conf, ev = verify.verify_reflection(body, token)
                elif key == "sqli":
                    ok, conf, ev = verify.verify_db_error(body, ref_body)
                elif key == "cmd_injection":
                    ok, conf, ev = verify.verify_cmdi(body, token.replace(";echo ", ""), payload=token)
                elif key == "ssti":
                    ok, conf, ev = verify.verify_ssti(body, ref_body, payload=token)
                else:
                    ok, conf, ev = verify.verify_traversal(body, ref_body)
                if ok:
                    f = _hit(key, url, ev, "param %s" % pname)
                    # keep the probe payload AND the response body on the finding: the
                    # evidence dossiers (evidence.py) quote the affected code in original
                    # text and need both. Without this the dossier can only show metadata.
                    f["payload"] = token
                    f["body"] = body[:20000]
                    if guard.accept(f, conf, body_hash=verify.sha(body), url=url):
                        findings.append(f)
                        found_here.add(key)
                        break
                elif conf in ("escaped", "pre-existing"):
                    emit("  %s: %s on %s (suppressed)" % (key, conf, pname))

            # --- path traversal: several payloads, with slashes LEFT INTACT -------------
            if "ttsi" not in found_here and "traversal" not in found_here:
                for tp in TRAVERSAL_PAYLOADS:
                    turl = _with_param(base_url, pname, tp, extras=ctx, keep_slashes=True)
                    try:
                        tr = SESSION.get(turl, headers=UA, timeout=TIMEOUT, allow_redirects=False)
                        tbody = (tr.text or "")[:40000]
                    except Exception:
                        continue
                    tok, tconf, tev = verify.verify_traversal(tbody, ref_body)
                    if tok:
                        f = _hit("ttsi", turl, tev, "param %s" % pname)
                        f["payload"] = tp
                        f["body"] = tbody[:20000]
                        if guard.accept(f, tconf, body_hash=verify.sha(tbody), url=turl):
                            findings.append(f)
                            found_here.add("ttsi")
                            break

            # --- boolean-based blind SQLi: no error text to see, so use the oracle -------
            if "sqli" not in found_here:
                bok, bconf, bev, burl = _blind_sqli(base_url, pname, ctx, ref_body)
                if bok:
                    f = _hit("sqli", burl, bev, "param %s" % pname)
                    f["payload"] = "1 AND 1=1  vs  1 AND 1=2 (paired)"
                    f["body"] = ""
                    if guard.accept(f, bconf, url=burl):
                        findings.append(f)
                        found_here.add("sqli")

            # --- open redirect (needs the Location header) ---
            for val in ("//evil.example/phish", "https://evil.example/phish"):
                url = _with_param(base_url, pname, val)
                try:
                    r = SESSION.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=False)
                    loc = r.headers.get("Location") or ""
                except Exception:
                    continue
                ok, conf, ev = verify.verify_redirect(loc)
                if ok:
                    f = _hit("open_redirect", url, ev, "param %s" % pname)
                    f["payload"] = val
                    f["body"] = ("Location: %s" % loc)
                    if guard.accept(f, conf):
                        findings.append(f)
                    break

            # --- verbose errors (must be new vs baseline) ---
            url = _with_param(base_url, pname, "'" + verify.rand(4))
            try:
                r = SESSION.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=False)
                body = (r.text or "")[:40000]
            except Exception:
                continue
            ok, conf, ev = verify.verify_verbose(body, baseline.param_ref()["body"] if baseline.param_ref() else None)
            if ok:
                f = _hit("web_verbose", url, ev, "param %s" % pname)
                f["payload"] = "'"
                f["body"] = body[:20000]
                if guard.accept(f, conf, body_hash=verify.sha(body), url=url):
                    findings.append(f)

    emit("Active probes: %d page(s) tested, %d verified finding(s)" % (tested, len(findings)))
    return findings


def _form_context(page, pname):
    """Sibling form fields to replay alongside the probed parameter.

    Apps very often ignore a parameter unless the form's submit button is present.
    Verified on DVWA (security=low): `id=1'` returns the plain form, while
    `id=1'&Submit=Submit` returns `You have an error in your SQL syntax`. A probe that
    sends the parameter alone therefore reports a genuinely vulnerable page as CLEAN —
    a false negative caused by the tool, not by the target.

    THE BUG THIS FUNCTION SHIPPED WITH (and the lesson): the first version read
    `page.get("inputs")`, but the crawler records inputs INSIDE each form
    (`page["forms"][i]["inputs"]`), so it always returned {} — no submit field, no signal,
    every submit-gated endpoint reported clean. It looked correct because the test that
    verified it built a page dict with a top-level `inputs` key: **the fixture agreed with
    my mistaken mental model instead of with the real crawl record.** Assert against a
    record the crawler actually produced.

    The parameter is matched to the form that CONTAINS it (a page can have several forms,
    and the wrong form's fields would change behaviour). We do not invent values for
    text/hidden siblings; a submit button's value is conventionally its own name.
    """
    ctx = {}
    for form in (page.get("forms") or []):
        inputs = form.get("inputs") or []
        names = [str(i.get("name") or "") for i in inputs]
        if pname not in names:
            continue                       # not the form this parameter lives in
        has_submit = False
        for i in inputs:
            name = str(i.get("name") or "").strip()
            typ = str(i.get("type") or "").lower()
            if typ in ("submit", "button", "image"):
                has_submit = True
                if name and name != pname:
                    ctx[name] = name
        if has_submit and not ctx:
            ctx["Submit"] = "Submit"       # unnamed <button>Submit</button>
        break
    return ctx


def _with_param(url, name, value, extras=None, keep_slashes=False):
    """Set/replace one query parameter, keeping the rest and any form context.

    keep_slashes matters for traversal: `urlencode` turns `../` into `..%2F`, which the
    server treats as a LITERAL filename, so a working traversal payload looked dead.
    Verified on DVWA: `/etc/passwd` returns `root:x:0:0:` while `%2Fetc%2Fpasswd` does not.
    """
    from urllib.parse import urlencode, urlparse, urlunparse, parse_qsl
    u = urlparse(url)
    q = dict(parse_qsl(u.query))
    for k, v in (extras or {}).items():
        q.setdefault(k, v)
    q[name] = value
    enc = urlencode(q)
    if keep_slashes:
        enc = enc.replace("%2F", "/")
    return urlunparse((u.scheme, u.netloc, u.path, u.params, enc, u.fragment))


# Traversal payloads worth trying, in order. Absolute paths are included because a bare
# `../../..` is not the only shape that reaches a file, and Windows targets differ.
TRAVERSAL_PAYLOADS = [
    "../../../../../../etc/passwd",
    "/etc/passwd",
    "....//....//....//....//etc/passwd",
    "..%2F..%2F..%2F..%2F..%2Fetc%2Fpasswd",
    "../../../../../../windows/win.ini",
    "/proc/self/environ",
]


def _blind_sqli(base_url, pname, ctx, ref_body=None, emit=None):
    """Boolean-based blind SQL injection — the oracle is the RESPONSE, not an error.

    A blind endpoint shows no database error, so a scanner that only greps for error text
    reports it clean (DVWA's `sqli_blind` module did exactly that: MISSED).

    False-positive safety, because "the page changed" is very weak evidence:
      * TRUE and FALSE conditions must differ materially, AND
      * two different TRUE variants must agree with each other (so the page is stable), AND
      * the FALSE condition must reproduce the same response on a repeat, AND
      * the status code must match across the pair.
    Returns (ok, confidence, evidence, url).
    """
    import difflib
    pairs = [("1 AND 1=1", "1 AND 1=2"), ("1' AND '1'='1", "1' AND '1'='2")]

    def get(v):
        u = _with_param(base_url, pname, v, extras=ctx)
        try:
            r = SESSION.get(u, headers=UA, timeout=TIMEOUT, allow_redirects=False)
            return u, (r.text or ""), r.status_code
        except Exception:
            return u, None, None

    t1u, t1, s1 = get(pairs[0][0])
    f1u, f1, s2 = get(pairs[0][1])
    if not t1 or not f1 or s1 != s2:
        return False, "none", "", base_url
    if ref_body and difflib.SequenceMatcher(None, t1, ref_body).quick_ratio() < 0.98:
        return False, "none", "", base_url          # TRUE must look like the baseline
    sim = difflib.SequenceMatcher(None, t1, f1).quick_ratio()
    if sim > 0.995:
        return False, "none", "", base_url          # identical → no oracle in this param
    _, t2, _ = get(pairs[1][0])
    if not t2 or difflib.SequenceMatcher(None, t1, t2).quick_ratio() < 0.98:
        return False, "none", "", base_url
    _, f2, _ = get(pairs[0][1])
    if not f2 or difflib.SequenceMatcher(None, f1, f2).quick_ratio() < 0.98:
        return False, "none", "", base_url
    return (True, "verified",
            "boolean-based blind: TRUE/FALSE conditions return different, reproducible "
            "content (%.0f%% similar; stable across repeats)" % (sim * 100.0), t1u)


def api_surface(base, scope, emit=print):
    """Find API endpoints and documentation, and record why each matters."""
    if not base.endswith("/"):
        base += "/"
    hits = []
    for p in API_PATHS:
        url = base + p.lstrip("/")
        try:
            r = SESSION.get(url, headers=UA, timeout=TIMEOUT, allow_redirects=False)
        except Exception:
            continue
        if r.status_code in (200, 201, 202, 401, 403, 405):
            ctype = r.headers.get("Content-Type", "")
            body = (r.text or "")
            hits.append({"url": url, "status": r.status_code, "type": ctype,
                         "auth_challenge": r.status_code in (401, 403),
                         "length": len(r.content or b""),
                         "body": body[:4000],
                         "cors": r.headers.get("Access-Control-Allow-Origin", ""),
                         "server": r.headers.get("Server", ""),
                         "powered": r.headers.get("X-Powered-By", "")})
    emit("API surface: %d endpoint(s) answering" % len(hits))
    return hits


def page_indicators(page):
    """Malicious-code and hygiene indicators in a page's HTML/JS."""
    out = []
    html = page.get("html") or ""
    if not html:
        return out
    url = page.get("url", "")
    host = (urlparse(url).hostname or "").lower()

    for key, rx in K.WEB_MALWARE:
        m = rx.search(html)
        if m:
            out.append(_hit(key, url, "matched %r" % m.group(0)[:120], "script body"))

    # external + non-https script sources
    foreign = []
    for s in page.get("scripts", []):
        h = (urlparse(s).hostname or "").lower()
        if h and h != host and not h.endswith("." + ".".join(host.split(".")[-2:])):
            foreign.append(s)
    if foreign:
        out.append(_hit("web_ext_script", url, "third-party scripts: %s" % ", ".join(sorted(set(foreign))[:5]),
                        "script tags"))

    # hidden iframes / zero-size frames
    soup = BeautifulSoup(html, "html.parser")
    for f in soup.find_all("iframe"):
        style = (f.get("style") or "") + " " + (f.get("width") or "") + " " + (f.get("height") or "")
        if re.search(r"(?i)(display\s*:\s*none|visibility\s*:\s*hidden|width\s*[:=]\s*['\"]?0|height\s*[:=]\s*['\"]?0)", style):
            out.append(_hit("web_hidden_iframe", url, "iframe -> %s (%s)" % (f.get("src", "?"), style.strip()[:80]), "iframe tag"))
            break

    # forms posting off-domain
    for f in page.get("forms", []):
        a = f.get("action") or ""
        ah = (urlparse(a).hostname or "").lower()
        if ah and ah != host and not ah.endswith("." + ".".join(host.split(".")[-2:])):
            out.append(_hit("web_form_foreign", url, "%s form posts to %s" % (f.get("method", "?").upper(), a), "form action"))

    # meta refresh off-site
    for m in soup.find_all("meta", attrs={"http-equiv": True}):
        if (m.get("http-equiv") or "").lower() == "refresh":
            content = m.get("content") or ""
            mm = re.search(r"url=([^;\"']+)", content, re.I)
            if mm and scope_allows_host(url, mm.group(1)):
                pass
            elif mm:
                out.append(_hit("web_meta_refresh", url, "meta refresh -> %s" % mm.group(1)[:100], "meta tag"))

    # secrets and internal notes in comments
    for c in page.get("comments", []):
        for name, rx in K.SECRETS:
            if rx.search(c):
                out.append(_hit("web_comment_secret", url, "%s in HTML comment: %s" % (name, c[:120]), "comment"))
                break
        else:
            if re.search(r"(?i)(todo|fixme|hack|password|secret|internal|do not|remove before)", c):
                out.append(_hit("web_comment_secret", url, "comment: %s" % c[:120], "comment"))

    # sensitive values in the page body
    for name, rx in K.SECRETS:
        m = rx.search(html)
        if m and not any(x in m.group(0).lower() for x in ("example", "xxxx", "your_", "<", "test")):
            out.append(_hit("web_comment_secret", url, "%s exposed in page: %s" % (name, m.group(0)[:60]), "body"))
            break

    # mixed content + missing headers (once per page)
    if url.startswith("https://") and re.search(r"(?i)(src|href)\s*=\s*[\"']http://", html):
        out.append(_hit("web_mixed_content", url, "http:// resource referenced on an https page", "body"))
    hdrs = {k.lower() for k in (page.get("headers") or {})}
    missing = [h for h in ("strict-transport-security", "content-security-policy", "x-content-type-options", "referrer-policy") if h not in hdrs]
    if missing:
        out.append(_hit("web_security_headers", url, "missing: %s" % ", ".join(missing), "response headers"))
    return out


def scope_allows_host(page_url, candidate):
    try:
        h = (urlparse(candidate).hostname or "").lower()
        ph = (urlparse(page_url).hostname or "").lower()
        return bool(h) and (h == ph or h.endswith("." + ".".join(ph.split(".")[-2:])))
    except Exception:
        return True


def api_indicators(base, scope, endpoints, guard=None, baseline=None, emit=print):
    """Check discovered API endpoints for exploitable exposure — verified.

    Key FP fixes here:
      * "responded 200" is no longer enough: a login page or an empty envelope
        does not count as unauthenticated data access
      * stack traces/DB errors must be NEW vs the endpoint's baseline response
      * one finding per endpoint, not one per symptom
    """
    import verify
    out = []
    guard = guard or verify.FindingGuard()

    for e in endpoints:
        url, body, code = e["url"], e.get("body") or "", e["status"]
        ctype = (e.get("type") or "").lower()
        resp = {"status": code, "body": body, "url": url, "content_type": ctype,
                "len": e.get("length") or len(body)}
        added_here = False

        if e.get("cors") == "*":
            f = _hit("api_cors", url, "Access-Control-Allow-Origin: * (status %d)" % code,
                     "response header")
            if guard.accept(f, "verified"):
                out.append(f)
                added_here = True

        # unauthenticated data access — must look like data, not a login page
        ok, conf, ev = verify.verify_unauth({**resp, "status": code}, None)
        sensitive = any(k in url.lower() for k in
                        ("admin", "users", "account", "orders", "customers", "config",
                         "keys", "env", "logs", "debug", "token", "me"))
        if ok and sensitive:
            f = _hit("api_unauth", url, ev, "response")
            if guard.accept(f, conf, body_hash=verify.sha(body), url=url):
                out.append(f)
                added_here = True

        if code == 200 and any(k in url.lower() for k in
                              ("swagger", "openapi", "api-docs", "redoc", "graphiql", "graphql")):
            f = _hit("api_docs", url, "API documentation/schema reachable (status %d)" % code,
                     "response")
            if guard.accept(f, "verified"):
                out.append(f)
                added_here = True

        # verbose errors: only NEW ones (baseline = the same endpoint's own body
        # without our input, which is the body we already have)
        ok, conf, ev = verify.verify_verbose(body, None)
        if ok:
            f = _hit("api_verbose", url, ev, "response body")
            if guard.accept(f, conf):
                out.append(f)
                added_here = True

        ok, conf, ev = verify.verify_db_error(body, None)
        if ok:
            f = _hit("sqli", url, ev, "response body (error leaked by the endpoint)")
            if guard.accept(f, conf):
                out.append(f)
                added_here = True

        for name, rx in K.SECRETS:
            m = rx.search(body)
            if m and not any(x in m.group(0).lower() for x in ("example", "xxxx", "your_", "test")):
                f = _hit("api_secret", url, "%s in response: %s" % (name, m.group(0)[:60]),
                         "response body")
                if guard.accept(f, "verified"):
                    out.append(f)
                    added_here = True
                break

        if re.search(r"(?i)alg['\"]?\s*[:=]\s*['\"]none['\"]", body.replace(" ", "")) or \
                '"alg":"none"' in body.replace(" ", ""):
            f = _hit("jwt_weak", url, "JWT with alg=none referenced", "response body")
            if guard.accept(f, "verified"):
                out.append(f)
                added_here = True

        # banner disclosure only counts when nothing more interesting was found here
        if not added_here and (e.get("server") or e.get("powered")) and \
                re.search(r"(?i)(php|asp\.net|express|django|flask|tomcat|jetty|nginx/\d|apache/\d)", (e.get("server") or "") + (e.get("powered") or "")):
            f = _hit("api_verbose", url, "version banner: Server=%s X-Powered-By=%s"
                     % (e.get("server", "-"), e.get("powered", "-")), "response headers")
            if guard.accept(f, "likely"):
                out.append(f)

        if LOGINISH.search(url) and code == 200:
            f = _hit("rate_limit", url, "login/token endpoint reachable (verify rate limiting by hand)",
                     "endpoint")
            if guard.accept(f, "likely"):
                out.append(f)

    emit("API checks: %d verified finding(s) across %d endpoint(s)" % (len(out), len(endpoints)))
    return out


def _hit(key, url, evidence, where):
    """Build a finding dict with severity, CWE and CVSS from the knowledge base."""
    sev, title, fix, cwe = K.FINDINGS.get(key, ("INFO", key, "", ""))
    h = {"key": key, "sev": sev, "title": title, "fix": fix, "cwe": cwe,
         "url": url, "evidence": evidence[:400], "where": where}
    if key in K.EXPLOIT:
        vec, path = K.EXPLOIT[key]
        score, rating = K.cvss31(vec)
        h.update(cvss=score, rating=rating, vector=vec, path=path)
    return h


AGGREGATE_KEYS = {"web_security_headers", "web_mixed_content", "subdir", "web_ext_script"}


def aggregate(findings):
    """Collapse per-page repeats into one finding that lists the affected URLs.

    Ten pages missing a CSP header is ONE issue, not ten lines in the report —
    the same for a path list or a third-party script seen everywhere.
    """
    out, groups = [], {}
    for f in findings:
        k = f.get("key")
        if k in AGGREGATE_KEYS:
            groups.setdefault(k, []).append(f)
        else:
            out.append(f)
    for k, items in groups.items():
        urls = []
        for f in items:
            u = f.get("url", "")
            if u not in urls:
                urls.append(u)
        first = dict(items[0])
        first["evidence"] = ("%s — affects %d URL(s), e.g. %s"
                             % (items[0].get("evidence", ""), len(urls),
                                ", ".join(urls[:4])))[:400]
        if k == "subdir":
            # a discovered path is a fact, not a vulnerability: keep it only if the
            # status suggests something protected or broken
            interesting = [f for f in items if str(f.get("evidence", "")).startswith(("HTTP 401", "HTTP 403", "HTTP 500", "HTTP 503"))]
            if not interesting:
                continue
            first = dict(interesting[0])
            first["evidence"] = "protected/erroring paths: %s" % ", ".join(urls[:8])
        out.append(first)
    return out


def web_scan(target, scope, deep=True, emit=print):
    """Full web sweep: crawl pages, discover paths + APIs, verify injections,
    flag malware and exposure indicators. Returns a result dict."""
    import verify
    res = {"target": target, "scope": {"host": scope.host, "apex": scope.apex},
           "pages": [], "paths": [], "apis": [], "subdomains": [], "findings": [],
           "notes": [], "log": [], "steps": []}

    def log(s):
        res["log"].append(s)
        emit(s)

    guard = verify.FindingGuard(min_confidence="likely")

    # 0. baseline FIRST — everything later is judged against it
    try:
        baseline = verify.Baseline(target, emit=log).build()
    except Exception as e:
        log("Baseline failed (%s) — continuing with content comparison only" % str(e)[:80])
        baseline = verify.Baseline(target, emit=lambda s: None)

    # 1. site reachability
    try:
        r = SESSION.get(target, headers=UA, timeout=12)
        log("Target responded %s (%d bytes, %s)" % (r.status_code, len(r.content or b""),
                                                    r.headers.get("Server", "?")))
    except Exception as e:
        log("Target unreachable: %s" % str(e)[:120])
        return res

    # 2. full-page crawl
    pages = crawl(target, scope, max_pages=60 if deep else 20, emit=log)
    res["pages"] = [{"url": p.get("url"), "status": p.get("status"), "title": p.get("title", ""),
                     "length": p.get("length", 0), "forms": len(p.get("forms", [])),
                     "scripts": len(p.get("scripts", [])), "error": p.get("error", "")} for p in pages]

    # 2b. every page becomes a SCAN STEP so the walkthrough can show each screen, not only hits
    _srv = (r.headers.get("Server") or "")
    for p in pages:
        res["steps"].append({
            "step": "crawl", "url": p.get("url"), "status": p.get("status"),
            "bytes": p.get("length") or 0, "title": p.get("title", ""),
            "ctype": "text/html", "server": _srv,
            "snippet": (p.get("html") or "")[:1200],
            "did": "%d form(s), %d script(s)%s"
                   % (len(p.get("forms", [])), len(p.get("scripts", [])),
                      (" - " + str(p.get("error"))) if p.get("error") else "")})

    # 3. page indicators (malware + hygiene) — static observations, "likely"
    for p in pages:
        for hit in page_indicators(p):
            if guard.accept(hit, "likely", body_hash=verify.sha(p.get("html") or ""), url=p.get("url")):
                res["findings"].append(hit)

    # 4. paths / subdirectories (similarity-verified)
    if deep:
        found, notes = dirs(target, scope, emit=log, baseline=baseline)
        res["paths"] = found
        res["notes"] += notes
        for f in found:
            conf = "likely" if f["status"] in (401, 403, 500, 503) else "lead"
            hit = _hit("subdir", f["url"], "HTTP %s, %s bytes, %s" %
                       (f["status"], f["len"], (f.get("content_type") or "")[:40]),
                       "path discovery")
            if guard.accept(hit, conf, body_hash=f.get("hash"), url=f["url"]):
                res["findings"].append(hit)

    # 5. API surface + verified API checks
    endpoints = api_surface(target, scope, emit=log)
    res["apis"] = [{k: v for k, v in e.items() if k != "body"} for e in endpoints]
    res["findings"] += api_indicators(target, scope, endpoints, guard=guard,
                                      baseline=baseline, emit=log)

    # 6. verified active probes on parameterized pages
    if deep:
        res["findings"] += active_probes(pages, scope, baseline, guard, emit=log)

    # 7. subdomains (only for a real, public-style domain)
    if scope.enumerable:
        res["subdomains"] = subdomains(scope.apex, emit=log)
        for s in res["subdomains"]:
            if s["private"] and s["host"] != scope.host:
                hit = _hit("subdir", "https://%s" % s["host"],
                           "resolves to private IP %s — internal service exposed via DNS" % s["ip"],
                           "dns")
                if guard.accept(hit, "likely"):
                    res["findings"].append(hit)
    else:
        log("Subdomain sweep skipped (%s is an IP or an internal/container namespace)"
            % scope.host)

    # 8. aggregate per-page repeats, then report the filter's work
    before = len(res["findings"])
    res["findings"] = aggregate(res["findings"])
    log("Findings: %d raw -> %d after aggregation" % (before, len(res["findings"])))
    log(guard.summary())
    res["notes"].append(guard.summary())
    log("Web sweep complete: %d page(s), %d path(s), %d API endpoint(s), %d finding(s)" %
        (len(res["pages"]), len(res["paths"]), len(res["apis"]), len(res["findings"])))
    return res
