"""Evidence capture for Scan Suite+.

What this does: for each finding, it renders a **proof card** — the target, the
payload sent, the request URL, the HTTP status, and the response snippet that
tripped the detection — and saves it as a PNG in a `Screenshots` folder beside
the app. It optionally also renders the *live target page* with the payload
applied, which is literally what the scan saw.

It never captures your screen. Headless Chrome renders the evidence HTML and the
target URL; no desktop, window, or user data is photographed.

If Chrome (or Edge) is not present, the cards are still written as .html files so
the evidence is not lost — the return value tells you which happened.
"""
import html
import os
import re
import subprocess
import sys
import datetime

CHROME_CANDIDATES = [
    r"C:\Program Files\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]


def browser():
    env = os.environ.get("CHROME_BIN") or os.environ.get("SCANSUITE_BROWSER")
    if env and os.path.exists(env):
        return env
    for c in CHROME_CANDIDATES:
        if os.path.exists(c):
            return c
    for c in ("/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome",
              "/usr/bin/google-chrome-stable", "/snap/bin/chromium"):
        if os.path.exists(c):
            return c
    return None


def app_dir():
    """Folder the app lives in (works for source and for a frozen onefile exe)."""
    if getattr(sys, 'frozen', False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def shots_dir():
    """`Screenshots` beside the app by default; SCANSUITE_SHOTS overrides it
    (used by the Docker image to write to a mounted volume)."""
    env = os.environ.get("SCANSUITE_SHOTS")
    if env:
        try:
            os.makedirs(env, exist_ok=True)
            return env
        except Exception:
            pass
    for base in (app_dir(), os.path.join(os.environ.get('LOCALAPPDATA') or os.path.expanduser('~'), 'ScanSuitePlus')):
        d = os.path.join(base, 'Screenshots')
        try:
            os.makedirs(d, exist_ok=True)
            probe = os.path.join(d, '.write_test')
            with open(probe, 'w') as f:
                f.write('ok')
            os.remove(probe)
            return d
        except Exception:
            continue
    return os.path.join(app_dir(), 'Screenshots')


def _focus(body, payload, span=760):
    """Window the response around what matters: the reflected payload, else the
    matched keyword. <style>/<script> bodies are dropped — they are never the
    affected code, and they drown the real evidence."""
    body = re.sub(r'(?is)<style.*?</style>', '[…style block removed…]', body)
    body = re.sub(r'(?is)<script.*?</script>', '[…script block removed…]', body)
    i = body.find(payload) if payload else -1
    if i < 0:
        for kw in ('alert', 'popups', 'SELECT', 'WHERE', 'root', 'uid=0', 'password'):
            j = body.find(kw)
            if j >= 0:
                i = j
                break
    if i < 0:
        return body[:span * 2]
    start = max(0, i - span // 2)
    end = min(len(body), i + span)
    return ('…' if start > 0 else '') + body[start:end] + ('…' if end < len(body) else '')


def _card_html(ev, target, idx):
    payload = ev.get('payload', '')
    snippet = _focus(ev.get('body') or ev.get('snippet', '') or '', payload)
    hi = snippet.replace(payload, '###HIT###') if payload else snippet
    hi = html.escape(hi).replace('###HIT###',
                                 '<mark style="background:#7a1010;color:#fff;padding:0 2px">'
                                 + html.escape(payload) + '</mark>')
    kind = html.escape(str(ev.get('type', 'finding')).upper())
    return """<!doctype html><html><head>
<!-- gc-theme -->
<link rel="stylesheet" href="gc-theme.css">
<meta charset="utf-8"><style>
    body{{background:#0b0f14;color:#e6edf3;font:13px/1.5 Consolas,monospace;margin:0;padding:18px}}
    h1{{font-size:16px;color:#00ff8c;margin:0 0 4px}}
    .meta{{color:#93a4b8;font-size:11.5px;margin-bottom:12px}}
    .box{{border:1px solid #2a3341;border-radius:8px;padding:10px;margin:8px 0;background:#121821}}
    .lbl{{color:#f0a500;font-size:11px;text-transform:uppercase;letter-spacing:1px}}
    pre{{white-space:pre-wrap;word-break:break-all;margin:6px 0 0}}
    .hit{{border-color:#f85149}}
    .tag{{display:inline-block;border:1px solid #00ff8c;color:#00ff8c;border-radius:20px;padding:1px 9px;font-size:10.5px}}
    </style></head><body>
    <h1>🔍 Scan Suite+ — evidence #{idx}</h1>
    <div class="meta">Finding: <span class="tag">{kind}</span> &nbsp; Target: {target} &nbsp; Captured: {when}</div>
    <div class="box hit"><div class="lbl">Payload sent (test)</div><pre>{payload}</pre></div>
    <div class="box"><div class="lbl">Request URL</div><pre>{url}</pre></div>
    <div class="box"><div class="lbl">HTTP status</div><pre>{status}</pre></div>
    <div class="box"><div class="lbl">Severity</div><pre>{sev}</pre></div>
    <div class="box hit"><div class="lbl">Response the scan saw (matched text highlighted)</div><pre>{snippet}</pre></div>
    <div class="meta">This image is generated from the scanner's own request/response —
    no screen capture, no user data.</div>
    </body></html>""".format(kind=kind, target=html.escape(str(target)), when=datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
                             payload=html.escape(payload), url=html.escape(str(ev.get('url', ''))),
                             status=html.escape(str(ev.get('status') or 'not recorded (probe-level finding)')),
                             sev=html.escape(str(ev.get('sev') or 'see CVSS in the response box')),
                             snippet=hi, idx=idx)


def _render(html_text, out_png, tmp_name):
    """Write HTML next to the output, render with headless Chrome, keep the PNG."""
    tmp = os.path.join(shots_dir(), tmp_name)
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(html_text)
    b = browser()
    if not b:
        return None, tmp                       # evidence kept as HTML
    try:
        subprocess.run([b, '--headless=new', '--disable-gpu', '--no-sandbox',
                        '--hide-scrollbars', '--window-size=1100,760',
                        '--screenshot=%s' % out_png, 'file:///' + tmp.replace('\\', '/')],
                       timeout=45, capture_output=True)
    except Exception:
        pass
    ok = os.path.exists(out_png) and os.path.getsize(out_png) > 3000
    return (out_png if ok else None), tmp


def page_card_html(pg, target, idx):
    """One card per page/step the scan visited — written whether or not anything was found."""
    rows = [("Response", "HTTP %s · %s bytes · %s" % (pg.get("status"), pg.get("bytes"),
                                                      pg.get("ctype") or "")),
            ("Page title", pg.get("title") or ""),
            ("Server", pg.get("server") or ""),
            ("What the scan did here", pg.get("did") or "(fetched only)")]
    rows_html = "".join(
        '<div class="box"><div class="lbl">%s</div><pre>%s</pre></div>'
        % (html.escape(k), html.escape(str(v)))
        for k, v in rows if v)
    body = str(pg.get("snippet") or "")
    return """<!doctype html><html><head><meta charset="utf-8"><style>
    body{background:#0b0f14;color:#e6edf3;font:13px/1.5 Consolas,monospace;margin:0;padding:18px}
    h1{font-size:16px;color:#00ff8c;margin:0 0 4px}
    .meta{color:#93a4b8;font-size:11.5px;margin-bottom:12px}
    .box{border:1px solid #2a3341;border-radius:8px;padding:10px;margin:8px 0;background:#121821}
    .lbl{color:#f0a500;font-size:11px;text-transform:uppercase;letter-spacing:1px}
    pre{white-space:pre-wrap;word-break:break-all;margin:6px 0 0}
    .big{border-color:#00ff8c}
    .tag{display:inline-block;border:1px solid #58a6ff;color:#58a6ff;border-radius:20px;
         padding:1px 9px;font-size:10.5px}
    </style></head><body>
    <h1>&#128247; Scan Suite+ &mdash; scan step %(idx)d</h1>
    <div class="meta">Step <span class="tag">%(step)s</span>
      &nbsp; Target: %(target)s &nbsp; Captured: %(when)s</div>
    <div class="box big"><div class="lbl">URL the scan requested</div><pre>%(url)s</pre></div>
    %(rows)s
    <div class="box"><div class="lbl">What the scanner saw (first %(blen)d chars)</div><pre>%(body)s</pre></div>
    <div class="meta">Rendered from the scanner's own recorded request/response data &mdash; captured
    view only. Exposure values are subject to the capture-data toggle; nothing was modified.</div>
    </body></html>""" % {
        "idx": idx, "step": html.escape(str(pg.get("step") or "crawl")),
        "target": html.escape(str(target)), "url": html.escape(str(pg.get("url") or "")),
        "rows": rows_html, "body": html.escape(body[:900]), "blen": len(body),
        "when": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")}


def capture_pages(target, pages, max_shots=60, tag="pages", emit=print):
    """Photograph EVERY page/step of the scan. Returns the list of PNG paths."""
    if not pages:
        return []
    d = os.path.join(shots_dir(), tag)
    try:
        os.makedirs(d, exist_ok=True)
    except Exception:
        pass
    pngs = []
    # one-scan-per-gallery: clear last run's step captures (matches capture_findings' behaviour)
    for name in os.listdir(d):
        if re.match(r"^\d{2}_.*\.png$", name) or re.match(r"^_sspage_\d+\.html$", name):
            try:
                os.remove(os.path.join(d, name))
            except Exception:
                pass
    for i, pg in enumerate(pages[:max_shots], 1):
        name = "%02d" % i
        slug = "".join(c if c.isalnum() else "_"
                       for c in str(pg.get("url") or "page").split("//")[-1])[:60].strip("_") or "page"
        out = os.path.join(d, "%s_%s.png" % (name, slug))
        png, tmp = _render(page_card_html(pg, target, i), out, "_sspage_%s.html" % name)
        if png:
            pngs.append(png)
            emit("  step %02d PNG -> %s" % (i, os.path.basename(png)))
            try:
                os.remove(tmp)          # temp card is litter once the PNG exists
            except Exception:
                pass
        else:
            emit("  step %02d kept as HTML (no renderer): %s" % (i, os.path.basename(tmp)))
    try:
        idx = os.path.join(d, "index.html")
        with open(idx, "w", encoding="utf-8") as fh:
            fh.write("<html><head><meta charset='utf-8'><title>SS+ scan walkthrough</title>"
                     "<style>body{background:#0b0f14;color:#e6edf3;font:13px Consolas,monospace;"
                     "padding:16px}a{color:#58a6ff}img{width:520px;border:1px solid #2a3341;"
                     "border-radius:8px;margin:8px}figure{display:inline-block;margin:0 12px}</style>"
                     "</head><body><h2>Scan walkthrough &mdash; %s</h2><p>%d step(s)</p>"
                     % (html.escape(str(target)), len(pages)))
            for p in pngs:
                rel = os.path.basename(p)
                fh.write("<figure><a href='%s'><img src='%s'></a></figure>" % (rel, rel))
            fh.write("</body></html>")
        emit("  walkthrough gallery: %s" % idx)
    except Exception:
        pass
    return pngs


def capture_findings(target, evidence, max_shots=12):
    """evidence: list of dicts (type, payload, url, status, snippet, hit).
    Returns (shots, mode) where shots are paths and mode is 'png' | 'html'."""
    d = shots_dir()
    shots = []
    stamp = datetime.datetime.now().strftime('%Y%m%d_%H%M%S')
    picked = [e for e in evidence if e.get('hit')][:max_shots]
    for i, ev in enumerate(picked, 1):
        name = '%s_%02d_%s' % (stamp, i, str(ev.get('type', 'finding')).replace(' ', '_'))
        png = os.path.join(d, name + '.png')
        card = _card_html(ev, target, i)
        out, tmp = _render(card, png, name + '.html')
        if out:
            shots.append(os.path.basename(out))
            try:
                os.remove(tmp)
            except Exception:
                pass
        else:
            shots.append(os.path.basename(tmp))   # HTML fallback kept as evidence
    # one shot of the live target page: what the scan actually saw
    if target:
        png = os.path.join(d, '%s_00_target.png' % stamp)
        b = browser()
        if b:
            try:
                subprocess.run([b, '--headless=new', '--disable-gpu', '--no-sandbox',
                                '--hide-scrollbars', '--window-size=1100,760',
                                '--screenshot=%s' % png, target],
                               timeout=45, capture_output=True)
            except Exception:
                pass
            if os.path.exists(png) and os.path.getsize(png) > 3000:
                shots.insert(0, os.path.basename(png))
    write_gallery(d)
    return shots, ('png' if browser() else 'html')


def write_gallery(d=None):
    """index.html in the Screenshots folder listing every capture."""
    d = d or shots_dir()
    rows = []
    for f in sorted(os.listdir(d), reverse=True):
        if f.lower().endswith(('.png', '.html')) and f != 'index.html':
            size = os.path.getsize(os.path.join(d, f))
            if f.lower().endswith('.png'):
                rows.append('<figure><img src="%s" alt="%s"><figcaption>%s · %.0f KB</figcaption></figure>'
                            % (f, f, f, size / 1024))
            else:
                rows.append('<figure><a href="%s" target="_blank">%s</a><figcaption>HTML evidence · %.0f KB</figcaption></figure>'
                            % (f, f, size / 1024))
    html_doc = """<!doctype html><html><head><meta charset="utf-8"><title>Scan Suite+ — Screenshots</title>
    <style>body{background:#0b0f14;color:#e6edf3;font:13px/1.5 system-ui;margin:0;padding:20px}
    h1{color:#00ff8c;font-size:18px}figure{display:inline-block;margin:10px;vertical-align:top;width:340px}
    img{width:100%;border:1px solid #2a3341;border-radius:8px;background:#000}
    figcaption{color:#93a4b8;font-size:11.5px;margin-top:5px;word-break:break-all}
    a{color:#4da3ff}</style></head><body>
    <h1>🔍 Scan Suite+ — captured evidence (__COUNT__)</h1>
    <p style="color:#93a4b8">Every image shows the scanner's own request/response — what the scan saw,
    never your screen.</p>__ROWS__</body></html>"""
    html_doc = html_doc.replace('__COUNT__', str(len(rows))).replace('__ROWS__', ''.join(rows))
    p = os.path.join(d, 'index.html')
    with open(p, 'w', encoding='utf-8') as f:
        f.write(html_doc)
    return p
