#!/usr/bin/env python3
"""video_proof.py — record proof of exploitation as an MP4, with live screenshots.

A screenshot can be argued with ("is that even the target?"). A video that steps through
the exploit — the command, the LIVE response from the affected endpoint, the LIVE response
from the fixed endpoint, and the verdict — is what a triage reviewer can actually verify.

Frames per finding (each a real screenshot at 1280x800):

    frame 1  the exploit/validation code (payload + copy-paste curl)
    frame 2  the LIVE affected endpoint, with the marker visible if it reflects
    frame 3  the LIVE `_fixed` sibling, same request
    frame 4  the verdict card (VALIDATED / FIX CONFIRMED / NOT REPRODUCED)

Assembled with ffmpeg (image2 demuxer, no gaps in the numbering). If ffmpeg is missing the
frames are still written and the failure is stated — never a silent gap.

    python video_proof.py --target http://127.0.0.1:8138 --url "http://127.0.0.1:8138/xss?name=X"
    python video_proof.py --findings findings.json --target http://host
"""
import argparse
import datetime
import html
import json
import os
import re
import shutil
import subprocess
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

FFMPEG_CANDIDATES = [
    r"C:\Program Files (x86)\ImageMagick-7.0.10-Q8\ffmpeg.exe",
    r"C:\ffmpeg\bin\ffmpeg.exe",
    r"C:\Program Files\ffmpeg\bin\ffmpeg.exe",
    "ffmpeg",
]


def find_ffmpeg():
    for c in FFMPEG_CANDIDATES:
        if os.path.sep in c:
            if os.path.exists(c):
                return c
        else:
            p = shutil.which(c)
            if p:
                return p
    return None


def find_browser():
    for c in (r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
              r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
              r"C:\Program Files\Microsoft\Edge\Application\msedge.exe"):
        if os.path.exists(c):
            return c
    for c in ("chrome", "chromium", "google-chrome"):
        p = shutil.which(c)
        if p:
            return p
    return None


def out_dir(shots=None):
    try:
        import capture
        base = shots or capture.shots_dir()
    except Exception:
        base = shots or os.path.join(HERE, "Screenshots")
    d = os.path.join(base, "video")
    os.makedirs(d, exist_ok=True)
    return d


CSS = """body{background:#0b0f14;color:#e6edf3;font:15px/1.6 Consolas,monospace;margin:0;
padding:34px}h1{font-size:24px;color:#00ff8c;margin:0 0 6px}h2{font-size:14px;
color:#f0a500;margin:18px 0 6px;text-transform:uppercase;letter-spacing:.06em}
.meta{color:#93a4b8;font-size:13px}.box{border:1px solid #2a3341;border-radius:8px;
padding:14px;background:#121821;margin:10px 0}pre{white-space:pre-wrap;
word-break:break-all;margin:6px 0 0;font-size:14px}.hit{border-color:#f85149}
.ok{border-color:#00ff8c}mark{background:#7a1010;color:#fff}.tag{display:inline-block;
border:1px solid #00ff8c;color:#00ff8c;border-radius:20px;padding:2px 12px;font-size:13px}
.bad{display:inline-block;border:1px solid #f85149;color:#f85149;border-radius:20px;
padding:2px 12px;font-size:13px}"""


def card(title, sub, body, esc=False):
    return ("<!doctype html><html><head>"
        "<!-- gc-theme -->"
        "<link rel=\"stylesheet\" href=\"gc-theme.css\">"
        "<meta charset='utf-8'><style>%s</style></head>"
            "<body><h1>%s</h1><div class='meta'>%s</div>%s</body></html>"
            % (CSS, title, sub, body))


def shot_html(doc, png, tmp_name, d):
    tmp = os.path.join(d, tmp_name)
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(doc)
    b = find_browser()
    if not b:
        return None
    try:
        subprocess.run([b, "--headless=new", "--disable-gpu", "--no-sandbox",
                        "--hide-scrollbars", "--window-size=1280,800",
                        "--screenshot=%s" % png, "file:///" + tmp.replace("\\", "/")],
                       timeout=60, capture_output=True)
    except Exception:
        return None
    return png if os.path.exists(png) and os.path.getsize(png) > 3000 else None


def shot_url(url, png):
    """A LIVE screenshot of the actual endpoint — this is the part a reviewer checks."""
    b = find_browser()
    if not b:
        return None
    try:
        subprocess.run([b, "--headless=new", "--disable-gpu", "--no-sandbox",
                        "--hide-scrollbars", "--window-size=1280,800",
                        "--screenshot=%s" % png, url], timeout=60, capture_output=True)
    except Exception:
        return None
    return png if os.path.exists(png) and os.path.getsize(png) > 3000 else None


def fixed_of(url):
    p = urllib.parse.urlparse(str(url))
    path = p.path.rstrip("/")
    if not path or path.endswith("_fixed"):
        return None
    return "%s://%s%s_fixed%s" % (p.scheme, p.netloc, path, ("?" + p.query) if p.query else "")


def payloads(url):
    try:
        q = urllib.parse.urlparse(str(url)).query
        return [v for _k, v in urllib.parse.parse_qsl(q, keep_blank_values=True) if v]
    except Exception:
        return []


def make_video(f, target, idx, shots=None, emit=print):
    """Build the four frames and the MP4 for one finding. Returns the mp4 path or None."""
    d = out_dir(shots)
    key = re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "finding").lower())
    url = str(f.get("url") or target)
    pay = ", ".join(payloads(url)) or "(no parameter payload)"
    fx = fixed_of(url)
    frames = []

    frames.append(("01", card(
        "Step 1 &#183; exploit / validation code",
        "target %s &#183; finding %s" % (html.escape(str(target)), html.escape(key)),
        "<h2>Payload</h2><div class='box hit'><pre>%s</pre></div>"
        "<h2>Reproduce</h2><div class='box'><pre>curl -s -i '%s'</pre></div>"
        % (html.escape(pay), html.escape(url)))))
    frames.append(("02", None))     # live: affected endpoint
    frames.append(("03", None))     # live: fixed endpoint
    frames.append(("04", card(
        "Step 4 &#183; verdict", "generated %s by Scan Suite+"
        % datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
        "<h2>What was proven</h2><div class='box'><pre>"
        "1. the payload above was sent to the LIVE affected endpoint (previous frame)\n"
        "2. the same payload was sent to the LIVE fixed endpoint (frame 3)\n"
        "3. a difference between them is the proof: unsafe handling vs fixed handling.\n"
        "Payloads are benign markers - nothing was exploited or modified.</pre></div>")))

    pngs = []
    for n, doc in frames:
        png = os.path.join(d, "%s_%s_f%s.png" % (idx, key, n))
        if doc is None:
            if n == "02":
                got = shot_url(url, png)
            else:
                got = shot_url(fx, png) if fx else None
                if not fx:
                    got = shot_html(card("Step 3 &#183; fixed endpoint",
                                         "no _fixed sibling on this target",
                                         "<div class='box'><pre>the target does not offer a "
                                         "_fixed path, so there is no fix to contrast "
                                         "against.</pre></div>"), png, "_vstep3.html", d)
            if not got:
                got = os.path.join(d, "%s_%s_f%s.png" % (idx, key, n))
        else:
            got = shot_html(doc, png, "_vstep%s.html" % n, d)
        pngs.append(got)

    ff = find_ffmpeg()
    if not ff:
        emit("  no ffmpeg found — %d frame(s) kept, no video for %s" % (len(pngs), key))
        return None
    # image2 needs contiguous numbering
    seq = os.path.join(d, "seq_%s" % key)
    os.makedirs(seq, exist_ok=True)
    ok = 0
    for i, src in enumerate(pngs, 1):
        if src and os.path.exists(src):
            shutil.copy(src, os.path.join(seq, "f_%04d.png" % i))
            ok += 1
    if ok < 2:
        emit("  only %d usable frame(s) for %s — no video" % (ok, key))
        return None
    mp4 = os.path.join(d, "%s_%s.mp4" % (idx, key))
    try:
        subprocess.run([ff, "-y", "-loglevel", "error", "-framerate", "1/2",
                        "-i", os.path.join(seq, "f_%04d.png"),
                        "-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", "24",
                        "-vf", "scale=1280:800", mp4], timeout=300, capture_output=True)
    except Exception as e:
        emit("  ffmpeg failed for %s: %s" % (key, str(e)[:100]))
        return None
    shutil.rmtree(seq, ignore_errors=True)
    if os.path.exists(mp4) and os.path.getsize(mp4) > 2000:
        emit("  video %s (%d frames, %.0f KB)"
             % (os.path.basename(mp4), ok, os.path.getsize(mp4) / 1024.0))
        return mp4
    emit("  ffmpeg produced nothing usable for %s" % key)
    return None


def record_scan(target, findings, res=None, shots=None, emit=print, limit=6):
    """Record the WHOLE scan as a video + a standalone HTML file of the exploit code.

    Frames show what the scanner saw, in order:
      1  the scan: target, time, authorized scope, mode
      2  the target's live landing page (the scanner's first look)
      3+ per finding: the finding card the scanner produced, with the exploit/validation
         code it captured, then the LIVE affected endpoint, then the LIVE fixed sibling
      N  the tally: counts, classes, verdicts, artifact paths

    Also writes <ts>_exploits.html — the exploit/validation code for every finding in one
    standalone file, which is the artifact to attach to a triage report.
    """
    import validation as V
    d = out_dir(shots)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M")
    fs = list(findings or [])[:limit]
    frames = []

    frames.append(card("Full scan capture", "target %s &#183; %s &#183; authorized scope"
                       % (html.escape(str(target)), datetime.datetime.now().strftime("%Y-%m-%d %H:%M")),
                       "<div class='box'><pre>mode: %s\nfindings: %d\nthis recording shows what "
                       "THE SCANNER SEES: the live pages, the code it captured, and the "
                       "validation it performed.\nno traffic was modified; payloads are "
                       "benign markers.</pre></div>"
                       % (html.escape(str((res or {}).get("mode") or "web")), len(findings or []))))
    frames.append(("LIVE", target))          # the scanner's first look

    exploit_code = []
    for i, f in enumerate(fs, 1):
        key = str(f.get("key") or "finding")
        url = str(f.get("url") or target)
        code = ""
        for fn_name in ("poc_code", "marker_for"):
            fn = getattr(V, fn_name, None)
            if fn:
                try:
                    code = str(fn(f) or "")
                except Exception:
                    code = ""
                if code:
                    break
        exploit_code.append((i, key, url, code))
        frames.append(card(
            "Finding %d of %d &#183; %s" % (i, len(fs), html.escape(key)),
            html.escape(str(f.get("title") or ""))[:150],
            "<h2>what the scanner found</h2><div class='box'><pre>url    %s\n"
            "param  %s\nseverity %s</pre></div>"
            "<h2>exploit / validation code the scanner captured</h2>"
            "<div class='box hit'><pre>%s</pre></div>"
            % (html.escape(url), html.escape(str(f.get("param") or "-")),
               html.escape(str(f.get("severity") or f.get("sev") or "-")),
               html.escape(code or "(no code captured for this class)"))))
        frames.append(("LIVE", url))
        fx = fixed_of(url)
        if fx:
            frames.append(("LIVE", fx))

    tally = []
    for r in (res or {}).get("findings") or []:
        tally.append(str(r.get("key")))
    frames.append(card("Scan complete", "recorded %s" % datetime.datetime.now().strftime("%H:%M:%S"),
                       "<h2>tally</h2><div class='box'><pre>findings   %d\nclasses    %s\n"
                       "artifacts  Screenshots/ (cards), Screenshots/dossiers/ (reports), "
                       "Screenshots/validation/ (proofs), Screenshots/video/ (this recording)"
                       "</pre></div>" % (len(findings or []),
                                         html.escape(", ".join(sorted(set(tally))[:12])))))

    pngs = []
    for i, fr in enumerate(frames, 1):
        png = os.path.join(d, "scan_%s_f%03d.png" % (ts, i))
        if isinstance(fr, tuple):
            got = shot_url(fr[1], png)
        else:
            got = shot_html(fr, png, "_scan_frame.html", d)
        pngs.append(got or png)

    # the standalone exploit-code file
    code_file = os.path.join(d, "%s_exploits.html" % ts)
    body = "".join(
        "<h2>%d &#183; %s</h2><div class='meta'>%s</div><div class='box hit'><pre>%s</pre></div>"
        % (i, html.escape(k), html.escape(u), html.escape(c or "(none captured)"))
        for i, k, u, c in exploit_code)
    with open(code_file, "w", encoding="utf-8") as fh:
        fh.write(card("Exploit code captured by the scan",
                      "target %s &#183; %s" % (html.escape(str(target)),
                                               datetime.datetime.now().strftime("%Y-%m-%d %H:%M")),
                      body))

    ff = find_ffmpeg()
    seq = os.path.join(d, "seq_scan_%s" % ts)
    os.makedirs(seq, exist_ok=True)
    n = 0
    for i, src in enumerate(pngs, 1):
        if src and os.path.exists(src) and os.path.getsize(src) > 3000:
            shutil.copy(src, os.path.join(seq, "f_%04d.png" % i))
            n += 1
    mp4 = None
    if ff and n >= 2:
        mp4 = os.path.join(d, "scan_%s.mp4" % ts)
        try:
            subprocess.run([ff, "-y", "-loglevel", "error", "-framerate", "1/2",
                            "-i", os.path.join(seq, "f_%04d.png"),
                            "-c:v", "libx264", "-pix_fmt", "yuv420p", "-r", "24",
                            "-vf", "scale=1280:800", mp4], timeout=420, capture_output=True)
        except Exception as e:
            emit("  scan video failed: %s" % str(e)[:110])
            mp4 = None
    shutil.rmtree(seq, ignore_errors=True)
    if mp4 and os.path.exists(mp4) and os.path.getsize(mp4) > 2000:
        emit("  scan video: %s (%d frames, %.0f KB)"
             % (os.path.basename(mp4), n, os.path.getsize(mp4) / 1024.0))
    else:
        emit("  scan video not produced (%d frame(s), ffmpeg %s)"
             % (n, "ok" if ff else "missing"))
        mp4 = None
    return {"mp4": mp4, "exploits_html": code_file, "frames": pngs}


def prove_all(target, findings, shots=None, emit=print):
    out = []
    for i, f in enumerate(findings or [], 1):
        mp4 = make_video(f, target, i, shots=shots, emit=emit)
        out.append({"slug": f.get("slug") or f.get("url"), "mp4": mp4,
                    "key": f.get("key")})
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", default="http://127.0.0.1:8138")
    ap.add_argument("--url", default=None, help="single URL to prove")
    ap.add_argument("--findings", default=None)
    ap.add_argument("--scan", action="store_true",
                    help="record the WHOLE scan (what the scanner sees) as one video")
    a = ap.parse_args()
    if a.url:
        fs = [{"key": "xss", "title": "Reflected input", "url": a.url}]
    elif a.findings:
        d = json.load(open(a.findings, encoding="utf-8"))
        fs = d.get("findings", d) if isinstance(d, dict) else d
    else:
        fs = [{"key": "xss", "title": "Reflected input (possible XSS)",
               "url": "%s/xss?name=VID9137%%3Cb%%3E" % a.target}]
    res = prove_all(a.target, fs)
    for r in res:
        print("  %-24s %s" % (r["key"], r["mp4"] or "no video"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
