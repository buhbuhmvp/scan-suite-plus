#!/usr/bin/env python3
"""h1_export.py — turn a verified finding into a HackerOne triage form submission.

HackerOne's submission form wants: Title, Weakness (CWE), Severity, the affected Asset,
Description, Steps To Reproduce, Proof of Concept, Impact, and Remediation/References.
A Scan Suite+ finding already carries every one of those, so this formats them into
paste-ready field values plus a markdown report.

HONESTY RULES BAKED IN (this is why the file exists):
  * only submit for a program where the target is IN SCOPE and you are authorized
  * never submit a finding you have not reproduced yourself
  * the scanner's own confidence is carried into every report, and `likely`
    (static observation) is flagged as NOT ready to submit
  * severity comes from the CVSS score using HackerOne's own banding

    python h1_export.py --from-scan http://127.0.0.1:5000 --target http://127.0.0.1:8138
    python h1_export.py --findings findings.json
    python h1_export.py --demo
"""
import argparse
import datetime
import html
import json
import os
import re
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

# HackerOne severity bands (CVSS v3.1 base score)
SEV_BANDS = [(9.0, "Critical"), (7.0, "High"), (4.0, "Medium"), (0.1, "Low"), (0.0, "None")]

SUBMIT_READY = {"verified"}
NEEDS_CONFIRMATION = {"likely", "lead"}


def severity_from_cvss(score, fallback=None):
    """HackerOne severity. Prefers the CVSS band; falls back to the scanner's own rating
    (a form field that says '—' cannot be submitted, so hygiene findings need a band too)."""
    band_of = {"CRITICAL": "Critical", "HIGH": "High", "MEDIUM": "Medium",
               "LOW": "Low", "INFO": "None"}
    try:
        s = float(score)
        for floor, name in SEV_BANDS:
            if s >= floor:
                return name, "CVSS %.1f falls in the %s band" % (s, name)
    except (TypeError, ValueError):
        pass
    if fallback and str(fallback).upper() in band_of:
        return band_of[str(fallback).upper()], \
            "scanner severity (no CVSS score for this class — hygiene finding)"
    return "—", "no CVSS score and no scanner rating"


def _guide(key):
    try:
        import evidence
        return evidence._guide(key)
    except Exception:
        return {}


def h1_fields(f, target):
    """The exact values to paste into each HackerOne form field."""
    import cwe_catalog
    key = str(f.get("key") or "finding")
    g = _guide(key)
    cwe = f.get("cwe") or g.get("cwe") or ""
    cwe_d = cwe_catalog.get(cwe) or {}
    sev, sev_why = severity_from_cvss(f.get("cvss"), fallback=f.get("sev"))
    conf = str(f.get("confidence") or "likely")
    url = str(f.get("url") or "")
    host = re.sub(r"^https?://", "", url).split("/")[0] or (target or "")
    title = "%s on %s" % (cwe_d.get("name") or f.get("title") or key, host)
    payload = str(f.get("payload") or "")

    steps = ["Open the affected asset: `%s`" % url]
    if payload:
        steps.append("Send the parameter with this value: `%s`" % payload)
    steps += ["Observe the response described in the Proof of Concept.",
              "Repeat with the same request to confirm it is stable (a one-off is not a finding)."]
    if g.get("repro"):
        steps += [str(s) for s in g["repro"]]

    poc = ["```http", "%s %s HTTP/1.1" % (str(f.get("method") or "GET"), url or "/"),
           "Host: %s" % host, "User-Agent: (your client)", "```"]
    if payload:
        poc += ["", "Payload sent (benign marker):", "```", payload, "```"]
    if f.get("evidence"):
        poc += ["", "Observed: %s" % f["evidence"]]

    return {
        "Title": title,
        "Weakness": ("%s — %s" % (cwe, cwe_d.get("name"))) if cwe else "Unclassified",
        "Severity": "%s (%s)" % (sev, sev_why) if sev_why else sev,
        "CVSS v3.1": ("%.1f %s %s" % (float(f["cvss"]), f.get("rating", ""), f.get("vector", "")))
                     if f.get("cvss") else "not scored",
        "Affected asset / endpoint": url,
        "Description": "%s\n\nDetection: %s" % (g.get("what", ""), g.get("how", "")),
        "Steps To Reproduce": "\n".join("%d. %s" % (i, s) for i, s in enumerate(steps, 1)),
        "Proof of Concept": "\n".join(poc),
        "Impact": g.get("impact", ""),
        "Remediation": g.get("fix", ""),
        "References": " · ".join(x for x in [
            cwe_d.get("url"), "https://owasp.org/www-project-top-ten/"] if x),
        "_confidence": conf,
        "_submit_ready": conf in SUBMIT_READY,
        "_blocker": ("" if conf in SUBMIT_READY else
                     "Confidence is '%s' — a static observation. Confirm it by hand before "
                     "submitting; do not send unverified findings." % conf),
    }


BANNER = ("AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and "
          "only after you have reproduced the issue yourself. Never submit a scanner guess.")


def _artifacts(idx, key):
    """Proof artifacts for this finding that EXIST on disk, as (label, path, bytes).

    Listing a file that isn't there would be worse than listing nothing — a triage
    reviewer who opens a dangling path stops trusting the whole report.
    """
    import capture
    base = capture.shots_dir()
    out = []

    def add(label, path):
        if path and os.path.exists(path) and os.path.getsize(path) > 0:
            out.append((label, path, os.path.getsize(path)))

    pref = "%02d_%s" % (idx, key or "")
    for sub, label in (("validation", "Validation proof"),
                       ("dossiers", "Evidence dossier"),
                       ("exposure", "Data-exposure evidence (redacted)")):
        d = os.path.join(base, sub)
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                if fn.startswith(pref):
                    add("%s (%s)" % (label, fn.rsplit(".", 1)[-1].upper()),
                        os.path.join(d, fn))
    if os.path.isdir(base):
        for fn in sorted(os.listdir(base)):
            if fn.startswith(pref) and fn.lower().endswith((".png", ".jpg")):
                add("Scanner screenshot", os.path.join(base, fn))
    vd = os.path.join(base, "video")
    if os.path.isdir(vd):
        for pat, label in ((".mp4", "Full-scan video (proof of verification)"),
                           ("_exploits.html", "Exploit-code HTML captured by the scan")):
            hits = [os.path.join(vd, f) for f in os.listdir(vd) if f.endswith(pat)]
            if hits:
                add(label, max(hits, key=os.path.getmtime))
    return out


def render_markdown(f, target, idx=1, exposure=None):
    fl = h1_fields(f, target)
    L = ["# %s" % fl["Title"], "",
         "> %s" % BANNER, "",
         "| HackerOne field | Value |", "|---|---|"]
    for k, v in fl.items():
        if k.startswith("_"):
            continue
        L.append("| **%s** | %s |" % (k, str(v).replace("\n", "<br>").replace("|", "\\|")[:600]))
    L += ["", "## Description", "", fl["Description"], "",
          "## Steps To Reproduce", "", fl["Steps To Reproduce"], "",
          "## Proof of Concept", "", fl["Proof of Concept"], "",
          "## Impact", "", fl["Impact"], "",
          "## Remediation", "", fl["Remediation"], "",
          "## References", "", fl["References"], ""]
    arts = _artifacts(idx, f.get("key"))
    if arts:
        L += ["## Evidence / attachments", "",
              "| artifact | file | size |", "|---|---|---|"]
        for label, path, size in arts:
            L.append("| %s | `%s` | %.0f KB |" % (label, path, size / 1024.0))
        L += ["", "_Attach the video and the screenshots. A triage reviewer verifies the "
              "reproduction themselves, and the full-scan video shows the scanner's own view "
              "of every step._", ""]
    # Data exposure for THIS case only. HackerOne takes one report per vulnerability, so a
    # case file must stand alone — a shared section would leak another finding's context.
    if exposure:
        from exposure import POLICY
        mode = ("MASKED PROOF (capture on)" if exposure.get("capture") == "on"
                else "CATEGORIES AND COUNTS ONLY (capture off)")
        L += ["## Data exposure", "", "**Capture mode:** %s" % mode, ""]
        L += ["| category | severity | matches | PII |", "|---|---|---|---|"]
        for e in exposure.get("exposures") or []:
            L.append("| %s | %s | %d | %s |" % (e.get("category"), e.get("severity"),
                                                e.get("count", 0),
                                                "yes" if e.get("is_pii") else ""))
        if exposure.get("capture") == "on":
            for e in exposure.get("exposures") or []:
                for pr in e.get("proof") or []:
                    L.append("")
                    L.append("- `%s` — %s" % (e["category"], pr.get("masked")))
                    L.append("  - context (other values masked): `%s`"
                             % str(pr.get("context"))[:180])
        if exposure.get("advice"):
            L += ["", "> **%s**" % exposure["advice"]]
        L += ["", "> _%s_" % POLICY, ""]
    if not fl["_submit_ready"]:
        L += ["---", "", "**DO NOT SUBMIT YET:** %s" % fl["_blocker"], ""]
    L += ["_Generated %s by Scan Suite+ h1_export (finding #%d, scanner confidence: %s)._"
          % (datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), idx, fl["_confidence"])]
    return "\n".join(L)


def form_view(f, target, idx=1):
    """Plain text of just the form fields, in the order HackerOne asks for them."""
    fl = h1_fields(f, target)
    out = ["=" * 72,
           "HACKERONE TRIAGE FORM — finding #%d" % idx,
           "scanner confidence: %s   submit-ready: %s"
           % (fl["_confidence"], "YES" if fl["_submit_ready"] else "NOT YET"),
           "=" * 72, ""]
    for k, v in fl.items():
        if k.startswith("_"):
            continue
        out += ["--- %s ---" % k, str(v), ""]
    arts = _artifacts(idx, f.get("key"))
    if arts:
        out += ["--- Attachments (attach these to the report) ---", ""]
        for label, path, size in arts:
            out += ["  %-46s %s (%.0f KB)" % (label, path, size / 1024.0)]
        out += [""]
    if not fl["_submit_ready"]:
        out += ["!! " + fl["_blocker"], ""]
    out += [BANNER, ""]
    return "\n".join(out)


def export(findings, target, out_dir=None, quiet=False, exposure=None, capture_data=None):
    """Write ONE self-contained case file per finding — the artifact you actually submit.

    HackerOne takes one report per vulnerability. A single "all findings" paste gets split
    by triage, loses its evidence links, or is closed as a bundle, so the per-case file is
    the deliverable:

        case_01_<class>.md        complete submission: every H1 field, prefilled, plus this
                                  case's evidence list and its own data-exposure section
        case_01_<class>_form.txt  the same content in plain form-field order, for pasting
                                  into the H1 fields one at a time

    Each case file stands alone: it never references another finding's context.
    """
    import capture
    out_dir = out_dir or os.path.join(capture.shots_dir(), "hackerone")
    os.makedirs(out_dir, exist_ok=True)
    by_key = {}
    for r in exposure or []:
        by_key[r.get("finding")] = r
    written = []
    try:
        import exposure as expo
    except Exception:
        expo = None
    for i, f in enumerate(findings or [], 1):
        key = re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "finding").lower())
        md = os.path.join(out_dir, "case_%02d_%s.md" % (i, key))
        txt = os.path.join(out_dir, "case_%02d_%s_form.txt" % (i, key))
        body_md = render_markdown(f, target, i, exposure=by_key.get(key))
        txt_md = form_view(f, target, i)
        # Enforce the capture toggle at the WRITE BOUNDARY: the scanner's own evidence
        # string can carry part of the response, so a case file must not contain raw
        # personal data merely because the exposure section was minimized.
        if expo:
            body_md = expo.scrub(body_md, capture_data)
            txt_md = expo.scrub(txt_md, capture_data)
        with open(md, "w", encoding="utf-8") as fh:
            fh.write(body_md)
        with open(txt, "w", encoding="utf-8") as fh:
            fh.write(txt_md)
        written.append(md)
        if not quiet:
            print(form_view(f, target, i))

    idx = os.path.join(out_dir, "README.txt")
    with open(idx, "w", encoding="utf-8") as fh:
        fh.write("HackerOne case files — ONE CASE PER FILE\n\n%s\n\n" % BANNER)
        fh.write("Submit ONE case at a time. Fields to copy, in the order the H1 form asks:\n"
                 "Title, Weakness, Severity, CVSS, Affected asset, Description, Steps To\n"
                 "Reproduce, Proof of Concept, Impact, Remediation, References.\n\n")
        fh.write("%-8s %-34s %-9s %s\n" % ("case", "file", "ready", "title"))
        for i, f in enumerate(findings or [], 1):
            fl = h1_fields(f, target)
            key = re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "finding").lower())
            fh.write("%-8s %-34s %-9s %s\n"
                     % ("case_%02d" % i, "case_%02d_%s.md" % (i, key),
                        "YES" if fl["_submit_ready"] else "NOT YET",
                        str(fl["Title"])[:60]))
        fh.write("\nCases marked NOT YET are scanner signals that were not reproduced by\n"
                 "hand. Reproduce them first and capture the video/screenshot, then submit.\n")
    return written, idx


def _write_combined_DISABLED(findings, target, out_dir, exposure=None):
    """Retained only as a reference for the all-in-one layout.

    This is deliberately NOT called: a combined file is the wrong submission artifact (see
    the note in export()). Kept out of the code path so nobody wires it back in by accident.
    """
    combined = os.path.join(out_dir, "hackerone_triage.md")
    with open(combined, "w", encoding="utf-8") as fh:
        fh.write("# HackerOne triage — %s\n\n> %s\n\n"
                 "_Generated %s by Scan Suite+ h1_export. %d finding(s)._\n\n"
                 % (target, BANNER, datetime.datetime.now().strftime("%Y-%m-%d %H:%M"),
                    len(findings or [])))
        ready = sum(1 for i, f in enumerate(findings or [], 1)
                    if h1_fields(f, target)["_submit_ready"])
        fh.write("**Submit-ready: %d of %d.** Findings marked DO NOT SUBMIT YET are static "
                 "signals that were not reproduced — confirm them by hand first.\n\n"
                 % (ready, len(findings or [])))
        for i, f in enumerate(findings or [], 1):
            fl = h1_fields(f, target)
            fh.write("\n---\n\n## %d. %s\n\n" % (i, fl["Title"]))
            for k, v in fl.items():
                if k.startswith("_"):
                    continue
                fh.write("**%s:** %s\n\n" % (k, str(v).replace("\n", "\n> ")))
            arts = _artifacts(i, f.get("key"))
            if arts:
                fh.write("**Attachments**\n\n")
                for label, path, size in arts:
                    fh.write("- %s — `%s` (%.0f KB)\n" % (label, path, size / 1024.0))
                fh.write("\n")
            if not fl["_submit_ready"]:
                fh.write("> **DO NOT SUBMIT YET:** %s\n\n" % fl["_blocker"])
        # Exposed-data summary. States the capture mode and the policy, so a reviewer can
        # see at a glance whether this run recorded values (masked) or categories only.
        if exposure:
            from exposure import POLICY
            mode = "MASKED PROOF (capture on)" if any(r.get("capture") == "on"
                                                      for r in exposure) else \
                "CATEGORIES AND COUNTS ONLY (capture off)"
            fh.write("\n---\n\n## Data exposure evidence\n\n")
            fh.write("**Capture mode:** %s\n\n" % mode)
            fh.write("| finding | category | severity | matches | PII |\n|---|---|---|---|---|\n")
            for r in exposure:
                for e in r.get("exposures") or []:
                    fh.write("| %s | %s | %s | %d | %s |\n"
                             % (r.get("finding"), e.get("category"), e.get("severity"),
                                e.get("count", 0), "yes" if e.get("is_pii") else ""))
            adv = [r.get("advice") for r in exposure if r.get("advice")]
            if adv:
                fh.write("\n> **%s**\n" % adv[0])
            fh.write("\n> _%s_\n" % POLICY)
    written.append(combined)
    if not quiet:
        print("\nHackerOne triage (combined, cut-and-paste): %s" % combined)
    return written, idx


def scan_via_api(base, target, wait=600):
    """Run a web sweep through a running Scan Suite+ (source or exe) and return findings."""
    import urllib.request
    body = json.dumps({"mode": "web", "target": target, "deep": True,
                       "authorized": True}).encode()
    req = urllib.request.Request(base.rstrip("/") + "/api/scan", data=body,
                                 headers={"Content-Type": "application/json"})
    jid = json.loads(urllib.request.urlopen(req, timeout=60).read().decode())["job"]
    print("scan job %s started via %s" % (jid, base), flush=True)
    end = time.time() + wait
    while time.time() < end:
        time.sleep(5)
        d = json.loads(urllib.request.urlopen(base.rstrip("/") + "/api/job/" + jid,
                                             timeout=60).read().decode())
        if d.get("status") in ("done", "error"):
            return d.get("findings") or [], d
    return [], {}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--from-scan", default=None, help="base URL of a running Scan Suite+")
    ap.add_argument("--target", default=None, help="target to scan (with --from-scan)")
    ap.add_argument("--findings", default=None, help="path to a findings JSON")
    ap.add_argument("--demo", action="store_true")
    ap.add_argument("--out", default=None)
    a = ap.parse_args()

    if a.from_scan and a.target:
        findings, _job = scan_via_api(a.from_scan, a.target)
    elif a.findings:
        d = json.load(open(a.findings, encoding="utf-8"))
        findings = d.get("findings", d) if isinstance(d, dict) else d
    elif a.demo:
        findings = [{"key": "xss", "sev": "HIGH", "title": "Reflected input in response (possible XSS)",
                     "url": "https://shop.example/search?q=ss9f2a<\">'", "where": "param q",
                     "confidence": "verified", "cvss": 6.1, "rating": "MEDIUM", "cwe": "CWE-79",
                     "vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
                     "evidence": "marker returned unescaped in the response body",
                     "payload": "ss9f2a<\">'"}]
        a.target = a.target or "https://shop.example"
    else:
        print("nothing to do — pass --from-scan BASE --target URL, --findings FILE, or --demo")
        return 2

    target = a.target or "?"
    paths, idx = export(findings, target, out_dir=a.out)
    print("wrote %d HackerOne export(s) + %s" % (len(paths), os.path.basename(idx)))
    for p in paths:
        print("  ", p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
