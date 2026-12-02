# Scan Suite+ — start here

## What it is
One scanner for three surfaces: **web** (crawl, probes, API checks), **APK** (manifest
attack surface + secrets), and **source code** (secrets + dangerous sinks). It writes proof
artifacts next to itself and can export a HackerOne submission per finding.

## Run it
Double-click **`START-ScanSuitePlus.bat`**, or run `Scan-Suite-Plus.exe` directly.
The UI opens at `http://127.0.0.1:5000`.

## The two switches that matter
- **"I confirm I own these systems or have written authorization to test them."**
  Required. The API returns **403** on a web sweep without it — the checkbox is convenience,
  the 403 is the actual control.
- **"Capture exposed data (masked proof)."** Off by default.
  - **Off** — the scan reports *which categories* of data are exposed and *how many*
    (`email: 3`, `session_id: 1`). **No values are written anywhere.**
  - **On** — adds **masked proof** per match: a bounded prefix, the length, and a hash
    (`admi...ocal (19 chars, sha256 aa06cf496788)`). A full secret or personal record is
    never written, in any mode. Every generated file is scrubbed at the write boundary.
  - Why masked: HackerOne's disclosure guidelines say a report should not include
    third-party PII; program policies (GSA, USPS) forbid exfiltrating data outright.
    Proof of exposure is what triage needs — a second copy of the data is what gets a
    valid report closed.

## What a scan writes (`Screenshots/`)
- `NNN_<class>.png` + `index.html` — what the scanner saw, per finding
- `dossiers/` — per finding: affected code, exploit path, how to repeat, impact, fix
- `validation/` — a replay per finding: **VALIDATED / FIX CONFIRMED / NOT REPRODUCED**
- `video/scan_*.mp4` — the whole scan, frame by frame, plus `<ts>_exploits.html`
- `exposure/` — the exposed-data card(s) and `exposure.json`
- `hackerone/` — **one case file per finding**: `case_NN_<class>.md` (every H1 field
  prefilled), `case_NN_<class>_form.txt` (form-field order), `README.txt` (index with a
  `YES` / `NOT YET` submit-ready flag)
- `reports/finding_NN_<class>.md` + `.html` — **an individual report per finding.** A full
  scan writes one report per finding as well as the combined sweep report, so each
  vulnerability can be attached, emailed or filed on its own. `reports/README.txt` indexes
  them with severity.

**Submit one case at a time.** `NOT YET` means the scanner signalled it but nobody
reproduced it by hand — reproduce it, capture the video and screenshots, then submit.

## Check it is healthy
`http://127.0.0.1:5000/api/selftest` — expect exit 0 and 34 PASS / 0 FAIL
(CVSS anchors, every pattern compiles, the finding catalogue).
`python exposure.py --selftest` — 13 checks, including "capture OFF stores no values" and
"capture ON still stores no raw secret".

## Honest limits
- Findings are **indicators**, not confirmed vulnerabilities. Reproduce before reporting.
- **No JavaScript/DOM rendering** — a single-page app is invisible to the crawler.
- No interactive proxy or request editing.
- Accuracy is measured, not claimed: see `BBH-VS-SS-PLUS.md` (head-to-head against
  BugBountyHunter) for the current numbers on two lab targets.
