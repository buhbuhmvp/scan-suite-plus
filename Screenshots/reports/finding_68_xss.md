# Reflected input in response (possible XSS)

**Target:** `http://127.0.0.1:8138/xss?name=test`  
**Severity:** HIGH · **Confidence:** verified · **Finding 68 of 88**  
**Generated:** 2026-09-13 09:40 (Scan Suite+ — individual report)

### 68. [HIGH] Reflected input in response (possible XSS)
- Confidence: **verified** (confirmed by an active test)
- Where: `http://127.0.0.1:8138/xss?name=ss9301n5%3C%22%27%3E` (param name)
- CVSS v3.1: **6.1 MEDIUM**  (`CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N`)
- Attack path: Run script in a victim's session
- CWE: CWE-79 (https://cwe.mitre.org/data/definitions/79.html)
- Evidence: `raw reflection: ...ref='/'>challenges</a></p><div class='card bad'><b>Reflected XSS - raw echo</b><h2>Hello, ss9301n5<"'></h2><form method='get' action='/xss'><input name='name' placeholder='your name'><button...`
- Fix: Context-encode output and validate input; add a Content-Security-Policy.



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


## Evidence

This finding's capture card, dossier, validation proof and HackerOne case file are in the `Screenshots` folder beside the app.
