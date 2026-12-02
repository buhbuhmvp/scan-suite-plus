# Page loads script(s) from an external domain

**Target:** `http://127.0.0.1:4280`  
**Severity:** MEDIUM · **Confidence:** likely · **Finding 5 of 7**  
**Generated:** 2026-09-12 16:11 (Scan Suite+ — individual report)

### 5. [MEDIUM] Page loads script(s) from an external domain
- Confidence: **likely**
- Where: `http://127.0.0.1:4280/vulnerabilities/captcha/` (script tags)
- CWE: CWE-829 (https://cwe.mitre.org/data/definitions/829.html)
- Evidence: `third-party scripts: https://www.google.com/recaptcha/api.js — affects 1 URL(s), e.g. http://127.0.0.1:4280/vulnerabilities/captcha/`
- Fix: Verify every third-party script; use SRI and a CSP allowlist.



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
