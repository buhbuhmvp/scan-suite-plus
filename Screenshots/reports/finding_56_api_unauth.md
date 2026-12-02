# API endpoint answered without credentials

**Target:** `http://127.0.0.1:8138/xss?name=test`  
**Severity:** HIGH · **Confidence:** likely · **Finding 56 of 88**  
**Generated:** 2026-09-13 09:40 (Scan Suite+ — individual report)

### 56. [HIGH] API endpoint answered without credentials
- Confidence: **likely**
- Where: `http://127.0.0.1:8138/xss?name=test/.well-known/openid-configuration` (response)
- CVSS v3.1: **8.2 HIGH**  (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N`)
- Attack path: Read/write data without credentials
- CWE: CWE-306 (https://cwe.mitre.org/data/definitions/306.html)
- Evidence: `content returned without credentials (1859 bytes)`
- Fix: Require authentication on every data endpoint; deny by default.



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
