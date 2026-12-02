# Missing baseline security headers

**Target:** `http://127.0.0.1:4280`  
**Severity:** LOW · **Confidence:** likely · **Finding 6 of 7**  
**Generated:** 2026-09-12 16:11 (Scan Suite+ — individual report)

### 6. [LOW] Missing baseline security headers
- Confidence: **likely**
- Where: `http://127.0.0.1:4280/` (response headers)
- CWE: CWE-693 (https://cwe.mitre.org/data/definitions/693.html)
- Evidence: `missing: strict-transport-security, content-security-policy, x-content-type-options, referrer-policy — affects 28 URL(s), e.g. http://127.0.0.1:4280/, http://127.0.0.1:4280/instructions.php, http://127.0.0.1:4280/setup.php, http://127.0.0.1:4280/vulnerabilities/brute/`
- Fix: Add HSTS, CSP, X-Content-Type-Options, Referrer-Policy, and frame-ancestors.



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
