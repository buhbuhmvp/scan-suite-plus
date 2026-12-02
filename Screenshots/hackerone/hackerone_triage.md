# HackerOne triage — http://127.0.0.1:8138

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

_Generated 2026-09-12 15:19 by Scan Suite+ h1_export. 3 finding(s)._

**Submit-ready: 2 of 3.** Findings marked DO NOT SUBMIT YET are static signals that were not reproduced — confirm them by hand first.


---

## 1. Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') on 127.0.0.1:8138

**Title:** Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') on 127.0.0.1:8138

**Weakness:** CWE-79 — Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')

**Severity:** Medium (CVSS 6.1 falls in the Medium band)

**CVSS v3.1:** 6.1 MEDIUM CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N

**Affected asset / endpoint:** http://127.0.0.1:8138/xss?name=sscz5rjj%3C%22%27%3E

**Description:** Input from the request is copied into the HTML response without encoding, so the browser treats attacker-controlled text as markup.
> 
> Detection: A marker containing characters that survive no encoding transform (ss<rand><">') was sent in the parameter. The response contained that marker RAW, which escaped output could never do. A reflected payload into an HTML context is the flaw; the marker is benign by design.

**Steps To Reproduce:** 1. Open the affected asset: `http://127.0.0.1:8138/xss?name=sscz5rjj%3C%22%27%3E`
> 2. Send the parameter with this value: `sscz5rjj<"'>`
> 3. Observe the response described in the Proof of Concept.
> 4. Repeat with the same request to confirm it is stable (a one-off is not a finding).
> 5. Request the affected URL with the parameter set to the PoC value.
> 6. View source (not the rendered page) and search for the marker text.
> 7. It appears as literal markup characters rather than &lt;/&gt; entities — that is the flaw.

**Proof of Concept:** ```http
> GET http://127.0.0.1:8138/xss?name=sscz5rjj%3C%22%27%3E HTTP/1.1
> Host: 127.0.0.1:8138
> User-Agent: (your client)
> ```
> 
> Payload sent (benign marker):
> ```
> sscz5rjj<"'>
> ```
> 
> Observed: raw reflection: ...ref='/'>challenges</a></p><div class='card bad'><b>Reflected XSS - raw echo</b><h2>Hello, sscz5rjj<"'></h2><form method='get' action='/xss'><input name='name' placeholder='your name'><button...

**Impact:** Script runs in the victim's browser with the site's origin: session cookies and CSRF tokens can be read, requests forged as the user, the login form replaced to harvest credentials, and internal pages fetched. A reflected parameter needs a victim to click a crafted link; a stored parameter fires for everyone who views the page.

**Remediation:** Context-encode output and validate input; add a Content-Security-Policy.

**References:** https://cwe.mitre.org/data/definitions/79.html · https://owasp.org/www-project-top-ten/

**Attachments**

- Validation proof (HTML) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\01_xss.html` (6 KB)
- Validation proof (PNG) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\01_xss.png` (75 KB)
- Evidence dossier (HTML) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\dossiers\01_xss.html` (14 KB)
- Full-scan video (proof of verification) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\scan_20260912_1519.mp4` (298 KB)
- Exploit-code HTML captured by the scan — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\20260912_1519_exploits.html` (1 KB)


---

## 2. Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') on 127.0.0.1:8138

**Title:** Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') on 127.0.0.1:8138

**Weakness:** CWE-89 — Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')

**Severity:** Critical (CVSS 9.8 falls in the Critical band)

**CVSS v3.1:** 9.8 CRITICAL CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H

**Affected asset / endpoint:** http://127.0.0.1:8138/sqli_union?q=%27

**Description:** A parameter is concatenated into a database query, so the database engine parses user text as SQL.
> 
> Detection: A single quote plus a comment/'or' pattern was appended to the parameter. The response then contained a database error that was NOT present in the baseline for that page (induced, not pre-existing), which only happens when the engine is parsing our text as SQL.

**Steps To Reproduce:** 1. Open the affected asset: `http://127.0.0.1:8138/sqli_union?q=%27`
> 2. Send the parameter with this value: `'`
> 3. Observe the response described in the Proof of Concept.
> 4. Repeat with the same request to confirm it is stable (a one-off is not a finding).
> 5. Request the URL with the parameter ending in a single quote: <param>=test'
> 6. Compare with the same request without the quote.
> 7. The quote version returns a new database error / different result set; a UNION-style payload can change which columns are returned.

**Proof of Concept:** ```http
> GET http://127.0.0.1:8138/sqli_union?q=%27 HTTP/1.1
> Host: 127.0.0.1:8138
> User-Agent: (your client)
> ```
> 
> Payload sent (benign marker):
> ```
> '
> ```
> 
> Observed: induced DB error: 'unrecognized token:'

**Impact:** Read of any table the application's database user can see — user tables, password hashes, tokens, customer records; with stacked writes, modification or deletion of data; in some engines file read and command execution. This is the top-severity web class because one endpoint usually means the whole database.

**Remediation:** Use parameterized queries; never concatenate input into SQL.

**References:** https://cwe.mitre.org/data/definitions/89.html · https://owasp.org/www-project-top-ten/

**Attachments**

- Validation proof (HTML) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\02_sqli.html` (6 KB)
- Validation proof (PNG) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\02_sqli.png` (72 KB)
- Evidence dossier (HTML) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\dossiers\02_sqli.html` (13 KB)
- Full-scan video (proof of verification) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\scan_20260912_1519.mp4` (298 KB)
- Exploit-code HTML captured by the scan — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\20260912_1519_exploits.html` (1 KB)


---

## 3. Protection Mechanism Failure on 127.0.0.1:8138

**Title:** Protection Mechanism Failure on 127.0.0.1:8138

**Weakness:** CWE-693 — Protection Mechanism Failure

**Severity:** Low (scanner severity (no CVSS score for this class — hygiene finding))

**CVSS v3.1:** not scored

**Affected asset / endpoint:** http://127.0.0.1:8138/

**Description:** Missing baseline security headers
> 
> Detection: Detected by the probe described in the evidence section; see the confidence field for whether an active test confirmed it or it is a static observation.

**Steps To Reproduce:** 1. Open the affected asset: `http://127.0.0.1:8138/`
> 2. Observe the response described in the Proof of Concept.
> 3. Repeat with the same request to confirm it is stable (a one-off is not a finding).
> 4. Reproduce with the request shown below.
> 5. Compare against the baseline response.

**Proof of Concept:** ```http
> GET http://127.0.0.1:8138/ HTTP/1.1
> Host: 127.0.0.1:8138
> User-Agent: (your client)
> ```
> 
> Observed: missing: strict-transport-security, content-security-policy, x-content-type-options, referrer-policy — affects 10 URL(s), e.g. http://127.0.0.1:8138/, http://127.0.0.1:8138/sqli, http://127.0.0.1:8138/sqli_union, http://127.0.0.1:8138/xss

**Impact:** Assess from the severity rating below and the data the endpoint can reach.

**Remediation:** Add HSTS, CSP, X-Content-Type-Options, Referrer-Policy, and frame-ancestors.

**References:** https://cwe.mitre.org/data/definitions/693.html · https://owasp.org/www-project-top-ten/

**Attachments**

- Validation proof (HTML) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\03_web_security_headers.html` (4 KB)
- Validation proof (PNG) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\03_web_security_headers.png` (66 KB)
- Evidence dossier (HTML) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\dossiers\03_web_security_headers.html` (8 KB)
- Full-scan video (proof of verification) — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\scan_20260912_1519.mp4` (298 KB)
- Exploit-code HTML captured by the scan — `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\20260912_1519_exploits.html` (1 KB)

> **DO NOT SUBMIT YET:** Confidence is 'likely' — a static observation. Confirm it by hand before submitting; do not send unverified findings.

