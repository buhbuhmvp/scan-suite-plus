# Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') on 127.0.0.1:4280

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') on 127.0.0.1:4280 |
| **Weakness** | CWE-89 — Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection') |
| **Severity** | Critical (CVSS 9.8 falls in the Critical band) |
| **CVSS v3.1** | 9.8 CRITICAL CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H |
| **Affected asset / endpoint** | http://127.0.0.1:4280/vulnerabilities/brute/?Login=Login&username=%27 |
| **Description** | A parameter is concatenated into a database query, so the database engine parses user text as SQL.<br><br>Detection: A single quote plus a comment/'or' pattern was appended to the parameter. The response then contained a database error that was NOT present in the baseline for that page (induced, not pre-existing), which only happens when the engine is parsing our text as SQL. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:4280/vulnerabilities/brute/?Login=Login&username=%27`<br>2. Send the parameter with this value: `'`<br>3. Observe the response described in the Proof of Concept.<br>4. Repeat with the same request to confirm it is stable (a one-off is not a finding).<br>5. Request the URL with the parameter ending in a single quote: <param>=test'<br>6. Compare with the same request without the quote.<br>7. The quote version returns a new database error / different result set; a UNION-style payload can change which columns are returned. |
| **Proof of Concept** | ```http<br>GET http://127.0.0.1:4280/vulnerabilities/brute/?Login=Login&username=%27 HTTP/1.1<br>Host: 127.0.0.1:4280<br>User-Agent: (your client)<br>```<br><br>Payload sent (benign marker):<br>```<br>'<br>```<br><br>Observed: induced DB error: 'You have an error in your [db_error REDACTED - capture off]' |
| **Impact** | Read of any table the application's database user can see — user tables, password hashes, tokens, customer records; with stacked writes, modification or deletion of data; in some engines file read and command execution. This is the top-severity web class because one endpoint usually means the whole database. |
| **Remediation** | Use parameterized queries; never concatenate input into SQL. |
| **References** | https://cwe.mitre.org/data/definitions/89.html · https://owasp.org/www-project-top-ten/ |

## Description

A parameter is concatenated into a database query, so the database engine parses user text as SQL.

Detection: A single quote plus a comment/'or' pattern was appended to the parameter. The response then contained a database error that was NOT present in the baseline for that page (induced, not pre-existing), which only happens when the engine is parsing our text as SQL.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:4280/vulnerabilities/brute/?Login=Login&username=%27`
2. Send the parameter with this value: `'`
3. Observe the response described in the Proof of Concept.
4. Repeat with the same request to confirm it is stable (a one-off is not a finding).
5. Request the URL with the parameter ending in a single quote: <param>=test'
6. Compare with the same request without the quote.
7. The quote version returns a new database error / different result set; a UNION-style payload can change which columns are returned.

## Proof of Concept

```http
GET http://127.0.0.1:4280/vulnerabilities/brute/?Login=Login&username=%27 HTTP/1.1
Host: 127.0.0.1:4280
User-Agent: (your client)
```

Payload sent (benign marker):
```
'
```

Observed: induced DB error: 'You have an error in your [db_error REDACTED - capture off]'

## Impact

Read of any table the application's database user can see — user tables, password hashes, tokens, customer records; with stacked writes, modification or deletion of data; in some engines file read and command execution. This is the top-severity web class because one endpoint usually means the whole database.

## Remediation

Use parameterized queries; never concatenate input into SQL.

## References

https://cwe.mitre.org/data/definitions/89.html · https://owasp.org/www-project-top-ten/

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\01_sqli.html` | 5 KB |
| Validation proof (PNG) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\01_sqli.png` | 51 KB |
| Evidence dossier (HTML) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\dossiers\01_sqli.html` | 12 KB |
| Data-exposure evidence (redacted) (PNG) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\exposure\01_sqli.png` | 31 KB |
| Full-scan video (proof of verification) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\scan_20260912_1610.mp4` | 310 KB |
| Exploit-code HTML captured by the scan | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\20260912_1610_exploits.html` | 2 KB |

_Attach the video and the screenshots. A triage reviewer verifies the reproduction themselves, and the full-scan video shows the scanner's own view of every step._

## Data exposure

**Capture mode:** CATEGORIES AND COUNTS ONLY (capture off)

| category | severity | matches | PII |
|---|---|---|---|
| db_error | MEDIUM | 1 |  |

> _AUTHORIZED SCOPE ONLY. Proof of exposure is captured in MINIMIZED, REDACTED form: HackerOne's disclosure guidelines say a report should not include third-party PII, and many program policies forbid data exfiltration outright (e.g. 'do not exfiltrate any data under any circumstances' — USPS VDP). If you encounter live PII or credentials: stop testing that surface, report promptly, and keep only what proves the issue._

_Generated 2026-09-12 16:11 by Scan Suite+ h1_export (finding #1, scanner confidence: verified)._