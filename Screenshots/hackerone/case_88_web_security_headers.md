# Protection Mechanism Failure on 127.0.0.1:8138

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | Protection Mechanism Failure on 127.0.0.1:8138 |
| **Weakness** | CWE-693 — Protection Mechanism Failure |
| **Severity** | Low (scanner severity (no CVSS score for this class — hygiene finding)) |
| **CVSS v3.1** | not scored |
| **Affected asset / endpoint** | http://127.0.0.1:8138/xss?name=test |
| **Description** | Missing baseline security headers<br><br>Detection: Detected by the probe described in the evidence section; see the confidence field for whether an active test confirmed it or it is a static observation. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:8138/xss?name=test`<br>2. Observe the response described in the Proof of Concept.<br>3. Repeat with the same request to confirm it is stable (a one-off is not a finding).<br>4. Reproduce with the request shown below.<br>5. Compare against the baseline response. |
| **Proof of Concept** | ```http<br>GET http://127.0.0.1:8138/xss?name=test HTTP/1.1<br>Host: 127.0.0.1:8138<br>User-Agent: (your client)<br>```<br><br>Observed: missing: strict-transport-security, content-security-policy, x-content-type-options, referrer-policy — affects 11 URL(s), e.g. http://127.0.0.1:8138/xss?name=test, http://127.0.0.1:8138/, http://127.0.0.1:8138/sqli, http://127.0.0.1:8138/sqli_union |
| **Impact** | Assess from the severity rating below and the data the endpoint can reach. |
| **Remediation** | Add HSTS, CSP, X-Content-Type-Options, Referrer-Policy, and frame-ancestors. |
| **References** | https://cwe.mitre.org/data/definitions/693.html · https://owasp.org/www-project-top-ten/ |

## Description

Missing baseline security headers

Detection: Detected by the probe described in the evidence section; see the confidence field for whether an active test confirmed it or it is a static observation.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:8138/xss?name=test`
2. Observe the response described in the Proof of Concept.
3. Repeat with the same request to confirm it is stable (a one-off is not a finding).
4. Reproduce with the request shown below.
5. Compare against the baseline response.

## Proof of Concept

```http
GET http://127.0.0.1:8138/xss?name=test HTTP/1.1
Host: 127.0.0.1:8138
User-Agent: (your client)
```

Observed: missing: strict-transport-security, content-security-policy, x-content-type-options, referrer-policy — affects 11 URL(s), e.g. http://127.0.0.1:8138/xss?name=test, http://127.0.0.1:8138/, http://127.0.0.1:8138/sqli, http://127.0.0.1:8138/sqli_union

## Impact

Assess from the severity rating below and the data the endpoint can reach.

## Remediation

Add HSTS, CSP, X-Content-Type-Options, Referrer-Policy, and frame-ancestors.

## References

https://cwe.mitre.org/data/definitions/693.html · https://owasp.org/www-project-top-ten/

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Evidence dossier (HTML) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\dossiers\88_web_security_headers.html` | 8 KB |
| Full-scan video (proof of verification) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\scan_20260913_0939.mp4` | 442 KB |
| Exploit-code HTML captured by the scan | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\20260913_0939_exploits.html` | 2 KB |

_Attach the video and the screenshots. A triage reviewer verifies the reproduction themselves, and the full-scan video shows the scanner's own view of every step._

---

**DO NOT SUBMIT YET:** Confidence is 'likely' — a static observation. Confirm it by hand before submitting; do not send unverified findings.

_Generated 2026-09-13 09:40 by Scan Suite+ h1_export (finding #88, scanner confidence: likely)._