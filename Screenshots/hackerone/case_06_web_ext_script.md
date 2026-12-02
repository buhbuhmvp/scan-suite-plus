# Inclusion of Functionality from Untrusted Control Sphere on 127.0.0.1:4280

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | Inclusion of Functionality from Untrusted Control Sphere on 127.0.0.1:4280 |
| **Weakness** | CWE-829 — Inclusion of Functionality from Untrusted Control Sphere |
| **Severity** | Medium (scanner severity (no CVSS score for this class — hygiene finding)) |
| **CVSS v3.1** | not scored |
| **Affected asset / endpoint** | http://127.0.0.1:4280/vulnerabilities/captcha/ |
| **Description** | Page loads script(s) from an external domain<br><br>Detection: Detected by the probe described in the evidence section; see the confidence field for whether an active test confirmed it or it is a static observation. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:4280/vulnerabilities/captcha/`<br>2. Observe the response described in the Proof of Concept.<br>3. Repeat with the same request to confirm it is stable (a one-off is not a finding).<br>4. Reproduce with the request shown below.<br>5. Compare against the baseline response. |
| **Proof of Concept** | ```http<br>GET http://127.0.0.1:4280/vulnerabilities/captcha/ HTTP/1.1<br>Host: 127.0.0.1:4280<br>User-Agent: (your client)<br>```<br><br>Observed: third-party scripts: https://www.google.com/recaptcha/api.js — affects 1 URL(s), e.g. http://127.0.0.1:4280/vulnerabilities/captcha/ |
| **Impact** | Assess from the severity rating below and the data the endpoint can reach. |
| **Remediation** | Verify every third-party script; use SRI and a CSP allowlist. |
| **References** | https://cwe.mitre.org/data/definitions/829.html · https://owasp.org/www-project-top-ten/ |

## Description

Page loads script(s) from an external domain

Detection: Detected by the probe described in the evidence section; see the confidence field for whether an active test confirmed it or it is a static observation.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:4280/vulnerabilities/captcha/`
2. Observe the response described in the Proof of Concept.
3. Repeat with the same request to confirm it is stable (a one-off is not a finding).
4. Reproduce with the request shown below.
5. Compare against the baseline response.

## Proof of Concept

```http
GET http://127.0.0.1:4280/vulnerabilities/captcha/ HTTP/1.1
Host: 127.0.0.1:4280
User-Agent: (your client)
```

Observed: third-party scripts: https://www.google.com/recaptcha/api.js — affects 1 URL(s), e.g. http://127.0.0.1:4280/vulnerabilities/captcha/

## Impact

Assess from the severity rating below and the data the endpoint can reach.

## Remediation

Verify every third-party script; use SRI and a CSP allowlist.

## References

https://cwe.mitre.org/data/definitions/829.html · https://owasp.org/www-project-top-ten/

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\06_web_ext_script.html` | 5 KB |
| Validation proof (PNG) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\06_web_ext_script.png` | 50 KB |
| Evidence dossier (HTML) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\dossiers\06_web_ext_script.html` | 10 KB |
| Full-scan video (proof of verification) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\scan_20260912_1610.mp4` | 310 KB |
| Exploit-code HTML captured by the scan | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\20260912_1610_exploits.html` | 2 KB |

_Attach the video and the screenshots. A triage reviewer verifies the reproduction themselves, and the full-scan video shows the scanner's own view of every step._

---

**DO NOT SUBMIT YET:** Confidence is 'likely' — a static observation. Confirm it by hand before submitting; do not send unverified findings.

_Generated 2026-09-12 16:11 by Scan Suite+ h1_export (finding #6, scanner confidence: likely)._