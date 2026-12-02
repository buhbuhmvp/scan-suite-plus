# Exposure of Sensitive Information to an Unauthorized Actor on 127.0.0.1:8138

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | Exposure of Sensitive Information to an Unauthorized Actor on 127.0.0.1:8138 |
| **Weakness** | CWE-200 — Exposure of Sensitive Information to an Unauthorized Actor |
| **Severity** | Medium (scanner severity (no CVSS score for this class — hygiene finding)) |
| **CVSS v3.1** | not scored |
| **Affected asset / endpoint** | http://127.0.0.1:8138/xss?name=test/graphql |
| **Description** | API documentation exposed<br><br>Detection: Detected by the probe described in the evidence section; see the confidence field for whether an active test confirmed it or it is a static observation. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:8138/xss?name=test/graphql`<br>2. Observe the response described in the Proof of Concept.<br>3. Repeat with the same request to confirm it is stable (a one-off is not a finding).<br>4. Reproduce with the request shown below.<br>5. Compare against the baseline response. |
| **Proof of Concept** | ```http<br>GET http://127.0.0.1:8138/xss?name=test/graphql HTTP/1.1<br>Host: 127.0.0.1:8138<br>User-Agent: (your client)<br>```<br><br>Observed: API documentation/schema reachable (status 200) |
| **Impact** | Assess from the severity rating below and the data the endpoint can reach. |
| **Remediation** | Restrict API docs to authorized networks/users. |
| **References** | https://cwe.mitre.org/data/definitions/200.html · https://owasp.org/www-project-top-ten/ |

## Description

API documentation exposed

Detection: Detected by the probe described in the evidence section; see the confidence field for whether an active test confirmed it or it is a static observation.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:8138/xss?name=test/graphql`
2. Observe the response described in the Proof of Concept.
3. Repeat with the same request to confirm it is stable (a one-off is not a finding).
4. Reproduce with the request shown below.
5. Compare against the baseline response.

## Proof of Concept

```http
GET http://127.0.0.1:8138/xss?name=test/graphql HTTP/1.1
Host: 127.0.0.1:8138
User-Agent: (your client)
```

Observed: API documentation/schema reachable (status 200)

## Impact

Assess from the severity rating below and the data the endpoint can reach.

## Remediation

Restrict API docs to authorized networks/users.

## References

https://cwe.mitre.org/data/definitions/200.html · https://owasp.org/www-project-top-ten/

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\11_api_docs.html` | 5 KB |
| Validation proof (PNG) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\validation\11_api_docs.png` | 63 KB |
| Evidence dossier (HTML) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\dossiers\11_api_docs.html` | 8 KB |
| Full-scan video (proof of verification) | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\scan_20260913_0939.mp4` | 442 KB |
| Exploit-code HTML captured by the scan | `C:\Users\voodo\Desktop\Scan Suite+\Screenshots\video\20260913_0939_exploits.html` | 2 KB |

_Attach the video and the screenshots. A triage reviewer verifies the reproduction themselves, and the full-scan video shows the scanner's own view of every step._

_Generated 2026-09-13 09:40 by Scan Suite+ h1_export (finding #11, scanner confidence: verified)._