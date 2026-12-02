# Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') on 127.0.0.1:8138

> AUTHORIZED SCOPE ONLY — submit only for targets covered by the program's policy and only after you have reproduced the issue yourself. Never submit a scanner guess.

| HackerOne field | Value |
|---|---|
| **Title** | Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') on 127.0.0.1:8138 |
| **Weakness** | CWE-79 — Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting') |
| **Severity** | Medium (CVSS 6.1 falls in the Medium band) |
| **CVSS v3.1** | 6.1 MEDIUM CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N |
| **Affected asset / endpoint** | http://127.0.0.1:8138/xss?name=ssapwa8v%3C%22%27%3E |
| **Description** | Input from the request is copied into the HTML response without encoding, so the browser treats attacker-controlled text as markup.<br><br>Detection: A marker containing characters that survive no encoding transform (ss<rand><">') was sent in the parameter. The response contained that marker RAW, which escaped output could never do. A reflected payload into an HTML context is the flaw; the marker is benign by design. |
| **Steps To Reproduce** | 1. Open the affected asset: `http://127.0.0.1:8138/xss?name=ssapwa8v%3C%22%27%3E`<br>2. Send the parameter with this value: `ssapwa8v<"'>`<br>3. Observe the response described in the Proof of Concept.<br>4. Repeat with the same request to confirm it is stable (a one-off is not a finding).<br>5. Request the affected URL with the parameter set to the PoC value.<br>6. View source (not the rendered page) and search for the marker text.<br>7. It appears as literal markup characters rather than &lt;/&gt; entities — that is the flaw. |
| **Proof of Concept** | ```http<br>GET http://127.0.0.1:8138/xss?name=ssapwa8v%3C%22%27%3E HTTP/1.1<br>Host: 127.0.0.1:8138<br>User-Agent: (your client)<br>```<br><br>Payload sent (benign marker):<br>```<br>ssapwa8v<"'><br>```<br><br>Observed: raw reflection: ...e'>live stream</a></b></p><div class='card bad'><b>Reflected XSS - raw echo</b><h2>Hello, ssapwa8v<"'></h2><form method='get' action='/xss'><input name='name' placeholder='your name'><button... |
| **Impact** | Script runs in the victim's browser with the site's origin: session cookies and CSRF tokens can be read, requests forged as the user, the login form replaced to harvest credentials, and internal pages fetched. A reflected parameter needs a victim to click a crafted link; a stored parameter fires for everyone who views the page. |
| **Remediation** | Context-encode output and validate input; add a Content-Security-Policy. |
| **References** | https://cwe.mitre.org/data/definitions/79.html · https://owasp.org/www-project-top-ten/ |

## Description

Input from the request is copied into the HTML response without encoding, so the browser treats attacker-controlled text as markup.

Detection: A marker containing characters that survive no encoding transform (ss<rand><">') was sent in the parameter. The response contained that marker RAW, which escaped output could never do. A reflected payload into an HTML context is the flaw; the marker is benign by design.

## Steps To Reproduce

1. Open the affected asset: `http://127.0.0.1:8138/xss?name=ssapwa8v%3C%22%27%3E`
2. Send the parameter with this value: `ssapwa8v<"'>`
3. Observe the response described in the Proof of Concept.
4. Repeat with the same request to confirm it is stable (a one-off is not a finding).
5. Request the affected URL with the parameter set to the PoC value.
6. View source (not the rendered page) and search for the marker text.
7. It appears as literal markup characters rather than &lt;/&gt; entities — that is the flaw.

## Proof of Concept

```http
GET http://127.0.0.1:8138/xss?name=ssapwa8v%3C%22%27%3E HTTP/1.1
Host: 127.0.0.1:8138
User-Agent: (your client)
```

Payload sent (benign marker):
```
ssapwa8v<"'>
```

Observed: raw reflection: ...e'>live stream</a></b></p><div class='card bad'><b>Reflected XSS - raw echo</b><h2>Hello, ssapwa8v<"'></h2><form method='get' action='/xss'><input name='name' placeholder='your name'><button...

## Impact

Script runs in the victim's browser with the site's origin: session cookies and CSRF tokens can be read, requests forged as the user, the login form replaced to harvest credentials, and internal pages fetched. A reflected parameter needs a victim to click a crafted link; a stored parameter fires for everyone who views the page.

## Remediation

Context-encode output and validate input; add a Content-Security-Policy.

## References

https://cwe.mitre.org/data/definitions/79.html · https://owasp.org/www-project-top-ten/

## Evidence / attachments

| artifact | file | size |
|---|---|---|
| Validation proof (HTML) | `F:\Projects\Scan Suite+\Screenshots\validation\01_xss.html` | 7 KB |
| Validation proof (PNG) | `F:\Projects\Scan Suite+\Screenshots\validation\01_xss.png` | 75 KB |
| Evidence dossier (HTML) | `F:\Projects\Scan Suite+\Screenshots\dossiers\01_xss.html` | 14 KB |
| Full-scan video (proof of verification) | `F:\Projects\Scan Suite+\Screenshots\video\scan_20260930_2144.mp4` | 235 KB |
| Exploit-code HTML captured by the scan | `F:\Projects\Scan Suite+\Screenshots\video\20260930_2144_exploits.html` | 1 KB |

_Attach the video and the screenshots. A triage reviewer verifies the reproduction themselves, and the full-scan video shows the scanner's own view of every step._

_Generated 2026-09-30 21:45 by Scan Suite+ h1_export (finding #1, scanner confidence: verified)._