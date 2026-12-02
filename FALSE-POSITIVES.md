# False-positive suppression in Scan Suite+

A scanner that cries wolf is worse than no scanner: you stop reading the report.
This is what the web sweep does so that a finding in the output means something
actually happened.

## Confidence levels

| Level | Meaning | Reaches the report? |
|---|---|---|
| `verified` | An active test confirmed it — a raw (unescaped) reflection, an induced database error, our own command marker returned, real file content, an observed header | Yes |
| `likely` | A static observation of the response or page source | Yes |
| everything else | `escaped`, `pre-existing`, `reflected`, `lead`, `empty`, `login-wall` | **No — dropped before reporting** |

Findings that are dropped are counted, and the summary line is written into the
report (`false-positive filter dropped: …`) so you can see the filter working.

## The baseline (the single biggest FP source)

Before any probing, the scanner requests **three random paths** and records
status, length and body hash. That gives it the server's "no such page" answer.

If the server answers the same way for all of them — a 200 with the home page, a
200 with an empty shell, a custom "not found" page returning 200 — it is marked
**catch-all**, and every later hit must differ in *content*, not just status.
This is what prevents a soft-404 server from manufacturing hundreds of "found
directory" findings. `Screenshots/` still gives you the evidence either way.

A random **parameter value** is also fetched, and used as the reference body for
injection comparisons.

## Per-check rules

**XSS — reflection, not keywords.** The token is `ss<rand><">'`. Because it
contains `<`, `"`, `'`, an HTML-**escaped** echo can never contain it literally.
A match therefore means the server echoed our markup raw (`verified`). An escaped
echo is recorded as `escaped` and dropped — that is the difference between
`/xss` and `/xss_fixed` in a lab.

**SQL injection — must be induced.** A lone `'` is sent and the response is
searched for database error signatures (MySQL, PostgreSQL, SQLite, MSSQL, Oracle,
PDO, JDBC, Hibernate, SQLSTATE). If the same signature already appears in the
baseline response, the finding is dropped as `pre-existing`. Pages that merely
contain the word `SELECT` are not SQL injection — that rule is gone.

**Command injection — marker must be output.** A random marker is echoed only if
a command ran. Critically, if the response contains **our payload text** (raw or
HTML-escaped), the marker is there because the server reflected our input —
recorded as `reflected` and dropped. This exact case was caught by the FP test
against a reflected-input page.

**Path traversal — real file content required.** `/etc/passwd`, `/etc/shadow`,
`win.ini`, `.env`, private keys, `.git/config`, `htpasswd`, SQL dumps: a
signature of *content* must match. Returning HTTP 200 is not traversal.

**SSTI — arithmetic must be new.** `{{7*7}}` must produce `49` that was not
already in the reference body.

**Open redirect — header required.** The off-site host must appear in `Location`.

**Unauthenticated API access — must look like data.** A 200 alone is not enough:
a login form, a "sign in" page, an `unauthorized`/`forbidden` body, or a
response under 40 bytes is dropped as `login-wall`/`empty`. JSON or a document
body counts as `verified`.

**Verbose errors — must be new.** Stack traces and DB errors are compared against
the baseline; if they are there without our input, they are not our finding.

**Version banners** only count when nothing else was found on that endpoint.

## Dedupe and aggregation

- **Content-hash dedupe**: the same body reached through 50 URLs is one finding.
- **Per-key aggregation**: ten pages missing a CSP header become **one** finding
  listing the affected URLs, not ten report lines.
- **Path findings are facts, not vulnerabilities**: discovered paths live in the
  report's path table. A path only becomes a *finding* if its status suggests
  something protected or broken (401/403/500/503). This is why a clean lab sweep
  can discover paths and still report no findings for them.

## How this is verified, not just claimed

- `selftest.py` — 17 assertions on this logic alone (escaped output rejected,
  pre-existing errors rejected, reflected payload rejected, 200-is-not-traversal,
  login page rejected, dedupe enforced). Exposed in the UI as **🩺 Self-test**.
- `fp_test.py` — runs the sweep against a lab that serves **both vulnerable and
  fixed versions** of each challenge and asserts the fixed ones stay clean. It
  also prints what the naive keyword/status rules *would* have reported on those
  same fixed pages, so the reduction is visible.

Last run of `fp_test.py` against VulnLab:

```
OK  /xss          expected=finding got=xss          raw echo — vulnerable
OK  /xss_fixed    expected=clean   got=none         html-escaped — fixed
OK  /sqli         expected=finding got=sqli         concatenated SQL — vulnerable
OK  /sqli_fixed   expected=clean   got=none         parameterized — fixed
OK  /stored       expected=clean   got=none         no reflection on GET
OK  /stored_fixed expected=clean   got=none         escaped stored — fixed
```
…while the naive rules would have reported LFI on all six, SQLi on two, and XSS on
one of the *fixed* pages.

## What is still inherently noisy

- **Page indicators** (third-party scripts, missing security headers, external
  form actions) are static observations — true statements that may be intentional
  and low-impact. They are labelled `likely` for that reason.
- **Version banners** are weak signal and only reported when nothing better was
  found on the endpoint.
- **Encrypted/packed content** (high-entropy DEX, base64 blobs) can only be
  flagged as "review this in a sandbox" — never confirmed offline.
