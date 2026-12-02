# HackerOne submissions: one case at a time, and the data-capture toggle

## The submission unit is ONE case

Every scan writes a **self-contained case file per finding**:

```
Screenshots/hackerone/case_01_xss.md        complete submission — every H1 field prefilled
Screenshots/hackerone/case_01_xss_form.txt  the same content in plain form-field order
Screenshots/hackerone/README.txt            index: case, file, ready, title
```

HackerOne takes **one report per vulnerability**. An "all findings" paste gets split by
triage, the split report loses its attachment links, and a bundle reads as automated noise
rather than a finding. So there is no combined file any more — each case stands alone, with
its own evidence list (only files that actually exist) and its own data-exposure block.

`README.txt` marks each case `YES` or `NOT YET`. **NOT YET means the scanner signalled it but
nobody reproduced it by hand.** Reproduce it, capture the video + screenshots, then submit.

## The data-capture toggle

The toggle appears in the UI as **"Capture exposed data (masked proof)"** and exists on the
API as `capture_data` in the `/api/scan` payload.

- **OFF (default)** — the scan records **which categories of data are exposed and how many**
  (`email: 3`, `session_id: 1`, `db_error: 1`) and **no values at all**. Nothing that could
  leak is written to disk, into the job JSON, into the case file, or into chat.
- **ON** — each match is additionally written as **masked proof**: a bounded prefix, the
  value's length, and a SHA-256 prefix — e.g. `admi...ocal (19 chars, sha256 aa06cf496788)`.
  A full secret or a full personal record is **never** written, in any mode.

Why masked rather than raw, when raw is arguably "more proof": HackerOne's Vulnerability
Disclosure Guidelines say a report "should include … clear, concise reproducible steps or a
working proof-of-concept, **but should not include third-party PII**." Their FAQ confirms
that *reporting* an exposed-PII vulnerability is not a violation — "**However, PII must be
handled extremely carefully.**" Individual programs are stricter still: GSA's policy says
"only use exploits to the extent necessary to confirm a vulnerability … **do not exfiltrate
data**," and USPS's says you "**do not exfiltrate any data under any circumstances**."

Masked proof answers the only question triage asks — *is this real, and is it reachable?* —
without creating a second copy of somebody's data in your own evidence folder. That second
copy is the thing that turns a valid report into a policy violation.

## What happens when the capture finds something serious

If a match is PII or a live secret, the run prints and the case file carries:

> **STOP TESTING THIS SURFACE: live \<category\> is reachable … report it now.**

That is guidance, not decoration: confirm it is reachable, stop, and report. The scanner
does **not** dump the value, page through records, or follow the exposure further — proving
existence is the whole job, and stopping at proof is what keeps the finding inside scope.

## Files

- `exposure.py` — the classifier, the masking, `enabled(flag)`, and `--selftest` (9 checks,
  including "capture OFF stores no values" and "capture ON still stores no full secret").
- `jobs.py` — runs the pass per finding, writes the exposure cards + `exposure.json`, and
  refreshes the case files so their exposure block is current.
- `h1_export.py` — the per-case renderer.
- `templates/index.html` — the toggle, with the policy note inline.

## Verify it yourself

```bash
python exposure.py --selftest            # 9 checks: the masking property, proven
```
