# Scan Suite+

Scan Suite+ — local scanner UI.

## Requirements

- `beautifulsoup4`
- `flask`
- `ipaddress`
- `requests`

**Local dependencies:** this project imports `bbs_engine`, found in other projects in the same portfolio and **not installable with pip**. Put that project on `PYTHONPATH` (or install it from its own directory) before running.

## Install & run

```bash
pip install -r requirements.txt
python app.py
```

## Test

```bash
python test_smoke.py
```

## What the test actually checks

The generated test confirms two things and no more:

1. every module in this project **imports** without raising, and
2. the entry point's **command-line interface responds** to `--help` (where it
   has one).

It does **not** verify that the program does the right thing. Treat it as a
smoke test that catches import-time breakage, not as coverage.

---

Copyright © 2026 Maxwell Powers. All rights reserved.

_Licence: not yet chosen. Add a `LICENSE` file before distributing._
