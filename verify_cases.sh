#!/bin/bash
# Verify the two new behaviours in BOTH apps, against the real lab target:
#   1. per-case H1 files (one case per finding, no combined file)
#   2. exposed-data capture with the toggle (categories only vs masked proof)
PY="C:/Users/voodo/AppData/Local/Python/pythoncore-3.14-64/python.exe"

echo "############ BUG BOUNTY HUNTER — full CLI pass with --cookie + --capture-data"
cd /e/Projects/BugBountyHunter || exit 1
timeout 540 "$PY" -u bugbounty_hunter.py cli http://127.0.0.1:8138/xss --all --proof --no-video \
    --cookie "PHPSESSID=probe123; security=low" --capture-data 2>&1 | tail -22

echo
echo "---- BBH hackerone dir: case files (one per finding) and NO combined file"
D=$(ls -d Screenshots/hackerone 2>/dev/null || echo "Screenshots/hackerone")
ls -1 "$D" | head -30
echo "case_*.md count : $(ls -1 $D/case_*.md 2>/dev/null | wc -l)"
echo "combined file   : $(ls -1 $D/hackerone_triage.md 2>/dev/null | wc -l)  (want 0)"
echo
echo "---- BBH README index:"
head -16 "$D/README.txt" 2>/dev/null
echo
echo "---- BBH: does the capture toggle change what is written? (grep a masked proof)"
grep -l "MASKED PROOF" $D/case_*.md 2>/dev/null | head -3
grep -h "Capture mode" $D/case_*.md 2>/dev/null | sort -u | head -3

echo
echo "############ SCAN SUITE+ — pipeline exposure rows + per-case files (capture ON)"
cd "/c/Users/voodo/Desktop/Scan Suite+" || exit 1
timeout 540 "$PY" -u -c "
import sys, time; sys.path.insert(0,'.')
import jobs
j = jobs.start_web('http://127.0.0.1:8138', deep=True, authorized=True, capture_data=True)
jid = j.get('id') or j.get('job_id')
for _ in range(80):
    time.sleep(4)
    f = jobs.get(jid) or {}
    if f.get('status') in ('done','error','failed'): break
print('status:', f.get('status'), '| capture_data:', f.get('capture_data'))
rows = f.get('exposure') or []
print('exposure rows:', len(rows))
for r in rows[:3]:
    print('   %s: capture=%s categories=%s' % (r.get('finding'), r.get('capture'),
          [(e['category'], e['count']) for e in (r.get('exposures') or [])]))
    for e in (r.get('exposures') or []):
        for pr in (e.get('proof') or []):
            print('        proof: %s' % pr.get('masked'))
cases = f.get('h1_cases') or []
print('h1 case files:', len(cases))
for c in cases[:4]: print('   ', c.split(chr(92))[-1])
print('index:', (f.get('h1_index') or '').split(chr(92))[-1])
" 2>&1 | tail -22

echo
echo "---- SS+ hackerone dir:"
SD="/c/Users/voodo/proofs/scan-suite-plus/Screenshots/hackerone"
ls -1 "$SD" 2>/dev/null | head -20
echo "case_*.md : $(ls -1 $SD/case_*.md 2>/dev/null | wc -l) | combined: $(ls -1 $SD/hackerone_triage.md 2>/dev/null | wc -l) (want 0)"
echo
echo "############ DONE"
