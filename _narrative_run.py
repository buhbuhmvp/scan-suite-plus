
import sys, os, time, json
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import jobs, narrative

j = jobs.start_web("http://127.0.0.1:8138", deep=True, authorized=True)
jid = j["id"] if isinstance(j, dict) else getattr(j, "id", None)
print("scan job:", jid)
for _ in range(150):
    st = jobs.get(jid)
    state = st.get("state") if isinstance(st, dict) else getattr(st, "state", None)
    if state not in ("running", "queued", None):
        break
    time.sleep(2)
st = jobs.get(jid)

out = r"F:/BugBountyHunter-NarrativeReport"
os.makedirs(out, exist_ok=True)
mp, hp = narrative.write_report(st, out, {"when": "2026-09-24"})
print("WROTE:", mp)
print("WROTE:", hp)
print()
print("=" * 78)
print(open(mp, encoding="utf-8").read())
