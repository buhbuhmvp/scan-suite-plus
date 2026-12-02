"""smoke.py — end-to-end test of the three scan modes through the HTTP API."""
import json
import sys
import time
import urllib.request

BASE = "http://127.0.0.1:5000"


def post(path, payload):
    req = urllib.request.Request(BASE + path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read().decode())


def get(path):
    with urllib.request.urlopen(BASE + path, timeout=60) as r:
        return r.read().decode()


def wait(job, limit=420):
    t0 = time.time()
    last = ""
    while time.time() - t0 < limit:
        d = json.loads(get("/api/job/" + job))
        if d["status"] in ("done", "error"):
            return d
        if len(d.get("log", [])) and d["log"][-1] != last:
            last = d["log"][-1]
        time.sleep(2)
    return {"status": "timeout"}


def main():
    fails = []

    # ---- UI + selftest ----
    ui = get("/")
    print("UI page: %s chars, title ok: %s" % (len(ui), "Scan Suite+" in ui))
    if "Scan Suite+" not in ui:
        fails.append("UI title")
    st = json.loads(get("/api/selftest"))
    print("selftest exit=%s :: %s" % (st["exit"], st["output"].strip().splitlines()[-1]))
    if st["exit"] != 0:
        fails.append("selftest")

    # ---- authorization gate ----
    try:
        post("/api/scan", {"mode": "web", "target": "http://127.0.0.1:8138/"})
        fails.append("auth gate did NOT block unauthorised scan")
        print("auth gate: FAIL (scan started without confirmation)")
    except urllib.error.HTTPError as e:
        print("auth gate: blocked unauthorised scan (HTTP %s) OK" % e.code)

    # ---- 1. web sweep ----
    j = post("/api/scan", {"mode": "web", "target": "http://127.0.0.1:8138/",
                           "deep": True, "authorized": True})
    d = wait(j["job"])
    s = d.get("stats", {})
    print("WEB  status=%s findings=%s pages=%s paths=%s apis=%s subs=%s shots=%s" %
          (d["status"], d.get("finding_count"), s.get("pages"), s.get("paths"),
           s.get("apis"), s.get("subdomains"), len(d.get("screenshots") or [])))
    if d["status"] != "done":
        fails.append("web scan: %s" % d.get("error"))
    rep = get("/api/report/" + j["job"])
    print("WEB  report: %s chars, has severity summary: %s" % (len(rep), "Severity summary" in rep))
    if "Severity summary" not in rep:
        fails.append("web report")

    # ---- 2. APK ----
    j = post("/api/scan", {"mode": "apk", "path": "F:/SalesCallCoach.apk", "authorized": True})
    d = wait(j["job"], limit=300)
    a = (d.get("stats") or {}).get("apk") or {}
    print("APK  status=%s findings=%s perms=%s dex=%s shots=%s" %
          (d["status"], d.get("finding_count"), len(a.get("permissions") or []),
           len(a.get("dex_files") or []), len(d.get("screenshots") or [])))
    if d["status"] != "done":
        fails.append("apk scan: %s" % d.get("error"))
    rep = get("/api/report/" + j["job"])
    if "APK Report" not in rep:
        fails.append("apk report")

    # ---- 3. code ----
    j = post("/api/scan", {"mode": "code", "path": "E:/Projects/SalesCallCoach", "authorized": True})
    d = wait(j["job"], limit=420)
    s = d.get("stats", {})
    print("CODE status=%s findings=%s files=%s malware=%s exploitable=%s shots=%s" %
          (d["status"], d.get("finding_count"), s.get("files"), s.get("malware_indicators"),
           s.get("exploitable"), len(d.get("screenshots") or [])))
    if d["status"] != "done":
        fails.append("code scan: %s" % d.get("error"))
    rep = get("/api/report/" + j["job"])
    if "Code & Malware Report" not in rep:
        fails.append("code report")

    # ---- evidence served ----
    shots = json.loads(get("/api/shots"))
    print("EVIDENCE dir=%s files=%s browser=%s" % (shots["dir"], len(shots["files"]), shots["browser"]))
    pngs = [f for f in shots["files"] if f.endswith(".png")]
    if pngs:
        try:
            with urllib.request.urlopen(BASE + "/screenshots/" + pngs[0], timeout=30) as r:
                body = r.read()
            ok = body[:4] == b"\x89PNG"
            print("EVIDENCE first PNG: %d bytes, valid header: %s" % (len(body), ok))
            if not ok:
                fails.append("PNG serving")
        except Exception as e:
            fails.append("PNG fetch: %s" % e)

    print()
    print("SMOKE RESULT: %s" % ("ALL PASS" if not fails else "FAILURES -> " + "; ".join(fails)))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
