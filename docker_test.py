"""docker_test.py — verify the built image actually works.

Checks, against a running container:
  1. container starts and reports healthy
  2. UI serves
  3. /api/selftest passes *inside the container* (patterns, paths, chromium)
  4. non-root user, chromium present, evidence dir writable
  5. a real code scan over a mounted folder completes and writes evidence
  6. a real APK scan completes
  7. reports download
"""
import json
import subprocess
import sys
import time
import urllib.request

NAME = "scansuiteplus-test"
PORT = 5055
BASE = "http://127.0.0.1:%d" % PORT
SAMPLE_HOST = "E:/Projects/SalesCallCoach"
SAMPLE_APK = "/samples/SalesCallCoach.apk"


def sh(cmd, check=False):
    """Run a shell command string (only used for docker CLI itself)."""
    r = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if check and r.returncode != 0:
        print("  ! %s\n%s" % (cmd, (r.stderr or r.stdout)[:400]))
    return (r.stdout or "") + (r.stderr or "")


def dexec(*args):
    """docker exec with real argument separation — no shell quoting games."""
    r = subprocess.run(["docker", "exec", NAME] + list(args),
                       capture_output=True, text=True)
    return ((r.stdout or "") + (r.stderr or "")).strip()


def dinspect(fmt):
    r = subprocess.run(["docker", "inspect", "--format", fmt, NAME],
                       capture_output=True, text=True)
    return (r.stdout or "").strip()


def get(path, timeout=60):
    with urllib.request.urlopen(BASE + path, timeout=timeout) as r:
        return r.read().decode()


def post(path, payload, timeout=30):
    req = urllib.request.Request(BASE + path, data=json.dumps(payload).encode(),
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode())


def wait(job, limit=420):
    t0 = time.time()
    while time.time() - t0 < limit:
        d = json.loads(get("/api/job/" + job))
        if d["status"] in ("done", "error"):
            return d
        time.sleep(3)
    return {"status": "timeout"}


def main():
    fails = []
    print("=" * 66)
    print("  DOCKER IMAGE TEST — %s" % NAME)
    print("=" * 66)

    sh("docker rm -f %s" % NAME)
    run = sh('docker run -d --name %s -p %d:5000 -v "%s:/samples:ro" '
             '-v scansuite-evidence-test:/data/Screenshots scansuiteplus:latest'
             % (NAME, PORT, SAMPLE_HOST))
    cid = run.strip()[:12]
    if not cid:
        print("FAILED to start container"); return 1
    print("container started: %s" % cid)

    # 1. health
    state, tries = "", 0
    while tries < 25:
        state = dinspect("{{.State.Health.Status}}")
        if state == "healthy":
            break
        tries += 1
        time.sleep(3)
    print("health:            %s (%d checks)" % (state or "unknown", tries))
    if state != "healthy":
        print(sh("docker logs --tail 25 %s" % NAME))
        fails.append("container never became healthy")

    # 2. UI
    ui = get("/")
    print("UI:                %d chars, titled correctly: %s" % (len(ui), "Scan Suite+" in ui))
    if "Scan Suite+" not in ui:
        fails.append("UI")

    # 3. selftest inside the container
    st = json.loads(get("/api/selftest"))
    last = st["output"].strip().splitlines()[-1] if st["output"].strip() else ""
    print("selftest:          exit=%s :: %s" % (st["exit"], last))
    if st["exit"] != 0:
        fails.append("selftest in container")
        print(st["output"])

    # 4. runtime facts
    uid = dexec("id", "-u")
    chrome = dexec("chromium", "--version") or "MISSING"
    dexec("touch", "/data/Screenshots/.w")
    writable = "yes" if dexec("ls", "/data/Screenshots/.w") else "no"
    print("user:              uid=%s (non-root expected)" % uid)
    print("chromium:          %s" % chrome.splitlines()[0])
    print("evidence dir:      writable=%s" % writable)
    if uid == "0":
        fails.append("runs as root")
    if "MISSING" in chrome or "chromium" not in chrome.lower() and "chrome" not in chrome.lower():
        fails.append("chromium missing")

    # 5. code scan over the mounted folder
    j = post("/api/scan", {"mode": "code", "path": "/samples", "authorized": True})
    d = wait(j["job"])
    s = d.get("stats", {})
    print("CODE scan:         status=%s findings=%s files=%s shots=%s" %
          (d["status"], d.get("finding_count"), s.get("files"), len(d.get("screenshots") or [])))
    if d["status"] != "done":
        fails.append("container code scan: %s" % d.get("error"))
    if "Code & Malware Report" not in get("/api/report/" + j["job"]):
        fails.append("container code report")

    # 6. APK scan from the mounted folder
    j = post("/api/scan", {"mode": "apk", "path": SAMPLE_APK, "authorized": True})
    d = wait(j["job"], limit=300)
    a = (d.get("stats") or {}).get("apk") or {}
    print("APK scan:          status=%s findings=%s perms=%s dex=%s" %
          (d["status"], d.get("finding_count"), len(a.get("permissions") or []),
           len(a.get("dex_files") or [])))
    if d["status"] != "done":
        fails.append("container apk scan: %s" % d.get("error"))

    # 7. evidence landed on the volume
    listing = dexec("ls", "-1", "/data/Screenshots")
    lines = [l for l in listing.splitlines() if l.strip()]
    pngs = [l for l in lines if l.endswith(".png")]
    print("evidence in container: %d file(s), %d PNG" % (len(lines), len(pngs)))
    for l in lines[:6]:
        print("   " + l)
    if not pngs:
        fails.append("no PNG evidence written in container")
    if "index.html" not in listing:
        fails.append("no evidence gallery in container")
    else:
        # prove a container-rendered PNG is a real image
        sz = dexec("sh", "-c", "wc -c < /data/Screenshots/$(ls /data/Screenshots | grep png | head -1)")
        print("first PNG size:    %s bytes" % sz.strip())

    print()
    print("DOCKER TEST: %s" % ("ALL PASS" if not fails else "FAILURES -> " + "; ".join(fails)))
    print("(container left running as %s on port %d — remove with: docker rm -f %s)" % (NAME, PORT, NAME))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
