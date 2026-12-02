r"""triple_run.py - front-end adapter: 3-stage exploit proof for Scan Suite+.

Pre-test -> control -> trigger, per finding, with the verdict read from the engine. The engine module
(`bbs_engine/triple.py`, reached through the local `triple.py` shim) is the SAME code BugBountyHunter
runs, so a fix there lands in both front ends.

Why the control stage matters, in the engine's own words: a reflected string proves nothing on its own.
If the marker also appears when a harmless value is sent, the finding is echoing rather than failing to
escape. That is the difference between "the scan matched a pattern" and "this is exploitable".
"""
import time as _time


def req(url, timeout=10):
    """The request callable the engine expects, using SS+'s SHARED session.

    Deliberately not a fresh requests.get(): the scan's session carries the cookie jar and any auth
    header (recon.set_auth_header), so the replay tests the same authenticated surface the scan did.
    A frozen `Cookie` header or a new client is exactly how every authenticated module once read CLEAN.
    """
    import recon
    t0 = _time.time()
    r = recon.SESSION.get(url, timeout=timeout, allow_redirects=True)
    return {"status": r.status_code,
            "body": r.content,
            "ms": int((_time.time() - t0) * 1000),
            "headers": dict(r.headers)}


def prove(target, findings, emit=print, max_findings=8):
    """Run pre-test/control/trigger for each finding; returns the records (also set on each finding).

    max_findings caps the work: three requests per finding against a live host is real traffic, and an
    unbounded loop over a large finding list is how a "passive" scan becomes an aggressive one.
    """
    findings = list(findings or [])
    if not findings:
        emit("exploit proof: no findings to prove")
        return []
    emit("exploit proof: pre-test / control / trigger for %d finding(s)"
         % min(len(findings), max_findings))
    recs = []
    for i, f in enumerate(findings[:max_findings], 1):
        try:
            rec = triple.triple_test(f, req, emit=emit)
        except Exception as e:
            emit("  proof failed for finding %d: %s" % (i, str(e)[:120]))
            continue
        rec["target"] = target
        f["triple"] = rec
        recs.append(rec)
    if recs:
        verdicts = {}
        for r in recs:
            verdicts[r["verdict"]] = verdicts.get(r["verdict"], 0) + 1
        emit("exploit proof: %s" % ", ".join("%s x%d" % (k, v) for k, v in sorted(verdicts.items())))
    return recs


import triple  # noqa: E402  (the shim -> bbs_engine/triple.py)
