"""jobs.py — background scan jobs.

A full sweep (crawl + 275 path probes + subdomains + API checks) takes minutes,
so scans run in a worker thread and the UI polls for the live log and result.
Keeps the HTTP request fast and the window responsive.

Also captures evidence cards for the findings when a job finishes, so every mode
(web, APK, code) produces screenshots in the Screenshots folder.
"""
import datetime
import json
import os
import re
import threading
import traceback
import uuid

JOBS = {}
LOCK = threading.Lock()
KEEP = 40          # how many finished jobs to retain in memory


def _new(kind, params):
    jid = uuid.uuid4().hex[:12]
    job = {"id": jid, "kind": kind, "params": params, "status": "running",
           "log": [], "result": None, "report": "", "findings": [],
           "screenshots": [], "started": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
           "finished": "", "error": ""}
    with LOCK:
        JOBS[jid] = job
        if len(JOBS) > KEEP:
            for old in sorted(JOBS, key=lambda k: JOBS[k]["started"])[:len(JOBS) - KEEP]:
                JOBS.pop(old, None)
    return job


def get(jid):
    return JOBS.get(jid)


def list_jobs():
    return [{"id": j["id"], "kind": j["kind"], "status": j["status"],
             "started": j["started"], "finished": j["finished"],
             "findings": len(j["findings"]), "screenshots": len(j["screenshots"])}
            for j in sorted(JOBS.values(), key=lambda x: x["started"], reverse=True)]


def start_web(target, deep=True, auth_header="", authorized=False, capture_data=None):
    """Full web sweep: pages, paths, APIs, subdomains, page malware."""
    job = _new("web", {"target": target, "deep": deep})

    def work():
        import recon
        import capture

        def emit(s):
            job["log"].append(str(s)[:400])

        try:
            if not authorized:
                raise ValueError("Authorization not confirmed — refusing to scan.")
            scope = recon.Scope(target)
            emit("Scope locked to %s (and its subdomains)" % scope.host)
            if auth_header:
                applied = recon.set_auth_header(auth_header)
                emit("Authenticated scan: applied %s" % (", ".join(applied) or "nothing")
                     if applied else
                     "Authenticated scan: the supplied auth header had no usable name: value")
            else:
                recon.clear_auth_header()
            res = recon.web_scan(target, scope, deep=deep, emit=emit)
            job["result"] = res
            job["findings"] = res.get("findings", [])

            # evidence: the target page plus a card per high-value finding
            tgt_shots, mode = capture.capture_findings(target, _as_evidence(res), max_shots=10)
            job["screenshots"] = tgt_shots
            job["screenshot_mode"] = mode
            emit("Evidence: %d capture(s) [%s]" % (len(tgt_shots), mode))

            # EVERY STEP: one capture per page the scan visited — findings or not
            try:
                steps = res.get("steps") or []
                if steps:
                    step_shots = capture.capture_pages(target, steps, emit=emit)
                    job["step_shots"] = step_shots
                    job["steps_index"] = os.path.join("pages", "index.html")
                    emit("Walkthrough: %d step capture(s)" % len(step_shots))
            except Exception as e:
                emit("Step capture unavailable: %s" % str(e)[:100])

            # per-finding HTML dossiers: affected code in original text, exploit code,
            # how it was done, how to repeat, impact, fix, screenshots (evidence.py)
            try:
                import evidence as evidence_mod
                dsets, didx = evidence_mod.write_dossiers(
                    target, res.get("findings", []),
                    evidence=_as_evidence(res), shots=tgt_shots)
                job["dossiers"] = dsets
                job["dossier_index"] = didx
                emit("Evidence dossiers: %d written (index: %s)"
                     % (len(dsets), os.path.basename(didx or "")))
            except Exception as e:
                job["dossiers"], job["dossier_index"] = [], ""
                job["log"].append("dossier generation failed: %s" % str(e)[:200])
                emit("Evidence dossiers: FAILED (%s)" % str(e)[:120])

            # proof of validation: a standalone HTML file + a screenshot of it per
            # finding, showing the POC code and whether the endpoint still reproduces it
            try:
                import validation as validation_mod
                varts = validation_mod.prove(target, res.get("findings", []), emit=emit)
                job["validation"] = varts
                vdir = os.path.dirname(varts[0]["html"]) if varts else ""
                job["validation_index"] = os.path.join(vdir, "index.html") if vdir else ""
                emit("Validation proofs: %d written (%s)"
                     % (len(varts), os.path.basename(job["validation_index"] or "")))
            except Exception as e:
                job["validation"], job["validation_index"] = [], ""
                job["log"].append("validation proof generation failed: %s" % str(e)[:200])
                emit("Validation proofs: FAILED (%s)" % str(e)[:120])

            # proof of VERIFICATION as a video of the full scan — what the scanner sees,
            # plus a standalone file of the exploit code it captured
            try:
                import video_proof as vp
                vrec = vp.record_scan(target, res.get("findings", []), res=res, emit=emit)
                job["scan_video"] = vrec.get("mp4") or ""
                job["exploits_html"] = vrec.get("exploits_html") or ""
                emit("Scan video: %s | exploit code: %s"
                     % (os.path.basename(job["scan_video"]) if job["scan_video"] else "not produced",
                        os.path.basename(job["exploits_html"]) if job["exploits_html"] else "-"))
            except Exception as e:
                job["scan_video"], job["exploits_html"] = "", ""
                job["log"].append("scan video failed: %s" % str(e)[:200])
                emit("Scan video: FAILED (%s)" % str(e)[:120])

            # HackerOne triage exports (per finding + one combined cut-and-paste .md)
            try:
                import h1_export
                h1_files, h1_idx = h1_export.export(res.get("findings", []), target, quiet=True,
                                                    exposure=job.get("exposure"),
                                                    capture_data=capture_data)
                job["h1"] = h1_files
                # One self-contained case file per finding — that is the submission unit.
                job["h1_cases"] = [f for f in h1_files
                                   if os.path.basename(f).startswith("case_")]
                job["h1_index"] = h1_idx
                emit("HackerOne case files: %d (one per finding) — index: %s"
                     % (len(job["h1_cases"]), os.path.basename(h1_idx or "")))
            except Exception as e:
                job["h1"], job["h1_triage"] = [], ""
                job["log"].append("h1 export failed: %s" % str(e)[:200])
                emit("HackerOne triage: FAILED (%s)" % str(e)[:120])

            # EXPOSED DATA evidence — gated by the user's capture toggle. Default OFF:
            # categories and counts only, no values at all. When ON, masked proof only
            # (never a full secret), because HackerOne's disclosure guidelines say a report
            # should not carry third-party PII and many program policies forbid
            # exfiltration outright.
            try:
                import exposure as expo
                import capture as cap
                on = expo.enabled(capture_data)
                shots_root = cap.shots_dir()
                cards, rows = [], []
                for i, f in enumerate(res.get("findings", []), 1):
                    body = f.get("body") or ""
                    found = expo.find_exposures(body, capture=on)
                    if not found:
                        continue
                    key = re.sub(r"[^a-z0-9_]+", "_", str(f.get("key") or "f").lower())
                    png = os.path.join(shots_root, "exposure", "%02d_%s.png" % (i, key))
                    os.makedirs(os.path.dirname(png), exist_ok=True)
                    try:
                        cap._render(expo.card_html(f, target, i, found, on), png,
                                    "_expo_%s.html" % key)
                        if not (os.path.exists(png) and os.path.getsize(png) > 3000):
                            png = ""
                    except Exception:
                        png = ""
                    rows.append({"finding": key, "url": f.get("url"),
                                 "capture": "on" if on else "off",
                                 "exposures": found, "card": png,
                                 "advice": expo.stop_advice(found)})
                    emit("Exposed data on %s: %s" % (key, expo.summarise(found, capture=on)))
                job["exposure"] = rows
                # Derive the flat list from the rows themselves. The rows each carry their
                # own `card` path (which is what the UI links), so building this from a
                # separate accumulator left it EMPTY while the cards existed on disk — the
                # exact "job says nothing happened, disk says otherwise" shape to avoid.
                job["exposure_cards"] = [r.get("card") for r in rows if r.get("card")]
                job["capture_data"] = bool(on)
                if rows:
                    idx = os.path.join(shots_root, "exposure", "exposure.json")
                    with open(idx, "w", encoding="utf-8") as fh:
                        json.dump({"target": target, "capture": "on" if on else "off",
                                   "policy": expo.POLICY, "rows": rows}, fh, indent=1)
                    job["exposure_index"] = idx
                    emit("Exposure evidence: %d finding(s), capture %s%s"
                         % (len(rows), "ON (masked)" if on else "OFF (categories only)",
                            "" if on else " — pass capture_data=true for masked proof"))
                    # The triage file is written ABOVE this step, so refresh it now that the
                    # exposure rows exist. Pure file writes — no network, no scan cost.
                    try:
                        import h1_export as _h1
                        _h1.export(res.get("findings", []), target, quiet=True, exposure=rows,
                                   capture_data=on)
                    except Exception as e:
                        job["log"].append("triage refresh with exposure failed: %s" % str(e)[:140])
            except Exception as e:
                job["exposure"], job["exposure_cards"] = [], []
                job["log"].append("exposure step failed: %s" % str(e)[:200])
                emit("Exposure evidence: FAILED (%s)" % str(e)[:120])

            import reporting
            job["report"] = reporting.web_report(target, res)
            # A full scan ALSO writes one report per finding — the unit a human acts on.
            try:
                job["finding_reports"] = reporting.finding_reports(target, res, emit=emit)
            except Exception as e:
                job["log"].append("individual reports failed: %s" % str(e)[:150])
            # 3-stage exploit proof (pre-test / control / trigger), straight from the shared
            # engine. A finding is a pattern match; this is what turns it into a claim - a
            # reflected marker alone is not exploitation, and the control stage proves it.
            try:
                import triple_run
                job["triple_proof"] = triple_run.prove(target, res.get("findings", []),
                                                       emit=emit)
            except Exception as e:
                job["log"].append("exploit proof unavailable: %s" % str(e)[:150])
                emit("exploit proof unavailable: %s" % str(e)[:120])
            job["status"] = "done"
        except Exception as e:
            job["error"] = str(e)[:300]
            job["log"].append("ERROR: %s" % str(e)[:300])
            job["log"].append(traceback.format_exc()[-600:])
            job["status"] = "error"
        finally:
            job["finished"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    threading.Thread(target=work, daemon=True).start()
    return job


def _as_evidence(res):
    """Turn web findings into evidence rows for the capture cards AND the dossiers.

    Uses the finding's real probe payload and response body when present (recon now
    attaches both) — the earlier version passed `where` ("param q") as the payload,
    so a card claimed the payload was a parameter name.
    """
    out = []
    for f in res.get("findings", []):
        out.append({"type": f.get("key", "finding"),
                    "payload": f.get("payload") or f.get("where", ""),
                    "url": f.get("url", ""),
                    # The card labels this box "HTTP status". Passing `sev` here (which is
                    # what it did) printed "HTTP STATUS: HIGH" — a severity wearing a status
                    # label, in the artifact a triage reviewer reads. Use the real status when
                    # the probe recorded one, and carry severity in its own field.
                    "status": f.get("http_status") or "",
                    "sev": f.get("sev", ""),
                    "body": f.get("body") or "",
                    "snippet": "%s\n%s\nCVSS %s (%s)\nCWE %s" % (
                        f.get("title", ""), f.get("evidence", ""),
                        f.get("cvss", "-"), f.get("rating", "-"), f.get("cwe", "-")),
                    "hit": True})
    return out


def start_apk(path):
    job = _new("apk", {"path": path})

    def work():
        import apk_scan
        import capture
        import reporting

        def emit(s):
            job["log"].append(str(s)[:400])

        try:
            res = apk_scan.ApkScan(path, emit=emit).run()
            job["result"] = res
            job["findings"] = res.get("findings", [])
            shots, mode = capture.capture_findings(
                "", [{"type": f.get("key"), "payload": f.get("key", ""), "url": path,
                      "status": f.get("sev", ""),
                      "snippet": "%s\n%s\nCVSS %s (%s)\nCWE %s" % (
                          f.get("title", ""), f.get("evidence", ""), f.get("cvss", "-"),
                          f.get("rating", "-"), f.get("cwe", "-")), "hit": True}
                     for f in job["findings"]], max_shots=10)
            job["screenshots"] = shots
            job["screenshot_mode"] = mode
            emit("Evidence: %d capture(s) [%s]" % (len(shots), mode))
            job["report"] = reporting.apk_report(path, res)
            job["status"] = "done"
        except Exception as e:
            job["error"] = str(e)[:300]
            job["log"].append("ERROR: %s" % str(e)[:300])
            job["status"] = "error"
        finally:
            job["finished"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    threading.Thread(target=work, daemon=True).start()
    return job


def start_code(root):
    job = _new("code", {"path": root})

    def work():
        import code_scan
        import capture
        import reporting

        def emit(s):
            job["log"].append(str(s)[:400])

        try:
            if not os.path.exists(root):
                raise ValueError("Path not found: %s" % root)
            res = code_scan.CodeScan(root, emit=emit).run()
            job["result"] = res
            job["findings"] = res.get("findings", [])
            shots, mode = capture.capture_findings(
                "", [{"type": f.get("key"), "payload": f.get("url", ""),
                      "url": f.get("url", ""), "status": f.get("sev", ""),
                      "snippet": "%s\n%s\nCVSS %s (%s)\nCWE %s" % (
                          f.get("title", ""), f.get("evidence", ""), f.get("cvss", "-"),
                          f.get("rating", "-"), f.get("cwe", "-")), "hit": True}
                     for f in job["findings"]], max_shots=10)
            job["screenshots"] = shots
            job["screenshot_mode"] = mode
            emit("Evidence: %d capture(s) [%s]" % (len(shots), mode))
            job["report"] = reporting.code_report(root, res)
            job["status"] = "done"
        except Exception as e:
            job["error"] = str(e)[:300]
            job["log"].append("ERROR: %s" % str(e)[:300])
            job["status"] = "error"
        finally:
            job["finished"] = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    threading.Thread(target=work, daemon=True).start()
    return job
