"""Scan Suite+ — local scanner UI.

Modes
  web   full sweep of one target you are authorized to test: page crawl, path
        and API discovery, subdomain enumeration (DNS), page-malware indicators
  apk   static Android APK analysis (manifest surface, secrets, packing, certs)
  code  source/archive scan for malicious code and exploitable patterns

Scans run as background jobs (jobs.py) with a live log, so a multi-minute sweep
never blocks the browser or the window. Evidence for every finding is rendered
to PNG in the Screenshots folder (capture.py) — that is what the scan saw, never
your screen.

Runs on Windows (exe), from source, and in Docker (see Dockerfile):
  HOST / PORT          bind address (default 127.0.0.1:5000; Docker sets 0.0.0.0)
  SCANSUITE_NO_BROWSER set to 1 to not auto-open a browser (containers)
  SCANSUITE_SHOTS      evidence folder override (Docker mounts /data/Screenshots)
  CHROME_BIN           headless browser used for evidence rendering
"""
import io
import os
import re
import sys
import tempfile
import threading
import webbrowser
from contextlib import redirect_stdout

from flask import Flask, render_template, request, jsonify, send_from_directory

import capture
import jobs
import logging_config
from logging_config import setup_logging


def resource_path(rel):
    """Path to a bundled resource, whether running from source or a onefile exe."""
    base = getattr(sys, '_MEIPASS', os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(base, rel)


app = Flask(__name__, template_folder=resource_path('templates'))
setup_logging()


def _cwe_for(findings):
    """CWE definitions (name/description/url) for every class the findings reference.

    Served with each job so the UI and any consumer gets the definition, not just an
    ID and an external link.
    """
    try:
        import cwe_catalog
        out, seen = [], set()
        for f in (findings or []):
            n = cwe_catalog._norm(f.get('cwe'))
            if not n or n in seen:
                continue
            seen.add(n)
            d = cwe_catalog.get(n) or {}
            out.append({'id': n, 'name': d.get('name'),
                        'description': (d.get('description') or '')[:600],
                        'mitigations': (d.get('mitigations') or [])[:4],
                        'url': d.get('url')})
        return out
    except Exception:
        return []


# --------------------------------------------------------------------------- UI
@app.route('/')
def index():
    return render_template('index.html')


# ------------------------------------------------------------------- new modes
@app.route('/api/scan', methods=['POST'])
def scan():
    data = request.get_json(silent=True) or {}
    mode = (data.get('mode') or 'web').lower()
    if not data.get('authorized'):
        return jsonify({'error': 'Authorization not confirmed. Only scan systems you own '
                                 'or have written permission to test.'}), 403
    if mode == 'web':
        target = (data.get('target') or '').strip()
        if not target:
            return jsonify({'error': 'Target is required'}), 400
        if not target.startswith(('http://', 'https://')):
            target = 'https://' + target
        job = jobs.start_web(target, deep=bool(data.get('deep', True)),
                             auth_header=(data.get('auth_header') or '').strip(),
                             authorized=True,
                             capture_data=data.get('capture_data'))
    elif mode == 'apk':
        path = (data.get('path') or '').strip().strip('"')
        if not path:
            return jsonify({'error': 'APK path is required'}), 400
        job = jobs.start_apk(path)
    elif mode == 'code':
        path = (data.get('path') or '').strip().strip('"')
        if not path:
            return jsonify({'error': 'Folder or file path is required'}), 400
        job = jobs.start_code(path)
    else:
        return jsonify({'error': 'Unknown mode: %s' % mode}), 400
    return jsonify({'job': job['id'], 'mode': mode})


def _verdict_rollup(findings):
    """Count the 3-stage proof verdicts across findings.

    A verdict is the honest answer to "is this exploitable?", so it belongs in the API next to the
    severity counts: TRIGGERED means the payload fired and the harmless control did not, while
    NOT REPRODUCED / DIFFERENTIAL (UNPROVEN) mean the marker was reflected or the evidence is a lead
    only. Findings whose class has no injectable parameter legitimately report NOT APPLICABLE.
    """
    out = {}
    for f in findings or []:
        rec = f.get("triple") or {}
        v = rec.get("verdict")
        if v:
            out[v] = out.get(v, 0) + 1
    return out


@app.route('/api/job/<jid>')
def job_status(jid):
    job = jobs.get(jid)
    if not job:
        return jsonify({'error': 'no such job'}), 404
    findings = job.get('findings') or []
    counts = {}
    for f in findings:
        counts[f.get('sev', 'INFO')] = counts.get(f.get('sev', 'INFO'), 0) + 1
    res = job.get('result') or {}
    return jsonify({
        'id': job['id'], 'kind': job['kind'], 'status': job['status'],
        'started': job['started'], 'finished': job['finished'], 'error': job['error'],
        'log': job['log'][-80:],
        'counts': counts, 'finding_count': len(findings),
        'findings': findings[:200],
        # 3-stage exploit proof: the records (shared engine module, same code BBH runs) and
        # the verdict roll-up. Both were computed in jobs.py but dropped by this whitelist,
        # so nothing downstream could tell a proven finding from a pattern match.
        'triple_proof': job.get('triple_proof') or [],
        'verdicts': _verdict_rollup(findings),
        'screenshots': job.get('screenshots') or [],
        'dossiers': job.get('dossiers') or [],
        'dossier_index': job.get('dossier_index') or '',
        'validation': job.get('validation') or [],
        'validation_index': job.get('validation_index') or '',
        'scan_video': job.get('scan_video') or '',
        # per-step captures: captured in jobs.py but previously dropped here, so the UI could
        # never show the walkthrough it was producing
        'step_shots': job.get('step_shots') or [],
        'steps_index': job.get('steps_index') or '',
        'exploits_html': job.get('exploits_html') or '',
        'h1_triage': job.get('h1_triage') or '',
        'h1_cases': job.get('h1_cases') or [],
        'h1_index': job.get('h1_index') or '',
        'exposure': job.get('exposure') or [],
        'exposure_cards': job.get('exposure_cards') or [],
        'exposure_index': job.get('exposure_index') or '',
        'capture_data': bool(job.get('capture_data')),
        'cwe': _cwe_for(findings),
        'evidence_mode': job.get('screenshot_mode', ''),
        'report_chars': len(job.get('report') or ''),
        'stats': {
            'pages': len(res.get('pages', [])) if isinstance(res, dict) else 0,
            'paths': len(res.get('paths', [])) if isinstance(res, dict) else 0,
            'apis': len(res.get('apis', [])) if isinstance(res, dict) else 0,
            'subdomains': len(res.get('subdomains', [])) if isinstance(res, dict) else 0,
            'files': (res.get('stats', {}) or {}).get('files', 0) if isinstance(res, dict) else 0,
            'malware_indicators': res.get('malware_indicators', 0) if isinstance(res, dict) else 0,
            'exploitable': res.get('exploitable', 0) if isinstance(res, dict) else 0,
            'apk': (res.get('info', {}) if isinstance(res, dict) else {}),
            'notes': res.get('notes', []) if isinstance(res, dict) else [],
        },
    })


@app.route('/validation/<path:name>')
def validation_artifacts(name):
    """Serve the proof-of-validation HTML/PNG files (they live beside the Screenshots).

    send_from_directory does the traversal check itself — send_file was never imported
    here, so the first version of this route would have thrown a NameError."""
    import capture
    d = os.path.join(capture.shots_dir(), 'validation')
    safe = os.path.normpath(name).replace('\\', '/')
    if safe.startswith('..') or os.path.isabs(safe):
        return jsonify({'error': 'bad path'}), 400
    if not os.path.exists(os.path.join(d, safe)):
        return jsonify({'error': 'not found', 'name': safe}), 404
    return send_from_directory(d, safe)


@app.route('/api/cwe')
def cwe_list():
    """The bundled CWE catalog (definitions fetched from MITRE)."""
    try:
        import cwe_catalog
        cat = cwe_catalog.load()
        return jsonify({
            'source': cat.get('_source'), 'fetched': cat.get('_fetched'),
            'count': len(cwe_catalog.all_ids()),
            'weaknesses': [{'id': i, 'name': (cwe_catalog.get(i) or {}).get('name'),
                            'url': (cwe_catalog.get(i) or {}).get('url')}
                           for i in cwe_catalog.all_ids()]})
    except Exception as e:
        return jsonify({'error': str(e)[:200]}), 500


@app.route('/api/cwe/<cid>')
def cwe_show(cid):
    """One CWE definition."""
    try:
        import cwe_catalog
        d = cwe_catalog.get(cid)
        if not d:
            return jsonify({'error': 'not in catalog', 'id': cid}), 404
        return jsonify(d)
    except Exception as e:
        return jsonify({'error': str(e)[:200]}), 500


@app.route('/api/report/<jid>')
def job_report(jid):
    job = jobs.get(jid)
    if not job:
        return jsonify({'error': 'no such job'}), 404
    body = job.get('report') or ''
    if not body:
        return jsonify({'error': 'report not ready'}), 409
    return app.response_class(body, mimetype='text/markdown')


@app.route('/api/jobs')
def job_list():
    return jsonify(jobs.list_jobs())


# --------------------------------------------------------------------- helpers
@app.route('/api/selftest')
def selftest_route():
    try:
        import selftest
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = selftest.main()
        return jsonify({'exit': rc, 'output': buf.getvalue()})
    except Exception as e:
        return jsonify({'exit': 1, 'output': 'selftest failed: %s' % str(e)[:200]})


@app.route('/api/upload', methods=['POST'])
def upload():
    """Accept an APK/archive from the browser and hand back a local path."""
    f = request.files.get('file')
    if not f or not f.filename:
        return jsonify({'error': 'no file in request'}), 400
    d = os.path.join(tempfile.gettempdir(), 'scansuite_uploads')
    os.makedirs(d, exist_ok=True)
    safe = re.sub(r'[^A-Za-z0-9._-]', '_', os.path.basename(f.filename))[:120]
    p = os.path.join(d, safe)
    f.save(p)
    return jsonify({'path': p, 'size': os.path.getsize(p)})


@app.route('/api/shots')
def shots():
    d = capture.shots_dir()
    try:
        files = sorted([f for f in os.listdir(d) if f.lower().endswith(('.png', '.html'))],
                       reverse=True)
    except Exception:
        files = []
    return jsonify({'dir': d, 'files': files, 'browser': capture.browser() or 'none'})


@app.route('/screenshots/<path:name>')
def screenshots(name):
    return send_from_directory(capture.shots_dir(), name)


@app.route('/dossiers/<path:name>')
def dossiers(name):
    """Serve the per-finding HTML evidence dossiers (evidence.py)."""
    return send_from_directory(os.path.join(capture.shots_dir(), 'dossiers'), name)


# --------------------------------------------------- legacy v1 probe endpoint
@app.route('/api/start', methods=['POST'])
def legacy_start():
    from scanner import run_scans
    from reporting import generate_report
    data = request.get_json(silent=True) or {}
    target = (data.get('target') or '').strip()
    tasks = data.get('tasks', [])
    if not target.startswith(('http://', 'https://')):
        return jsonify({'status': 'error', 'error': 'Target must start with http:// or https://'}), 400
    logging_config.log_pre(target, tasks)
    results = run_scans(target, tasks)
    logging_config.log_result(results)
    return jsonify({'status': 'success', 'results': results,
                    'report': generate_report(results),
                    'screenshots': results.get('screenshots', []),
                    'screenshot_dir': capture.shots_dir(),
                    'screenshot_mode': results.get('screenshot_mode', '')})


@app.route('/api/tutorial/<step>')
def tutorial_step(step):
    from tutorial import get_tutorial
    return jsonify(get_tutorial(step))


def main():
    host = os.environ.get('HOST') or '127.0.0.1'
    port = int(os.environ.get('PORT') or 5000)
    url = 'http://%s:%d/' % ('127.0.0.1' if host in ('0.0.0.0', '::') else host, port)
    print('=' * 70)
    print('  SCAN SUITE+  —  web · APK · code scanning')
    print('=' * 70)
    print('  UI:                    %s' % url)
    print('  Logs:                  %s' % logging_config.log_dir())
    print('  Evidence screenshots:  %s' % capture.shots_dir())
    print('  Headless browser:      %s' % (capture.browser() or 'NOT FOUND — evidence saved as .html cards'))
    print()
    print('  Authorized targets only. Probes are real, read-only requests; nothing')
    print('  is exploited and nothing on the target is modified.')
    print('=' * 70)
    if not os.environ.get('SCANSUITE_NO_BROWSER'):
        threading.Timer(1.5, lambda: webbrowser.open(url)).start()
    app.run(host=host, port=port, debug=False, use_reloader=False, threaded=True)


if __name__ == '__main__':
    main()
