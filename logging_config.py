"""Logging for Scan Suite+.

Logs go to a stable per-user folder (%LOCALAPPDATA%/ScanSuitePlus/logs) instead
of the current working directory, so the packaged .exe writes to the same place
no matter where it is launched from.
"""
import logging
import os


def log_dir():
    base = os.environ.get('LOCALAPPDATA') or os.path.expanduser('~')
    d = os.path.join(base, 'ScanSuitePlus', 'logs')
    os.makedirs(d, exist_ok=True)
    return d


def setup_logging():
    logging.basicConfig(
        filename=os.path.join(log_dir(), 'pre.log'),
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        force=True,
    )


def log_pre(target, tasks):
    logging.info("Target: %s", target)
    logging.info("Tasks selected: %s", tasks)


def log_during(message):
    logging.info("DURING: %s", message)


def log_result(results):
    path = os.path.join(log_dir(), 'result.log')
    with open(path, 'w', encoding='utf-8') as f:
        f.write("=== SCAN SUITE+ RESULTS ===\n")
        f.write("Open Ports: %s\n" % results.get('open_ports', []))
        f.write("Subdirectories found: %s\n" % results.get('subdirectories', []))
        v = results.get('vulnerabilities', {})
        f.write("XSS: %s\n" % v.get('xss', []))
        f.write("SQLi: %s\n" % v.get('sqli', []))
        f.write("CMD Injection: %s\n" % v.get('cmd_injection', []))
        f.write("TTSI: %s\n" % v.get('ttsi', []))
    return path
