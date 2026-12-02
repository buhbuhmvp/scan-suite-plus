"""code_scan.py — scan source trees and archives for malicious code and
exploitable data.

Two families of finding:
  * malware indicators  — reverse shells, webshells, keyloggers, exfil
    endpoints, persistence, miners, ransomware markers, packed blobs
  * exploitable code    — SQL built by concatenation, shell=True, eval,
    unsafe deserialization, TLS verification disabled, weak hashes, XXE,
    path building from input
plus secret detection (.env files, keys, tokens, private keys) — secrets are
MASKED in output; the scanner never prints a live credential in full.

Read-only and offline: it never executes what it finds.
"""
import base64
import io
import os
import re
import tarfile
import zipfile

import knowledge as K

MAX_FILE = 2_000_000
MAX_FILES = 4000

MALWARE_KEYS = {"code_reverse_shell", "code_webshell", "code_keylogger", "code_exfil",
                "code_persistence", "code_miner", "code_ransom", "code_encoded_blob",
                "code_env_file"}


def _mask(s):
    s = s.strip()
    if len(s) <= 10:
        return s[:2] + "…"
    return "%s…%s (len %d)" % (s[:4], s[-2:], len(s))


def _severity_rank(sev):
    return {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}.get(sev, 0)


class CodeScan:
    def __init__(self, root, emit=print, max_files=MAX_FILES):
        self.root = root
        self.emit = emit
        self.max_files = max_files
        self.findings = []
        self.stats = {"files": 0, "bytes": 0, "skipped_binary": 0, "by_ext": {}}

    # ---------------------------------------------------------------- helpers
    def _add(self, key, file, line, evidence, family=None):
        sev, title, fix, cwe = K.FINDINGS.get(key, ("INFO", key, "", ""))
        f = {"key": key, "sev": sev, "title": title, "fix": fix, "cwe": cwe,
             "url": "%s:%s" % (file, line), "evidence": evidence[:400],
             "family": family or ("malware" if key in MALWARE_KEYS else "exploitable"),
             "where": "code", "file": file, "line": line}
        if key in K.EXPLOIT:
            vec, path = K.EXPLOIT[key]
            score, rating = K.cvss31(vec)
            f.update(cvss=score, rating=rating, vector=vec, path=path)
        self.findings.append(f)

    def _iter_files(self):
        """Yield (relpath, text) for scannable files, including inside archives."""
        if os.path.isfile(self.root):
            yield from self._from_container(self.root, os.path.basename(self.root))
            return
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in
                           {".git", "node_modules", "__pycache__", ".venv", "venv", "dist",
                            "build", ".idea", ".gradle", "Pods", ".next", "target"}]
            for fn in filenames:
                p = os.path.join(dirpath, fn)
                rel = os.path.relpath(p, self.root)
                if fn.lower().endswith((".apk", ".jar", ".zip", ".whl", ".egg", ".tar", ".gz", ".tgz")):
                    yield from self._from_container(p, rel)
                    continue
                ext = os.path.splitext(fn)[1].lower()
                try:
                    size = os.path.getsize(p)
                except Exception:
                    continue
                if size > MAX_FILE:
                    continue
                if ext in K.BINARY_EXT:
                    self.stats["skipped_binary"] += 1
                    continue
                try:
                    with open(p, "r", encoding="utf-8", errors="ignore") as fh:
                        text = fh.read()
                except Exception:
                    continue
                self.stats["by_ext"][ext or "(none)"] = self.stats["by_ext"].get(ext or "(none)", 0) + 1
                yield rel, text

    def _from_container(self, path, label):
        """Pull text members out of a zip/tar archive (bounded)."""
        try:
            if tarfile.is_tarfile(path):
                with tarfile.open(path) as tf:
                    for m in tf.getmembers()[:400]:
                        if not m.isfile() or m.size > MAX_FILE:
                            continue
                        ext = os.path.splitext(m.name)[1].lower()
                        if ext in K.BINARY_EXT:
                            continue
                        try:
                            data = tf.extractfile(m).read().decode("utf-8", "ignore")
                        except Exception:
                            continue
                        yield "%s!%s" % (label, m.name), data
                return
            with zipfile.ZipFile(path) as z:
                for n in z.namelist()[:400]:
                    try:
                        inf = z.getinfo(n)
                    except Exception:
                        continue
                    if inf.file_size > MAX_FILE:
                        continue
                    if os.path.splitext(n)[1].lower() in K.BINARY_EXT:
                        continue
                    try:
                        data = z.read(n).decode("utf-8", "ignore")
                    except Exception:
                        continue
                    yield "%s!%s" % (label, n), data
        except Exception:
            return

    # ---------------------------------------------------------------- scanning
    def scan_file(self, rel, text):
        self.stats["files"] += 1
        self.stats["bytes"] += len(text)
        lines = text.splitlines()

        for key, rx in K.CODE_PATTERNS:
            for i, ln in enumerate(lines, 1):
                if len(ln) > 4000:
                    continue
                m = rx.search(ln)
                if m:
                    self._add(key, rel, i, ln.strip()[:300])
                    break   # one hit per pattern per file keeps the report readable

        # secrets, masked
        for name, rx in K.SECRETS:
            for i, ln in enumerate(lines, 1):
                if len(ln) > 4000:
                    continue
                m = rx.search(ln)
                if not m:
                    continue
                val = m.group(0)
                if any(x in val.lower() for x in ("example", "xxxx", "your_", "<", "placeholder",
                                                  "changeme", "test123", "dummy")):
                    continue
                self._add("code_secret", rel, i, "%s: %s" % (name, _mask(val)))
                break
            else:
                continue
            break

        # .env / credential files
        base = os.path.basename(rel).lower()
        if base in (".env", ".env.local", ".env.production", ".env.dev", "credentials",
                    "credentials.json", ".netrc", "id_rsa", "id_dsa", ".aws/credentials",
                    "wp-config.php", "settings.py", "config.php", ".htpasswd"):
            self._add("code_env_file", rel, 1, "sensitive configuration file in the tree")

        # encoded blobs (potential payloads)
        for i, ln in enumerate(lines, 1):
            for m in re.finditer(r"[A-Za-z0-9+/=]{200,}", ln):
                blob = m.group(0)
                try:
                    dec = base64.b64decode(blob[:4000] + "=" * (-len(blob[:4000]) % 4), validate=False)
                except Exception:
                    continue
                printable = sum(32 <= b < 127 for b in dec) / max(1, len(dec))
                if printable > 0.85:
                    preview = dec[:80].decode("ascii", "ignore")
                    self._add("code_encoded_blob", rel, i,
                              "base64 blob (%d chars) decodes to text: %r" % (len(blob), preview))
                break

        # long hex strings (shellcode-ish)
        for i, ln in enumerate(lines, 1):
            if re.search(r"(?:\\x[0-9a-fA-F]{2}){20,}", ln):
                self._add("code_encoded_blob", rel, i, "long hex-escaped byte sequence (possible shellcode)")
                break

    def run(self):
        self.emit("Code scan: %s" % self.root)
        for rel, text in self._iter_files():
            if self.stats["files"] >= self.max_files:
                self.emit("File cap reached (%d) — stopping" % self.max_files)
                break
            try:
                self.scan_file(rel, text)
            except Exception as e:
                self.emit("  skipped %s (%s)" % (rel, str(e)[:60]))
        # collapse duplicate structural noise: keep the worst per (file, key)
        seen, deduped = set(), []
        for f in sorted(self.findings, key=lambda x: (-_severity_rank(x["sev"]), x["file"], x["line"])):
            k = (f["file"], f["key"], f.get("line"))
            if k in seen:
                continue
            seen.add(k)
            deduped.append(f)
        self.findings = deduped
        mal = sum(1 for f in self.findings if f["family"] == "malware")
        exp = len(self.findings) - mal
        self.emit("Code scan done: %d file(s), %.1f MB, %d finding(s) (%d malware-indicator, %d exploitable)"
                  % (self.stats["files"], self.stats["bytes"] / 1048576.0, len(self.findings), mal, exp))
        return {"stats": self.stats, "findings": self.findings,
                "malware_indicators": mal, "exploitable": exp}
