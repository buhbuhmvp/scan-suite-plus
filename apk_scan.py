"""apk_scan.py — static Android APK analysis.

No device, no execution: it reads the APK as a zip and gathers static
indicators — manifest attack surface, secrets in assets, risky WebView bridges,
native libs, packing, and the signing certificate. Findings are INDICATORS for a
human to confirm in a sandbox; it never issues a "this is malware" verdict.

Uses aapt when present (Android SDK build-tools) for a proper manifest dump, and
falls back to extracting the binary AndroidManifest.xml strings otherwise.
"""
import glob
import hashlib
import os
import re
import subprocess
import zipfile
from collections import Counter

import knowledge as K


def _find_aapt():
    env = os.environ.get("AAPT_PATH")
    if env and os.path.exists(env):
        return env
    pats = [
        os.path.expandvars("%LOCALAPPDATA%/Android/Sdk/build-tools/*/aapt.exe"),
        os.path.expandvars("%ANDROID_HOME%/build-tools/*/aapt"),
        "/usr/bin/aapt", "/usr/bin/aapt2", "/opt/android-sdk/build-tools/*/aapt",
    ]
    for p in pats:
        for c in sorted(glob.glob(p), reverse=True):
            if os.path.exists(c):
                return c
    return ""


def _mask(secret):
    s = secret.strip()
    if len(s) <= 8:
        return s[:2] + "…"
    return "%s…%s (len %d)" % (s[:4], s[-2:], len(s))


def _entropy(data):
    if not data:
        return 0.0
    counts = Counter(data)
    total = len(data)
    import math
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


class ApkScan:
    def __init__(self, path, emit=print):
        self.path = path
        self.emit = emit
        self.findings = []
        self.info = {}

    def _add(self, key, evidence, extra=""):
        sev, title, fix, cwe = K.FINDINGS.get(key, ("INFO", key, "", ""))
        f = {"key": key, "sev": sev, "title": title, "fix": fix, "cwe": cwe,
             "url": self.path, "evidence": evidence[:400], "extra": extra, "where": "apk"}
        if key in K.EXPLOIT:
            vec, path = K.EXPLOIT[key]
            score, rating = K.cvss31(vec)
            f.update(cvss=score, rating=rating, vector=vec, path=path)
        self.findings.append(f)

    def run(self):
        p = self.path
        if not os.path.exists(p):
            self.emit("APK not found: %s" % p)
            return {"error": "APK not found: %s" % p}
        size = os.path.getsize(p)
        with open(p, "rb") as fh:
            sha = hashlib.sha256(fh.read()).hexdigest()
        self.info.update(path=p, size=size, sha256=sha)
        self.emit("APK analysis: %s (%.2f MB)" % (os.path.basename(p), size / 1048576.0))
        self.emit("sha256: %s" % sha)

        try:
            z = zipfile.ZipFile(p)
        except Exception as e:
            self._add("apk_cert", "not a valid APK/ZIP: %s" % str(e)[:100])
            return {"info": self.info, "findings": self.findings, "error": "not a valid APK"}

        names = z.namelist()
        self.info["entries"] = len(names)
        self.info["dex_files"] = [n for n in names if n.endswith(".dex")]
        self.info["native_libs"] = sorted({n.split("/")[-1] for n in names if n.startswith("lib/") and n.endswith(".so")})
        self.info["abis"] = sorted({n.split("/")[1] for n in names if n.startswith("lib/") and len(n.split("/")) > 2})
        self.info["certificates"] = [n for n in names if re.match(r"(?i)META-INF/.*\.(RSA|DSA|EC|SF)$", n)]
        self.emit("DEX files: %d · native libs: %d · certs: %d" %
                  (len(self.info["dex_files"]), len(self.info["native_libs"]), len(self.info["certificates"])))

        # ---------- manifest ----------
        manifest_txt, aapt = self._manifest(z)
        self.info["aapt"] = aapt or "not found (string-level fallback used)"
        perms = sorted(set(re.findall(r"android\.permission\.[A-Z_0-9]+", manifest_txt)))
        self.info["permissions"] = perms
        self.emit("Permissions declared: %d" % len(perms))
        risky = [(pm, K.APK_PERMISSIONS[pm]) for pm in perms if pm in K.APK_PERMISSIONS]
        if risky:
            self._add("apk_permission", "; ".join("%s (%s)" % (a.split(".")[-1], b) for a, b in risky[:8]),
                      "%d sensitive permission(s) — some are normal for the app's purpose; "
                      "combinations like SMS + accessibility + install-packages are not." % len(risky))
        if re.search(r"debuggable[^a-z]{0,4}(true|0xffffffff)", manifest_txt, re.I) or ":debuggable" in manifest_txt:
            self._add("apk_debuggable", "android:debuggable=true in manifest",
                      "Rebuild as release; debuggable apps expose data to adb and run-as.")
        if re.search(r"usesCleartextTraffic[^a-z]{0,4}(true|0xffffffff)", manifest_txt, re.I):
            self._add("apk_cleartext", "android:usesCleartextTraffic=true",
                      "App permits plain HTTP; traffic can be read/modified on the network.")
        if re.search(r"allowBackup[^a-z]{0,4}(true|0xffffffff)", manifest_txt, re.I):
            self._add("apk_backup", "android:allowBackup=true",
                      "adb backup can pull app data off a device with debugging enabled.")
        exported = re.findall(r"(activity|service|receiver|provider)[^\n]{0,200}?exported[^a-z]{0,4}(true|0xffffffff)", manifest_txt, re.I)
        if exported:
            kinds = Counter(k for k, _ in exported)
            self._add("apk_exported", "%d exported component(s): %s" % (len(exported), dict(kinds)),
                      "Each exported component is callable by other apps — protect with a "
                      "permission or mark unexported unless it must be public.")
        if re.search(r"(?i)net\.security\.config|certificate[_ ]?pinning|sha256/", manifest_txt):
            self.info["pinning_hint"] = True

        # ---------- signing certificate ----------
        for c in self.info["certificates"]:
            try:
                blob = z.read(c)
                if b"Android Debug" in blob or b"CN=Android Debug" in blob:
                    self._add("apk_debug_cert", "certificate %s appears to be the Android debug key" % c,
                              "Debug-signed builds are trivially repackaged; sign with your own release key.")
                self.info.setdefault("cert_bytes", {})[c] = len(blob)
            except Exception:
                pass

        # ---------- assets: secrets, bridges, URLs, payloads ----------
        text_parts, big_blobs = [], []
        for n in names:
            if n.endswith((".so", ".dex", ".arsc")) or n.endswith(".png") or n.endswith(".jpg"):
                continue
            try:
                inf = z.getinfo(n)
                if inf.file_size > 2_000_000:
                    continue
                data = z.read(n)
            except Exception:
                continue
            if len(data) > 200_000:
                data = data[:200_000]
            txt = data.decode("utf-8", "ignore")
            text_parts.append(txt)
        text = "\n".join(text_parts)

        hits = []
        for name, rx in K.SECRETS:
            m = rx.search(text)
            if m and not any(x in m.group(0).lower() for x in ("example", "xxxx", "your_", "<", "abcdef")):
                hits.append("%s: %s" % (name, _mask(m.group(0))))
        if hits:
            self._add("apk_secret", "; ".join(hits[:6]),
                      "Secrets shipped in an APK are recoverable by anyone who downloads it — "
                      "move them server-side and rotate the exposed ones.")

        for pat, why in (("addJavascriptInterface(", "JavaScript bridge exposed to page content"),
                         ("setJavaScriptEnabled(true)", "JavaScript enabled in WebView"),
                         ("setAllowFileAccess(true)", "WebView can read local files"),
                         ("setAllowUniversalAccessFromFileURLs(", "file:// pages can fetch any origin"),
                         ("registerReceiver(", "runtime receiver registration"),
                         ("DexClassLoader(", "loads code at runtime (dynamic payload capability)"),
                         ("Runtime.getRuntime().exec(", "executes system commands"),
                         ("SmsManager", "sends SMS"),
                         ("DevicePolicyManager", "device-admin capability"),
                         ("AccessibilityService", "accessibility service (screen reading)")):
            if pat in text or pat in manifest_txt:
                self._add("apk_webview" if "WebView" in why or "JavaScript bridge" in why else
                          "apk_permission", "%s — %s" % (pat, why),
                          "Confirm this is required by the app's purpose and not abused.")

        urls = set(re.findall(r"https?://[A-Za-z0-9\.\-/_%?=&]{8,120}", text))
        urls = {u for u in urls if not any(x in u for x in
                ("schemas.android.com", "w3.org", "apache.org", "example.com", "google.com/apis",
                 "xmlns", "goo.gl", "github.com/settings"))}
        self.info["embedded_urls"] = sorted(urls)[:40]
        if urls:
            ip_urls = [u for u in urls if re.match(r"https?://\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}", u)]
            self._add("apk_urls", "%d embedded endpoint(s), e.g. %s" % (len(urls), ", ".join(sorted(urls)[:4])),
                      "Review callbacks/analytics. Raw-IP endpoints are worth a hard look."
                      + ("  RAW IP: %s" % ", ".join(ip_urls[:3]) if ip_urls else ""))

        # embedded archives = dropper capability (extra classes*.dex is just multidex,
        # not a payload — flagging that would be noise)
        nested = [n for n in names if n.lower().endswith((".apk", ".jar", ".zip"))]
        if nested:
            self._add("code_encoded_blob", "nested payload(s): %s" % ", ".join(nested[:5]),
                      "Apps that carry other apps/archives can drop them at runtime; unpack and inspect.")

        # ---------- packing / obfuscation ----------
        for d in self.info["dex_files"]:
            try:
                data = z.read(d)
                ent = _entropy(data[:4_000_000])
                self.info.setdefault("dex_entropy", {})[d] = round(ent, 2)
                if ent > 6.7 and len(data) > 100_000:
                    self._add("apk_packed", "%s entropy %.2f over %.1f MB" % (d, ent, len(data) / 1048576.0),
                              "High entropy suggests packing/encryption — behaviour is hidden until "
                              "unpacked; run in a sandbox.")
            except Exception:
                pass

        if self.info["native_libs"]:
            self._add("apk_native", "%d native library(ies): %s" % (len(self.info["native_libs"]),
                                                                    ", ".join(self.info["native_libs"][:8])),
                      "Native code is opaque to Java-level review; verify each lib is expected.")

        self.emit("APK analysis done: %d indicator finding(s)" % len(self.findings))
        return {"info": self.info, "findings": self.findings, "log": []}

    def _manifest(self, z):
        aapt = _find_aapt()
        if aapt:
            try:
                r = subprocess.run([aapt, "dump", "xmltree", self.path, "AndroidManifest.xml"],
                                   timeout=90, capture_output=True)
                txt = r.stdout.decode("utf-8", "ignore")
                if len(txt) > 200:
                    return txt, aapt
            except Exception:
                pass
            try:
                r = subprocess.run([aapt, "dump", "badging", self.path], timeout=90, capture_output=True)
                txt = r.stdout.decode("utf-8", "ignore")
                if len(txt) > 200:
                    return txt, aapt
            except Exception:
                pass
        # fallback: binary AXML holds the string pool — pull both UTFs out of it
        try:
            raw = z.read("AndroidManifest.xml")
        except Exception:
            return "", ""
        s8 = raw.decode("utf-8", "ignore")
        s16 = raw.decode("utf-16-le", "ignore")
        return s8 + "\n" + s16, ""
