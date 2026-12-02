"""knowledge.py — finding metadata, CVSS v3.1 scoring, and pattern libraries.

Self-contained (no external deps) so it works inside the exe and in Docker.
Severity here is about *impact if real*; every finding is an indicator that a
human still has to confirm.
"""
import re

# key -> (severity, title, remediation, CWE)
FINDINGS = {
    # ---- web / server ----
    "xss": ("HIGH", "Reflected input in response (possible XSS)",
            "Context-encode output and validate input; add a Content-Security-Policy.",
            "CWE-79"),
    "sqli": ("CRITICAL", "SQL error text / injection indicator",
             "Use parameterized queries; never concatenate input into SQL.",
             "CWE-89"),
    "cmd_injection": ("CRITICAL", "Command injection indicator",
                      "Avoid shell invocation; pass argument arrays and allowlist input.",
                      "CWE-78"),
    "ttsi": ("HIGH", "Path traversal / sensitive file exposure indicator",
             "Normalize and allowlist paths; never build filesystem paths from input.",
             "CWE-22"),
    "open_dir": ("MEDIUM", "Directory listing exposed",
                 "Disable auto-indexing in the web server.",
                 "CWE-548"),
    "subdir": ("INFO", "Interesting path reachable",
               "Confirm it is intended to be public; remove or protect it.",
               "CWE-200"),
    "catchall": ("INFO", "Server answers 200 for unknown paths (catch-all)",
                 "Fix routing so missing paths return 404; it breaks detection tools.",
                 "CWE-391"),
    # ---- API ----
    "api_unauth": ("HIGH", "API endpoint answered without credentials",
                   "Require authentication on every data endpoint; deny by default.",
                   "CWE-306"),
    "api_cors": ("HIGH", "Permissive CORS (Access-Control-Allow-Origin: *)",
                 "Reflect only allowlisted origins, and never with credentials.",
                 "CWE-942"),
    "api_verbose": ("MEDIUM", "Verbose error / stack trace returned",
                    "Return generic errors; log details server-side only.",
                    "CWE-209"),
    "api_docs": ("MEDIUM", "API documentation exposed",
                 "Restrict API docs to authorized networks/users.",
                 "CWE-200"),
    "api_methods": ("MEDIUM", "Unusual HTTP methods allowed",
                    "Allowlist methods per route; disable TRACE/TRACK.",
                    "CWE-650"),
    "api_secret": ("CRITICAL", "Credential or key in API response",
                   "Remove secrets from responses; rotate anything exposed.",
                   "CWE-200"),
    "jwt_weak": ("HIGH", "JWT using 'none' or a weak/absent signature check",
                 "Enforce a strong algorithm server-side and verify signatures.",
                 "CWE-347"),
    "ssti": ("CRITICAL", "Server-side template injection (arithmetic evaluated)",
             "Never build templates from user input; use sandboxed rendering.",
             "CWE-1336"),
    "open_redirect": ("MEDIUM", "Open redirect (off-site Location header)",
                      "Allowlist redirect targets or use relative paths only.",
                      "CWE-601"),
    "web_verbose": ("MEDIUM", "Stack trace or DB error leaked to the client",
                    "Return generic errors; log details server-side.",
                    "CWE-209"),
    "rate_limit": ("LOW", "No obvious rate limiting on a login/API path",
                   "Add rate limiting and lockout; monitor for credential stuffing.",
                   "CWE-770"),
    # ---- page content / malware ----
    "web_ext_script": ("MEDIUM", "Page loads script(s) from an external domain",
                       "Verify every third-party script; use SRI and a CSP allowlist.",
                       "CWE-829"),
    "web_obfuscated": ("HIGH", "Obfuscated JavaScript (eval/atob/fromCharCode)",
                       "De-obfuscate and review; obfuscation in production pages is a "
                       "red flag for injected malware.",
                       "CWE-506"),
    "web_miner": ("HIGH", "Cryptominer indicators in page source",
                  "Remove the miner and find the injection point (often a compromised "
                  "script or template).",
                  "CWE-506"),
    "web_hidden_iframe": ("HIGH", "Hidden iframe or zero-size frame",
                          "Remove; hidden frames are used for clickjacking/malvertising.",
                          "CWE-1021"),
    "web_form_foreign": ("HIGH", "Form posts to a foreign domain (exfiltration risk)",
                         "Point the action at your own host; investigate tampering.",
                         "CWE-829"),
    "web_meta_refresh": ("MEDIUM", "Meta refresh redirects off-site",
                         "Remove; off-site automatic redirects hurt users.",
                         "CWE-601"),
    "web_webshell": ("CRITICAL", "Webshell signature in page source",
                     "Treat as compromise: isolate, review upload paths, rebuild from "
                     "a known-good source.",
                     "CWE-506"),
    "web_comment_secret": ("MEDIUM", "Credentials or internal notes left in a comment",
                           "Strip developer comments from production output.",
                           "CWE-615"),
    "web_mixed_content": ("LOW", "HTTPS page loads resources over HTTP",
                          "Serve every resource over HTTPS.",
                          "CWE-319"),
    "web_security_headers": ("LOW", "Missing baseline security headers",
                             "Add HSTS, CSP, X-Content-Type-Options, Referrer-Policy, "
                             "and frame-ancestors.",
                             "CWE-693"),
    # ---- APK ----
    "apk_debuggable": ("HIGH", "APK is debuggable (android:debuggable=true)",
                       "Build release variants; debuggable apps expose data to adb.",
                       "CWE-489"),
    "apk_cleartext": ("HIGH", "App allows cleartext HTTP traffic",
                      "Remove usesCleartextTraffic and use HTTPS everywhere.",
                      "CWE-319"),
    "apk_exported": ("HIGH", "Exported component(s) reachable by other apps",
                     "Protect exported activities/services with permissions or unexport.",
                     "CWE-926"),
    "apk_backup": ("HIGH", "allowBackup=true lets app data be extracted via adb",
                   "Set android:allowBackup=false for data-bearing apps.",
                   "CWE-538"),
    "apk_secret": ("CRITICAL", "Secret or API key embedded in app assets",
                   "Move secrets server-side and rotate anything shipped.",
                   "CWE-798"),
    "apk_webview": ("HIGH", "Risky WebView bridge (addJavascriptInterface / JS enabled)",
                    "Restrict JavaScript bridges; only expose annotated, minimal APIs.",
                    "CWE-749"),
    "apk_permission": ("MEDIUM", "Sensitive permission requested",
                       "Request the minimum; justify each sensitive permission.",
                       "CWE-250"),
    "apk_urls": ("INFO", "Third-party endpoints embedded in the app",
                 "Review callbacks/analytics for anything unexpected.",
                 "CWE-200"),
    "apk_native": ("MEDIUM", "Native libraries packaged (no source review)",
                   "Verify each .so; native code bypasses Java-level review.",
                   "CWE-1104"),
    "apk_packed": ("MEDIUM", "High-entropy DEX suggests packing/obfuscation",
                   "Unpack in a sandbox and review; packers hide behaviour.",
                   "CWE-656"),
    "apk_cert": ("INFO", "Signing certificate details",
                 "Confirm the signer is yours and not a debug key.",
                 "CWE-295"),
    "apk_debug_cert": ("HIGH", "Signed with a debug certificate",
                       "Never ship debug-signed builds.",
                       "CWE-489"),
    # ---- code / data ----
    "code_secret": ("CRITICAL", "Hardcoded credential or private key",
                    "Remove from source, rotate, and load from a secret store.",
                    "CWE-798"),
    "code_sql_concat": ("HIGH", "SQL built by string concatenation",
                        "Use parameterized queries.",
                        "CWE-89"),
    "code_shell": ("HIGH", "Shell command built from input (shell=True / os.system)",
                   "Use argument lists and validate input.",
                   "CWE-78"),
    "code_eval": ("HIGH", "Dynamic code execution (eval/exec/Function)",
                  "Remove dynamic execution; parse data instead.",
                  "CWE-95"),
    "code_deserialize": ("CRITICAL", "Unsafe deserialization (pickle/yaml.load)",
                         "Use safe loaders (yaml.safe_load) or a data format.",
                         "CWE-502"),
    "code_tls_off": ("HIGH", "TLS verification disabled (verify=False)",
                     "Re-enable verification with a proper trust store.",
                     "CWE-295"),
    "code_debug": ("MEDIUM", "Debug mode enabled in code",
                   "Disable debug in production builds.",
                   "CWE-489"),
    "code_weak_hash": ("MEDIUM", "Weak hash (MD5/SHA1) used",
                       "Use SHA-256 or better, or bcrypt/argon2 for passwords.",
                       "CWE-327"),
    "code_xxe": ("HIGH", "XML parser with entities enabled (XXE)",
                 "Disable external entities and DTD processing.",
                 "CWE-611"),
    "code_path": ("MEDIUM", "File path built from user input",
                  "Normalize and allowlist paths.",
                  "CWE-22"),
    "code_reverse_shell": ("CRITICAL", "Reverse-shell pattern",
                           "Confirmed-malicious code. Remove and treat the host as "
                           "compromised.",
                           "CWE-506"),
    "code_webshell": ("CRITICAL", "Webshell pattern",
                      "Confirmed-malicious. Isolate the host and rebuild.",
                      "CWE-506"),
    "code_keylogger": ("CRITICAL", "Keyboard hook / input capture API",
                       "Spyware behaviour. Remove and investigate the source.",
                       "CWE-506"),
    "code_exfil": ("CRITICAL", "Exfiltration endpoint (paste/webhook/bot API)",
                   "Data-theft pattern. Remove and rotate exposed data.",
                   "CWE-506"),
    "code_persistence": ("HIGH", "Persistence mechanism (Run key/cron/systemd)",
                         "Remove; verify with the user whether it is intended.",
                         "CWE-506"),
    "code_miner": ("HIGH", "Crypto-miner indicators",
                   "Remove; check how the binary arrived.",
                   "CWE-506"),
    "code_ransom": ("CRITICAL", "Ransomware note/extension markers",
                    "Isolate immediately and restore from a known-good backup.",
                    "CWE-506"),
    "code_encoded_blob": ("MEDIUM", "Large encoded blob (possible payload)",
                          "Decode and review before running anything.",
                          "CWE-506"),
    "code_env_file": ("HIGH", ".env / config file containing secrets",
                      "Keep secrets out of the repo and rotate them.",
                      "CWE-538"),
}

# CVSS v3.1 metric weights
_AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
_AC = {"L": 0.77, "H": 0.44}
_PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}
_PR_C = {"N": 0.85, "L": 0.68, "H": 0.5}
_UI = {"N": 0.85, "R": 0.62}
_CIA = {"H": 0.56, "L": 0.22, "N": 0.0}


def _roundup(x):
    """CVSS v3.1 spec roundup: round up to one decimal, avoiding float drift."""
    int_input = int(round(x * 100000))
    if int_input % 10000 == 0:
        return int_input / 100000.0
    return (int_input // 10000 + 1) / 10.0


def cvss31(vector):
    """Base score from a CVSS v3.1 vector string. Returns (score, rating)."""
    m = dict(p.split(":", 1) for p in vector.split("/") if ":" in p)
    scope_c = m.get("S", "U") == "C"
    av = _AV.get(m.get("AV", "N"), 0.85)
    ac = _AC.get(m.get("AC", "L"), 0.77)
    pr = (_PR_C if scope_c else _PR_U).get(m.get("PR", "N"), 0.85)
    ui = _UI.get(m.get("UI", "N"), 0.85)
    iss = 1 - ((1 - _CIA.get(m.get("C", "N"), 0.0)) *
               (1 - _CIA.get(m.get("I", "N"), 0.0)) *
               (1 - _CIA.get(m.get("A", "N"), 0.0)))
    if scope_c:
        impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
    else:
        impact = 6.42 * iss
    expl = 8.22 * av * ac * pr * ui
    if impact <= 0:
        return 0.0, "NONE"
    raw = min((impact + expl) * (1.08 if scope_c else 1.0), 10)
    score = _roundup(raw)
    rating = ("CRITICAL" if score >= 9 else "HIGH" if score >= 7 else
              "MEDIUM" if score >= 4 else "LOW" if score > 0 else "NONE")
    return score, rating


# key -> (vector, attack path note) used when a finding maps to a scored issue
EXPLOIT = {
    "sqli": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Read/modify the whole database"),
    "cmd_injection": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "Run commands as the web user"),
    "xss": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "Run script in a victim's session"),
    "ttsi": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Read files outside the web root"),
    "api_unauth": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:L/A:N", "Read/write data without credentials"),
    "api_cors": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:L/A:N", "Exfiltrate data from a logged-in victim's browser"),
    "api_secret": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", "Use the exposed key against its service"),
    "web_obfuscated": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", "Malicious script in visitors' browsers"),
    "web_miner": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:N/A:H", "Steal visitor CPU for mining"),
    "web_hidden_iframe": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:H/A:N", "Clickjacking / malvertising"),
    "web_form_foreign": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:H/I:H/A:N", "Credentials posted to an attacker"),
    "web_webshell": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "Full server control"),
    "apk_secret": ("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", "Use the shipped key from any device"),
    "apk_exported": ("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "Malicious app calls the component"),
    "apk_debuggable": ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", "adb attach extracts app data"),
    "apk_backup": ("CVSS:3.1/AV:P/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "adb backup pulls private data"),
    "apk_webview": ("CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:C/C:H/I:H/A:N", "Bridge reached from loaded web content"),
    "apk_packed": ("CVSS:3.1/AV:L/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "Hidden behaviour, needs unpacking"),
    "apk_debug_cert": ("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N", "Trivial to rebuild/repack"),
    "code_secret": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:N", "Use the credential against its service"),
    "code_reverse_shell": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "Interactive control of the host"),
    "code_webshell": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "Remote code execution"),
    "code_keylogger": ("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", "Harvest keystrokes/credentials"),
    "code_exfil": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N", "Ship stolen data out"),
    "code_deserialize": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Code execution via crafted object"),
    "code_ransom": ("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "Encrypt data for extortion"),
    "code_miner": ("CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:H", "Burn host CPU for someone else"),
    "code_shell": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Command execution via input"),
    "code_eval": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "Arbitrary code execution"),
    "code_xxe": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N", "Read files / SSRF via XML"),
    "code_tls_off": ("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:N", "Man-in-the-middle the connection"),
    "code_persistence": ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", "Survive reboot"),
    "code_env_file": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N", "Use every secret in the file"),
    "ssti": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "Template evaluation reaches code execution"),
    "open_redirect": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", "Send users to an attacker's site"),
    "web_verbose": ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", "Learn internals/paths/versions"),
}

# ---------------------------------------------------------------------------
# Pattern libraries
# ---------------------------------------------------------------------------
SECRETS = [
    ("AWS access key id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("AWS secret key", re.compile(r"(?i)aws_secret_access_key\s*[=:]\s*['\"]([A-Za-z0-9/+=]{40})['\"]")),
    ("Google API key", re.compile(r"AIza[0-9A-Za-z\-_]{35}")),
    ("Stripe live key", re.compile(r"sk_live_[0-9a-zA-Z]{24,}")),
    ("Stripe test key", re.compile(r"sk_test_[0-9a-zA-Z]{24,}")),
    ("GitHub token", re.compile(r"gh[pousr]_[A-Za-z0-9]{36,}")),
    ("Slack token", re.compile(r"xox[baprs]-[0-9A-Za-z\-]{10,}")),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b")),
    ("Discord webhook", re.compile(r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[A-Za-z0-9_-]+")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b")),
    ("Basic auth in URL", re.compile(r"https?://[^/\s:@]{3,40}:[^/\s:@]{3,40}@")),
    ("Generic password assignment", re.compile(r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?token)\s*[=:]\s*['\"]([^'\"]{8,64})['\"]")),
    ("SendGrid key", re.compile(r"SG\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}")),
    ("Twilio SID", re.compile(r"AC[0-9a-fA-F]{32}")),
    ("Heroku key", re.compile(r"(?i)heroku[_-]?api[_-]?key\s*[=:]\s*['\"]?[0-9a-f-]{36}")),
]

# code scanning: (key, compiled regex) — indicator of malicious or exploitable code
CODE_PATTERNS = [
    ("code_reverse_shell", re.compile(r"(?i)(bash\s+-i\s+>&\s*/dev/tcp/|/dev/tcp/\d{1,3}\.\d{1,3}|nc\s+-e\s+/bin/(?:ba)?sh|socket\.socket\(.*\)[\s\S]{0,120}dup2|os\.dup2|pty\.spawn|subprocess.*\[.*(?:/bin/sh|cmd\.exe).*\]\s*,\s*stdin)")),
    ("code_webshell", re.compile(r"(?i)(eval\s*\(\s*\$_(?:POST|GET|REQUEST|COOKIE)|system\s*\(\s*\$_(?:POST|GET)|passthru\s*\(\s*\$_(?:POST|GET)|shell_exec\s*\(\s*\$_|assert\s*\(\s*\$_(?:POST|GET)|c99shell|r57shell|WSO\s*\d\.\d|b374k|<%[^>]*eval\s+request)")),
    ("code_keylogger", re.compile(r"(?i)(GetAsyncKeyState|SetWindowsHookEx|WH_KEYBOARD|pynput\.keyboard|keyboard\.on_press|keylogger|/dev/input/event\d)")),
    ("code_exfil", re.compile(r"(?i)(pastebin\.com/raw|api\.telegram\.org/bot\d+:[A-Za-z0-9_-]+|discord\.com/api/webhooks|transfer\.sh|0x0\.st|ngrok\.io|requestbin|pipedream\.net|/exfil|upload\?data=)")),
    ("code_persistence", re.compile(r"(?i)((HKEY_)?(CURRENT_USER|LOCAL_MACHINE)[\\/]+Software[\\/]+Microsoft[\\/]+Windows[\\/]+CurrentVersion[\\/]+Run|schtasks\s+/create|crontab\s+-|\*/1 \* \* \* \*|systemctl\s+enable|LaunchAgents|winlogon\s+shell)")),
    ("code_miner", re.compile(r"(?i)(stratum\+tcp://|xmrig|coinhive|cryptonight|moneroocean|c3pool|nanopool|minergate|randomx)")),
    ("code_ransom", re.compile(r"(?i)(your files (?:have been|are) encrypted|decrypt(?:ion)? key|ransom|bitcoin address.{0,40}decrypt|\.locked\b|\.crypt$|wallpaper.{0,20}ransom)")),
    ("code_sql_concat", re.compile(r"(?i)((?:execute|executeQuery|query|raw)\s*\(\s*[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*[\"']\s*(?:\+|%|\{|\|)|\"(?:SELECT|INSERT|UPDATE|DELETE)[^\"]*\"\s*\+\s*\w|f[\"'](?:SELECT|INSERT|UPDATE|DELETE)[^\"']*\{)")),
    ("code_shell", re.compile(r"(?i)(shell\s*=\s*True|os\.system\s*\(|os\.popen\s*\(|subprocess\.(?:call|run|Popen)\s*\([^)]*\+\s*\w|child_process\.exec\s*\(|Runtime\.getRuntime\(\)\.exec)")),
    ("code_eval", re.compile(r"(?i)((?<![\w.])(eval|exec)\s*\(|new\s+Function\s*\(|compile\s*\([^)]*['\"]exec['\"]|vm\.runInNewContext|pickle\.loads|marshal\.loads)")),
    ("code_deserialize", re.compile(r"(?i)(yaml\.load\s*\((?![^)]*Loader\s*=\s*yaml\.SafeLoader)|pickle\.load\s*\(|cPickle\.load|cPickle\.loads|ObjectInputStream|unserialize\s*\(|readObject\s*\(\))")),
    ("code_tls_off", re.compile(r"(?i)(verify\s*=\s*False|InsecureRequestWarning|CURLOPT_SSL_VERIFYPEER\s*,\s*(?:0|false)|NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*['\"]?0|TrustAllCerts|ALLOW_ALL_HOSTNAME_VERIFIER)")),
    ("code_debug", re.compile(r"(?i)(app\.run\([^)]*debug\s*=\s*True|DEBUG\s*=\s*True|debug:\s*true|WP_DEBUG.?\s*,?\s*true|display_errors\s*=\s*On)")),
    ("code_weak_hash", re.compile(r"(?i)(hashlib\.(?:md5|sha1)\s*\(|md5\s*\(|MessageDigest\.getInstance\s*\(\s*[\"'](?:MD5|SHA-?1)[\"']|createHash\s*\(\s*[\"'](?:md5|sha1)[\"'])")),
    ("code_xxe", re.compile(r"(?i)(XMLParser\s*\(|resolve_entities|libxml_disable_entity_loader\s*\(\s*false|DocumentBuilderFactory\.newInstance|SAXParserFactory\.newInstance|setFeature\s*\(\s*[\"'][^\"']*disallow-doctype)")),
    ("code_path", re.compile(r"(?i)(open\s*\(\s*(?:request\.|params|user_|input|argv|\$_GET)|\bfile_get_contents\s*\(\s*\$_|readfile\s*\(\s*\$_|send_file\s*\(\s*(?:request|params)|fs\.readFileSync\s*\(\s*req\.)")),
]

# page-level malware indicators
WEB_MALWARE = [
    ("web_obfuscated", re.compile(r"(?i)(eval\s*\(\s*(?:atob|unescape|decodeURIComponent)|document\.write\s*\(\s*unescape|String\.fromCharCode\s*\(\s*\d+(?:\s*,\s*\d+){8,}|_0x[a-f0-9]{4,}\s*=\s*\[)")),
    ("web_miner", re.compile(r"(?i)(coinhive|cryptonight|miner\.start|CoinIMP|webminepool|stratum\+tcp|jsecoin|deepMiner|cryptoloot|authedmine)")),
    ("web_webshell", re.compile(r"(?i)(c99shell|r57shell|b374k|eval\s*\(\s*\$_POST|passthru\s*\(\s*\$_GET)")),
]

LOSSLESS_EXT = {".html", ".htm", ".js", ".mjs", ".jsx", ".ts", ".tsx", ".py", ".php", ".rb",
                ".java", ".kt", ".cs", ".go", ".rs", ".c", ".h", ".cpp", ".hpp", ".sql",
                ".sh", ".bash", ".ps1", ".bat", ".cmd", ".pl", ".lua", ".swift", ".m",
                ".yml", ".yaml", ".json", ".xml", ".env", ".ini", ".cfg", ".conf", ".toml",
                ".txt", ".md", ".csv", ".properties", ".gradle", ".tf", ".dockerfile", ""}

BINARY_EXT = {".exe", ".dll", ".so", ".dylib", ".bin", ".apk", ".jar", ".class", ".pyc", ".dex", ".odex", ".vdex",
              ".zip", ".gz", ".tar", ".7z", ".rar", ".png", ".jpg", ".jpeg", ".gif", ".webp",
              ".ico", ".mp3", ".mp4", ".mov", ".avi", ".pdf", ".woff", ".woff2", ".ttf", ".db"}

APK_PERMISSIONS = {
    "android.permission.READ_SMS": "reads text messages",
    "android.permission.RECEIVE_SMS": "intercepts SMS (2FA theft)",
    "android.permission.SEND_SMS": "sends premium SMS",
    "android.permission.READ_CALL_LOG": "reads call history",
    "android.permission.RECORD_AUDIO": "microphone",
    "android.permission.CAMERA": "camera",
    "android.permission.ACCESS_FINE_LOCATION": "precise location",
    "android.permission.READ_CONTACTS": "contacts",
    "android.permission.WRITE_EXTERNAL_STORAGE": "writes shared storage",
    "android.permission.READ_EXTERNAL_STORAGE": "reads shared storage",
    "android.permission.REQUEST_INSTALL_PACKAGES": "installs other apps (dropper)",
    "android.permission.SYSTEM_ALERT_WINDOW": "draws over other apps",
    "android.permission.BIND_ACCESSIBILITY_SERVICE": "accessibility abuse (banking trojans)",
    "android.permission.BIND_DEVICE_ADMIN": "device administration",
    "android.permission.PROCESS_OUTGOING_CALLS": "monitors calls",
    "android.permission.READ_PHONE_STATE": "device identifiers",
    "android.permission.QUERY_ALL_PACKAGES": "enumerates installed apps",
}
