#!/usr/bin/env python3
"""Scan working tree (all files incl untracked, excluding build dirs) and full Git history."""
import os, re, subprocess, sys, json, hashlib
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXCLUDE_DIRS = {".git", "build", "build-asan", "build-analyze", "build-dbg", ".freebuff"}
MAX_BYTES = 8_000_000

CONNECTION_STRING = re.compile(rb"(?i)\b(server|data source|database|uid|user id|pwd|password)\s*=\s*[^;\s]{3,}")
PRIVATE_IP = re.compile(rb"\b(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[01])\.)\d{1,3}\.\d{1,3}\b")
SUPABASE = re.compile(rb"(?i)\b(supabase|sbp)_[A-Za-z0-9_-]{8,}")

PATTERNS = [
    ("private-key", re.compile(rb"-----BEGIN (RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(rb"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(rb"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("openai-key", re.compile(rb"\bsk-[A-Za-z0-9_-]{20,}\b")),
    ("anthropic-key", re.compile(rb"\bsk-ant-[A-Za-z0-9_-]{10,}\b")),
    ("slack-token", re.compile(rb"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("google-api-key", re.compile(rb"\bAIza[0-9A-Za-z_-]{20,}\b")),
    ("jwt", re.compile(rb"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("credential-url", re.compile(rb"\b[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]{3,}@")),
    ("generic-secret-assign", re.compile(rb"(?i)\b(api[_-]?key|access[_-]?token|secret|password|passwd|pwd)\b\s*[:=]\s*['\"][^'\"]{8,}['\"]")),
]
EMAIL = re.compile(rb"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
ABS_PATH = re.compile(rb"(?i)\b[A-Za-z]:\\(?:Users|NetSentry|Program Files)[^\s\"']*")
SUSPICIOUS_EXT = {".env", ".pem", ".key", ".pfx", ".p12", ".crt", ".cer", ".kdbx"}
SUSPICIOUS_NAME = ["id_rsa", "id_ed25519", ".env", "credentials", "secrets.json", "token"]

def redact(m: bytes) -> str:
    s = m.decode("utf-8", "replace")
    return s[:4] + f"…<redacted len={len(s)}>" if len(s) > 8 else "<redacted>"

def scan_bytes(name, data, origin, findings):
    for label, pat in PATTERNS:
        for m in pat.finditer(data):
            findings.append({"file": name, "origin": origin, "type": label, "match": redact(m.group(0))[:80]})
    for m in CONNECTION_STRING.finditer(data):
        findings.append({"file": name, "origin": origin, "type": "possible-connection-string", "match": "<redacted>"})
    for m in SUPABASE.finditer(data):
        findings.append({"file": name, "origin": origin, "type": "supabase-key", "match": redact(m.group(0))[:40]})
    # Private IPs are reported as a count only: synthetic fixtures and docs use them by design.
    ips = PRIVATE_IP.findall(data)
    if ips and origin == "worktree":
        findings.append({"file": name, "origin": origin, "type": "private-ip-count", "matches": len(ips)})

def main():
    findings = []
    inspected = 0
    # --- working tree ---
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE_DIRS]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            rel = os.path.relpath(p, ROOT).replace(os.sep, "/")
            ext = os.path.splitext(fn)[1].lower()
            if ext in SUSPICIOUS_EXT or any(s in fn.lower() for s in SUSPICIOUS_NAME):
                findings.append({"file": rel, "origin": "filename", "type": "suspicious-name-or-ext", "match": fn})
            if os.path.getsize(p) > MAX_BYTES:
                continue
            inspected += 1
            try:
                data = open(p, "rb").read()
            except OSError:
                continue
            scan_bytes(rel, data, "worktree", findings)
    # pcap fixtures: printable strings to confirm synthetic nature (handled separately)
    # --- git history: all blobs in all commits ---
    commits = subprocess.run(["git", "rev-list", "--all"], cwd=ROOT, capture_output=True, text=True).stdout.split()
    hist_files = 0
    hist_findings = []
    seen_blobs = set()
    for c in commits:
        out = subprocess.run(["git", "ls-tree", "-r", c], cwd=ROOT, capture_output=True, text=True).stdout
        for line in out.splitlines():
            parts = line.split()
            if len(parts) < 4:
                continue
            blob, name = parts[2], " ".join(parts[3:])
            if blob in seen_blobs:
                continue
            seen_blobs.add(blob)
            ext = os.path.splitext(name)[1].lower()
            if ext in SUSPICIOUS_EXT or any(s in os.path.basename(name).lower() for s in SUSPICIOUS_NAME):
                hist_findings.append({"commit": c[:9], "file": name, "type": "suspicious-name-or-ext"})
            size = subprocess.run(["git", "cat-file", "-s", blob], cwd=ROOT, capture_output=True, text=True).stdout.strip()
            if not size.isdigit() or int(size) > MAX_BYTES:
                continue
            hist_files += 1
            data = subprocess.run(["git", "cat-file", "-p", blob], cwd=ROOT, capture_output=True).stdout
            before = len(hist_findings)
            scan_bytes(name, data, f"history:{c[:9]}", hist_findings)
    # --- emails / abs paths in tracked text files only (summary, not findings) ---
    tracked = subprocess.run(["git", "ls-files"], cwd=ROOT, capture_output=True, text=True).stdout.splitlines()
    emails, absp = {}, {}
    for rel in tracked:
        p = os.path.join(ROOT, rel)
        if not os.path.isfile(p) or os.path.getsize(p) > MAX_BYTES:
            continue
        data = open(p, "rb").read()
        for m in EMAIL.findall(data):
            emails.setdefault(m.decode(), []).append(rel)
        for m in ABS_PATH.findall(data):
            absp.setdefault(redact(m)[:60], []).append(rel)
    report = {
        "files_inspected_worktree": inspected,
        "tracked_files": len(tracked),
        "commits_scanned": len(commits),
        "unique_blobs_scanned_history": hist_files,
        "worktree_findings": findings,
        "history_findings": hist_findings,
        "emails_in_tracked": {k: sorted(set(v))[:5] for k, v in emails.items()},
        "abs_paths_in_tracked": {k: sorted(set(v))[:5] for k, v in absp.items()},
    }
    print(json.dumps(report, indent=1)[:12000])
    open(os.path.join(ROOT, "qa", "secret-audit.json"), "w").write(json.dumps(report, indent=1))
    print("\nWrote qa/secret-audit.json (gitignored)")

if __name__ == "__main__":
    main()
