#!/usr/bin/env python3
"""Privacy scan: fails on anything that looks like a real identifier, personal data or private material.

Adapted from the author's earlier public reference repositories.
Checks (each proven by --self-test):
  P-1 cloud-drive or document URLs, and drive-style object ids (33+ url-safe chars starting with 1)
  P-2 e-mail addresses
  P-3 chat-bot tokens and group chat ids
  P-4 dated ids: an uppercase prefix of 2 to 12 letters or digits, a hyphen, a valid date 2000-2029 (2030 is not matched)
  P-5 denylisted personal, employer and private-project terms, loaded only from the private file named by
      the PRIVACY_DENYLIST environment variable (never committed; compared by sha256). If it is set at all, it
      must name a readable UTF-8 file with terms, or the program exits 2. Exempt from P-5 are only the exact,
      owner-approved public attribution lines in APPROVED_LINES, each pinned to one file by the sha256 of the
      whole stripped line. The same text elsewhere, an edited line or a denylisted word anywhere else fails.
  P-6 private keys and generic secret assignments
  P-7 absolute personal home-directory paths
Files: tracked files in a git work tree, otherwise all but .git and caches. Every UTF-8 file is scanned, this one
and extensionless files included (one pinned control line: SELF_CONTROLS); others are reported as binary, never ignored.
Usage: python3 tests/privacy_scan.py [--self-test]
"""
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SKIP_DIRS = {".git", "__pycache__"}
SELF = "tests/privacy_scan.py"

PATTERNS = [
    ("P-1", re.compile(r"https?://(drive|docs)\.google\.com/\S+|(?<![A-Za-z0-9_-])1[A-Za-z0-9_-]{32,43}(?![A-Za-z0-9_-])")),
    ("P-2", re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")),
    ("P-3", re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{35}\b|(?<!\d)-100\d{10}(?!\d)")),
    ("P-4", re.compile(r"(?<![A-Za-z0-9])[A-Z][A-Z0-9]{1,11}-20[0-2]\d(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])(?!\d)")),
    ("P-6", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|(?i:\b(api[_-]?key|secret|password|token)\b\s*[:=]\s*['\"][^'\"]{8,}['\"])")),
    ("P-7", re.compile(r"/home/(?!runner\b)[a-z][a-z0-9_-]*/|/Users/[A-Za-z][^/\s]*/|[A-Za-z]:\\\\?Users\\\\?[A-Za-z]")),
]
try:  # a set variable without a readable UTF-8 file of terms is refused in __main__ (exit 2)
    DENY_SHA256 = {hashlib.sha256(l.strip().lower().encode()).hexdigest() for l in Path(_deny).read_bytes().decode("utf-8")
                   .splitlines() if l.strip() and not l.startswith("#")} if (_deny := os.environ.get("PRIVACY_DENYLIST")) else set()
except (OSError, ValueError):
    DENY_SHA256 = set()
WORD = re.compile(r"[A-Za-z][A-Za-z'-]{2,}")
# (file, sha256 of the exact stripped line). Empty: this package has no approved attribution line yet; any
# addition needs the owner's decision.
APPROVED_LINES = set()
BINARY = []
SELF_CONTROLS = {("P-6", 103, '        "P-6": \'api_key = "' + 'abcdefghijklmnop"\',')}  # (rule, line, whole line) in this file only


def files(root: Path):
    try:
        out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True)
        listed = [root / p for p in out.stdout.decode().split("\0") if p]
        if listed:
            for p in sorted(listed):
                if p.is_file() and not (set(p.relative_to(root).parts) & SKIP_DIRS):
                    yield p
            return
    except (OSError, subprocess.CalledProcessError):
        pass
    for p in sorted(root.rglob("*")):
        if p.is_file() and not (set(p.relative_to(root).parts) & SKIP_DIRS):
            yield p


def scan(root: Path) -> list:
    hits = []
    for p in files(root):
        rel = p.relative_to(root).as_posix()
        try:
            text = p.read_bytes().decode("utf-8")
        except UnicodeDecodeError:
            if rel not in BINARY:
                BINARY.append(rel)
            continue
        for cid, rx in PATTERNS:
            for m in rx.finditer(text):
                if cid == "P-1" and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", m.group(0)):
                    continue   # lower-case hex of commit/content-hash length (pinned actions, sha256), not a drive id
                n = text.count("\n", 0, m.start()) + 1
                if rel == SELF and any((cid, n) == c[:2] and text.splitlines()[n - 1] == c[2] for c in SELF_CONTROLS):
                    continue
                hits.append((cid, rel, m.group(0)[:12] + "…"))
        for n, line in enumerate(text.splitlines(), 1):
            if (rel, hashlib.sha256(line.strip().encode()).hexdigest()) in APPROVED_LINES:
                continue
            for w in set(WORD.findall(line)):
                if hashlib.sha256(w.lower().encode()).hexdigest() in DENY_SHA256:
                    hits.append(("P-5", f"{rel}:{n}", "denylisted term"))
    return hits


def self_test() -> bool:
    samples = {
        "P-1": "see " + "https://" + "drive" + ".google.com/file/d/x/view and id " + "1" + "AbCdEfGhIjKlMnOp" + "QrStUvWxYz012345",
        "P-2": "mail someone" + "@example.org",
        "P-3": "bot 123456789:" + "A" * 35,
        "P-4": "reply to " + "EXAMPLE-2024" + "0102-0007",
        "P-6": 'api_key = "abcdefghijklmnop"',
        "P-7": "file at /home/" + "someone/project/x",
    }
    ok = True
    for cid, s in samples.items():
        with tempfile.TemporaryDirectory() as d:
            Path(d, "x.md").write_text(s)
            got = {h[0] for h in scan(Path(d))}
            ok &= cid in got
            print(f"self-test {cid}: {'detected' if cid in got else 'MISSED'}")
    with tempfile.TemporaryDirectory() as d:
        probe = hashlib.sha256(b"zzprobeword").hexdigest()
        approved = "Copyright 2030 Zzprobeword Example"
        allow = ("approved.md", hashlib.sha256(approved.encode()).hexdigest())
        added = probe not in DENY_SHA256
        DENY_SHA256.add(probe)
        APPROVED_LINES.add(allow)
        Path(d, "approved.md").write_text(approved + "\n")
        exact_ok = "P-5" not in {h[0] for h in scan(Path(d))}
        Path(d, "unrelated.md").write_text(approved + "\nhttps://github.com/zzprobeword/private-repo\n")
        other_file = sorted(h[1] for h in scan(Path(d)) if h[0] == "P-5") == ["unrelated.md:1", "unrelated.md:2"]
        Path(d, "unrelated.md").unlink()
        Path(d, "approved.md").write_text(approved + ".\n")
        edited = "P-5" in {h[0] for h in scan(Path(d))}
        APPROVED_LINES.discard(allow)
        if added:
            DENY_SHA256.discard(probe)
        word = exact_ok and other_file and edited
    ok &= word
    print(f"self-test P-5: {'exact approved line only; same text elsewhere, URL and edited line detected' if word else 'MISSED'} (private list {'loaded: %d terms' % len(DENY_SHA256) if DENY_SHA256 else 'not configured'})")
    with tempfile.TemporaryDirectory() as d:
        Path(d, "NOEXTENSION").write_text("mail someone" + "@example.org")
        ext = "P-2" in {h[0] for h in scan(Path(d))}
        ok &= ext
        print(f"self-test extensionless file: {'detected' if ext else 'MISSED'}")
    with tempfile.TemporaryDirectory() as d:
        Path(d, "x.md").write_text("synthetic E-001 T-003 scope lab sha256=" + "a" * 64 + " pinned@" + ("0123456789abcdef" * 3)[:40]
                                   + " runner path /home/runner/work/x")
        clean = scan(Path(d)) == []
        ok &= clean
        print(f"self-test clean synthetic sample: {'no hits' if clean else 'FALSE POSITIVE'}")
    with tempfile.TemporaryDirectory() as d:
        Path(d, "x.md").write_text("on 2026-12-18, version 1.2.3, run 20261218, release-20261218, ab-20260101-1, "
                                   "synthetic SYN-20300101-0001 and SYN-19991231-0001")
        quiet = "P-4" not in {h[0] for h in scan(Path(d))}
        Path(d, "x.md").write_text("ids " + "ABC-X12-" + "20250102-0001 and " + "AB-" + "20000101")
        shapes = len([h for h in scan(Path(d)) if h[0] == "P-4"]) == 2
        ok &= quiet and shapes
        print(f"self-test P-4 shape: {'dated ids of any prefix only' if quiet and shapes else 'WRONG'}")
    with tempfile.TemporaryDirectory() as d:
        own = Path(d, SELF)
        own.parent.mkdir()
        own.write_text(Path(__file__).read_text(encoding="utf-8"))
        own_clean = scan(Path(d)) == []
        lines = own.read_text().split("\n")
        lines[102] += "  # edited"
        own.write_text("\n".join(lines))
        pin_exact = ("P-6", SELF) in {h[:2] for h in scan(Path(d))}
        own.write_text(Path(__file__).read_text(encoding="utf-8") + "\nmail someone" + "@example.org\n")
        own_found = ("P-2", SELF) in {h[:2] for h in scan(Path(d))} and pin_exact
        ok &= own_clean and own_found
        print(f"self-test own file: {'scanned like any other file' if own_clean and own_found else 'NOT SCANNED OR NOT CLEAN'}")
    refused, valid = True, False
    for case in ("missing", "empty file", "comments only", "invalid UTF-8", "directory", "empty variable", "valid"):
        with tempfile.TemporaryDirectory() as d:
            deny = Path(d, "denylist.txt")
            content = {"empty file": b"", "comments only": b"# none\n", "invalid UTF-8": b"\xff\xfe\n",
                       "valid": ("qqsynthetic" + "term\n").encode()}.get(case)
            if content is not None:
                deny.write_bytes(content)
            setting = {"directory": d, "empty variable": ""}.get(case, str(deny))
            env = dict(os.environ, PRIVACY_DENYLIST=setting)
            for mode in ([], ["--self-test"]) if case != "valid" else ([],):
                run = subprocess.run([sys.executable, "-B", str(Path(__file__).resolve())] + mode, env=env, capture_output=True)
                out = run.stdout + run.stderr
                if case == "valid":
                    valid = run.returncode == 0 and b"1 terms" in out
                else:
                    refused &= run.returncode == 2 and b"Traceback" not in out and d.encode() not in out
    ok &= refused and valid
    print(f"self-test private list set but unusable: {'refused, no path, no traceback' if refused else 'NOT REFUSED'}; "
          f"valid list: {'loaded' if valid else 'NOT LOADED'}")
    return ok


if __name__ == "__main__":
    if "PRIVACY_DENYLIST" in os.environ and not DENY_SHA256:
        print("P-5 private denylist: PRIVACY_DENYLIST is set but names no readable file with terms; refusing to scan")
        sys.exit(2)
    if "--self-test" in sys.argv:
        sys.exit(0 if self_test() else 1)
    hits = scan(ROOT)
    for h in hits:
        print("FINDING", *h)
    print(f"P-5 private denylist: {'%d terms' % len(DENY_SHA256) if DENY_SHA256 else 'not configured (public run)'}")
    print(f"{sum(1 for _ in files(ROOT)) - len(BINARY)} text files scanned (extensionless included), "
          f"{len(BINARY)} binary skipped{': ' + ', '.join(BINARY) if BINARY else ''}, {len(hits)} finding(s)")
    sys.exit(1 if hits else 0)
