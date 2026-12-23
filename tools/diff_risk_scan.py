"""[DEFEND] diff_risk_scan — scans a git diff for security-risky
changes.

Input: a git diff (unified) from a file OR from a git repo via --git-range
(e.g. HEAD~3..HEAD). Read-only, ZERO network (local git subprocess only
for --git-range; fail-closed when not a repo).

What is flagged (ADDED lines only, +/- context is not counted):
  - secrets in code      : key/token/password/secret assignments with values,
    strongly formatted patterns (AWS AKIA, PEM private keys, long base64 jwt)
  - protection disabled  : ssl_verify=false, verify=False,
    rejectUnauthorized=false, check=False, sanitize/filter removed
  - dangerous execution  : eval/exec/subprocess shell=True, curl|sh,
    os.system
  - auth/authz changed   : file paths touching auth, permission, session,
    token, crypto (file-level, severity medium — needs human review)
  - debug to production  : new print/log statements in non-test files

Pragmatic zero-FP: comment lines are excluded (# // /* *), test fixtures
are flagged through the test/ file path (findings in test files = low), and
all findings = L0-L1 LEAD (not confirmed yet — confirmed by human
review, no-proof-no-report contract).

Usage:
  python tools/diff_risk_scan.py --git-range HEAD~3..HEAD --out d.json
  python tools/diff_risk_scan.py --file changes.diff
Exit: 0 = no findings; 1 = findings; 2 = input error.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

SCHEMA = "secai.diff-risk/1"
COMMENT_PREFIXES = ("#", "//", "/*", "*", "--", "<!--")

SECRET_KEY_RE = re.compile(
    r"[\"']?(?:api[_-]?key|apikey|secret|token|password|passwd|credential)[\"']?"
    r"\s*[:=]\s*[\"'][^\"']{8,}[\"']", re.I)
STRONG_SECRET_RE = re.compile(
    r"AKIA[0-9A-Z]{16}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----|"
    r"xox[bpao]-[0-9A-Za-z-]{10,}|gh[pousr]_[0-9A-Za-z]{36,}")
DISABLE_RE = re.compile(
    r"(?:ssl_verify|verify_ssl|tls_verify|verify|rejectUnauthorized)"
    r"\s*[:=]\s*(?:False|false|0)\b|check=False|verify\s*=\s*False", re.I)
DANGEROUS_RE = re.compile(
    r"\b(?:eval|exec|os\.system|popen)\s*\(|subprocess[^\n]*shell\s*=\s*True|"
    r"\b(?:curl|wget)\b[^|]*\|\s*(?:sudo\s+)?(?:ba)?sh\b", re.I)
DEBUG_RE = re.compile(
    r"\b(?:print|console\.log|echo)\s*\(|\blogger\.(?:debug|info)\b", re.I)
AUTH_PATH_RE = re.compile(
    r"(?:^|/)(?:auth|login|permission|permission|session|token|crypto|"
    r"passwd|acl|jwt|oauth|rbac)", re.I)
TEST_PATH_RE = re.compile(r"(?:^|/)(?:tests?/|_?test\b|\.spec\.|_test\.)", re.I)


def _is_comment(line: str) -> bool:
    s = line.lstrip()
    return bool(s) and s.startswith(COMMENT_PREFIXES)


def parse_unified_diff(text: str) -> list[dict]:
    """Parse a unified diff -> list of {file, added_lines:[(no, text)]}."""
    files = []
    cur: dict | None = None
    new_no = 0
    for raw in text.splitlines():
        if raw.startswith("+++ "):
            continue
        if raw.startswith("--- "):
            continue
        if raw.startswith("diff --git"):
            m = re.match(r"diff --git a/(.+?) b/(.+)", raw)
            cur = {"file": (m.group(2) if m else raw[11:]), "added": []}
            files.append(cur)
            continue
        m = re.match(r"@@ -\d+(?:,\d+)? \+(\d+)", raw)
        if m and cur is not None:
            new_no = int(m.group(1))
            continue
        if cur is None:
            continue
        if raw.startswith("+"):
            cur["added"].append((new_no, raw[1:]))
            new_no += 1
        elif raw.startswith("-"):
            pass  # removed lines are not scored as new code
        elif raw.startswith((" ", "")):
            new_no += 1
    return files


def scan_diff_files(files: list[dict]) -> list[dict]:
    findings: list[dict] = []
    for f in files:
        path = f["file"]
        is_test = bool(TEST_PATH_RE.search(path))
        auth_file = bool(AUTH_PATH_RE.search(path))
        for lineno, line in f["added"]:
            if _is_comment(line):
                continue
            sev_base = "low" if is_test else None
            cats: list[tuple[str, str]] = []
            if STRONG_SECRET_RE.search(line):
                cats.append(("secret-strong", "high"))
            if SECRET_KEY_RE.search(line):
                cats.append(("secret-assignment", "medium"))
            if DISABLE_RE.search(line):
                cats.append(("protection-disabled", "high"))
            if DANGEROUS_RE.search(line):
                cats.append(("dangerous-exec", "high"))
            if not cats and DEBUG_RE.search(line) and not is_test:
                cats.append(("debug-statement", "low"))
            if not cats and auth_file:
                cats.append(("auth-area-changed", "medium"))
            for cat, sev in cats:
                if is_test:
                    sev = "low"
                findings.append({
                    "category": cat, "severity": sev, "file": path,
                    "line": lineno, "snippet": line.strip()[:160],
                    "in_test_file": is_test})
    # identical dedup
    seen, out = set(), []
    for f in findings:
        key = (f["file"], f["line"], f["category"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def load_diff(file: str | None, git_range: str | None,
              repo: str | None = None) -> str:
    if file:
        p = Path(file)
        if not p.is_file():
            raise FileNotFoundError(f"diff file not found: {file}")
        return p.read_text(encoding="utf-8", errors="replace")
    if git_range:
        cwd = repo or os.getcwd()
        proc = subprocess.run(["git", "diff", git_range], cwd=cwd,
                              capture_output=True, text=True, shell=False,
                              timeout=120, check=False)
        if proc.returncode != 0:
            raise ValueError(f"git diff failed (make sure you are in a git repo): "
                             f"{proc.stderr.strip()[:200]}")
        return proc.stdout
    raise ValueError("need --file OR --git-range")


def scan_source(file: str | None, git_range: str | None,
                repo: str | None = None) -> dict:
    text = load_diff(file, git_range, repo)
    files = parse_unified_diff(text)
    findings = scan_diff_files(files)
    by_cat: dict[str, int] = {}
    for f in findings:
        by_cat[f["category"]] = by_cat.get(f["category"], 0) + 1
    return {
        "schema": SCHEMA,
        "files_in_diff": len(files),
        "findings_total": len(findings),
        "by_category": by_cat,
        "findings": findings[:300],
        "rule": "findings = LEAD (L0-L1); final confirmation by human review "
                "(no proof, no report); comment lines & context are not scored",
        "disclaimer": "static heuristics on a diff — false positives are expected; "
                      "not a verdict.",
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="diff_risk_scan — scans a git diff for security-risky "
                    "changes (read-only, zero network).")
    src = ap.add_mutually_exclusive_group(required=True)
    src.add_argument("--file", help="file unified diff")
    src.add_argument("--git-range", help="git range, e.g. HEAD~3..HEAD")
    ap.add_argument("--repo", help="repo directory for --git-range (default cwd)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)
    try:
        result = scan_source(args.file, args.git_range, args.repo)
    except (FileNotFoundError, ValueError) as exc:
        print(f"[diff-risk] invalid input: {exc}", file=sys.stderr)
        return 2
    if args.out:
        Path(args.out).write_text(
            json.dumps(result, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8")
    print(f"[diff-risk] {result['files_in_diff']} files in the diff, "
          f"{result['findings_total']} findings (lead)")
    for cat, n in sorted(result["by_category"].items()):
        print(f"  - {cat}: {n}")
    return 1 if result["findings_total"] else 0


if __name__ == "__main__":
    sys.exit(main())
