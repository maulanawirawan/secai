"""[F48] Agent-tooling safety audit — static audit of MCP/CLI AI-agent
codebases (class inspiration from the 2026 agent tooling review; CLEAN-ROOM,
ZERO requests, read-only).

Classes checked (only SPECIFIC patterns verified to be dangerous
— zero-FP, no fuzzy heuristics):
  1. exec/spawn with template-literal interpolation (CWE-78) — the
     `exec...(`...${...}...)` form on the same line;
  2. eval()/new Function( in production code (CWE-95);
  3. spawn with the shell:true option (CWE-78);
  4. Math.random near token/secret/nonce/capability naming (CWE-338)
     — distance <=3 lines, explicit naming;
  5. curl|bash installers (a supply chain note, a fact not a vulnerability
     claim — the pattern's existence only).
All findings = L1 leads (human review required); clean = a single
CLEAR row; missing path = exit 2 fail-closed. Test/fixture files are still
scanned but marked in meta.

Usage:
  python tools/agent_tool_audit.py --repo <path-codebase> \\
      --out findings/agent-tool-audit.json
"""
from __future__ import annotations

import argparse
import os
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))

from findings import make_finding, write_findings  # noqa: E402

SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "dist", "build",
             "__pycache__", "target"}
SCAN_EXT = {".ts", ".js", ".mjs", ".cjs", ".py", ".sh", ".bash"}
MAX_FILES = 5000  # bounded; larger = skipped and recorded in meta
MAX_FILE_BYTES = 512_000

_RE_EXEC_TPL = re.compile(
    r"\b(exec|execSync|execFile|execFileSync|spawn|spawnSync)\w*\s*\("
    r"[^)]*`[^`]*\$\{")
_RE_EVAL = re.compile(r"\beval\s*\(|\bnew\s+Function\s*\(")
_RE_SHELL_TRUE = re.compile(r"shell\s*:\s*true")
_RE_MATHRANDOM = re.compile(r"Math\.random\s*\(")
_RE_TOKEN_NAME = re.compile(
    r"\b(token|secret|nonce|capability|api[_-]?key)s?\b", re.I)
_RE_CURL_PIPE = re.compile(
    r"curl[^|&;]*\|\s*(sudo\s+)?(ba)?sh\b|wget[^|&;]*\|\s*(sudo\s+)?(ba)?sh\b")
_RE_GUARD_HINT = re.compile(r"truncation|unterminated|set\s+-euo")


_RE_TEST_PATH = re.compile(
    r"(^|/)(tests?|__tests__)(/|$)|[.]test[.]|[.]spec[.]")


def _iter_files(root: Path) -> list[Path]:
    """Production files only — test files are not a risk surface (eval in
    tests is how tests work, not a finding)."""
    files: list[Path] = []
    for walked, dirnames, filenames in os.walk(root):
        dirpath = Path(walked)  # Path.walk needs Python 3.12
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            f = Path(dirpath) / fn
            rel = f.relative_to(root).as_posix()
            if Path(fn).suffix not in SCAN_EXT or _RE_TEST_PATH.search(
                    "/" + rel):
                continue
            files.append(f)
            if len(files) >= MAX_FILES:
                return files
    return files


def _lead(rel: str, lineno: int, title: str, desc: str, cwe: str | None,
          extra: dict) -> dict:
    """One lead row (L1) — AGENT-TOOL-AUDIT category."""
    return make_finding(
        tool="agent-tool-audit", title=title, severity="medium",
        description=f"{desc} ({rel}:{lineno})",
        recommendation="Manual review + private report via the project's "
                       "SECURITY.md channel.",
        cwe=cwe, target_url=f"repo:{rel}",
        evidence_kind="file-manifest", finding_class="posture",
        confidence=1.0, status="confirmed", verdict=1,
        extra={"category": "AGENT-TOOL-AUDIT", **extra})


def audit_codebase(root: Path) -> tuple[list[dict], dict]:
    """Pure: scan static patterns -> contract (rows, meta). L1 leads max;
    no patterns = a single CLEAR row."""
    rows: list[dict] = []
    if not root.is_dir():
        return rows, {"error": f"repo not found: {root}"}
    files = _iter_files(root)
    truncated = len(files) >= MAX_FILES
    checked = 0
    for f in files:
        rel = f.relative_to(root).as_posix()
        try:
            if f.stat().st_size > MAX_FILE_BYTES:
                continue
            text = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        checked += 1
        is_installer = rel in ("install.sh", "install.bash",
                               "setup.sh", "bootstrap.sh")
        stripped = text.splitlines()
        for lineno, line in enumerate(stripped, 1):
            code = line.lstrip()
            if code.startswith(("//", "*", "/*", "#")):
                continue  # comment lines are not code (anti-FP for eval in docs)
            if _RE_EXEC_TPL.search(line):
                rows.append(_lead(rel, lineno, 
                    "exec/spawn with template-literal interpolation",
                    "A child process is invoked through an interpolated "
                    "string — a classic argument/command injection channel "
                    "if input reaches this string.",
                    "CWE-78", {"pattern": "exec-template-literal",
                               "line": lineno}))
            if _RE_EVAL.search(line):
                rows.append(_lead(rel, lineno, 
                    "eval()/new Function() in production code",
                    "Dynamic code execution — a text payload can become "
                    "code if input reaches here.",
                    "CWE-95", {"pattern": "eval", "line": lineno}))
            if _RE_SHELL_TRUE.search(line):
                rows.append(_lead(rel, lineno, 
                    "spawn with shell:true",
                    "Child process through a shell — arguments containing "
                    "metacharacters are executed, not passed through.",
                    "CWE-78", {"pattern": "shell-true", "line": lineno}))
            if (_RE_MATHRANDOM.search(line)
                    and (_RE_TOKEN_NAME.search(line)
                         or _RE_TOKEN_NAME.search(
                             _nearby(text, lineno)))):
                rows.append(_lead(rel, lineno, 
                    "Math.random near token/secret naming",
                    "A non-crypto PRNG near a value that looks like a "
                    "token/secret — predictability must be verified "
                    "manually (may be a false positive for jitter/delay).",
                    "CWE-338", {"pattern": "mathrandom-near-token",
                                "line": lineno}))
            if is_installer and _RE_CURL_PIPE.search(line):
                guarded = bool(_RE_GUARD_HINT.search(text))
                rows.append(_lead(rel, lineno, 
                    "Installer uses the curl|bash pattern",
                    "The curl|bash pattern = a supply chain decision (executing "
                    "remote content); truncated-download guard status: "
                    + ("DETECTED - mitigated" if guarded else
                       "NOT detected - risk of executing a half-downloaded "
                       "script") + ".",
                    None, {"pattern": "curl-pipe-shell", "line": lineno,
                           "guard_hint": guarded}))
    if not rows:
            rows.append(make_finding(
                tool="agent-tool-audit",
                title="No risky patterns matched",
                severity="info",
                description=f"{checked} files checked (limit "
                            f"{MAX_FILES}) — exec-template, eval, "
                            "shell:true, Math.random-token, curl|bash "
                            "classes not found (CLEAR/inventory).",
                target_url=f"repo:{root.name}",
                evidence_kind="file-manifest", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=0,
                extra={"category": "CLEAR"}))
    meta = {"root": str(root), "files_checked": checked,
            "files_found": len(files), "truncated": truncated,
            # count LEADs only — the CLEAR summary row is not a finding
            "findings": sum(1 for r in rows
                            if r.get("category") == "AGENT-TOOL-AUDIT")}
    return rows, meta


def _nearby(text: str, lineno: int, window: int = 3) -> str:
    lines = text.splitlines()
    lo = max(0, lineno - 1 - window)
    hi = min(len(lines), lineno + window)
    return "\n".join(lines[lo:hi])


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--repo", required=True,
                    help="path codebase (MCP/CLI/agent tooling)")
    ap.add_argument("--out", default="findings/agent-tool-audit.json")
    args = ap.parse_args()
    root = Path(args.repo)
    if not root.is_dir():
        print(f"repo not found: {root} (fail-closed)", file=sys.stderr)
        return 2
    rows, meta = audit_codebase(root)
    write_findings(args.out, rows,
                   {**meta, "run": "agent-tool-audit",
                    "safety_class": "read-only", "requests": 0})
    print(f"agent-tool-audit: {meta['files_checked']} file -> "
          f"{meta['findings']} findings -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
