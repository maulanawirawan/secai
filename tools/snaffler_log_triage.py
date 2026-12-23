r"""[SAFETY: read-only] snaffler_log_triage — wave-9 OFFLINE triage of
Snaffler output (an AD file/share scanner that labels findings with colour tags
{BLACK}/{RED}/{YELLOW}/{GREEN} — the darker, the more valuable): summarises
credential/sensitive-file findings per class. Format-tolerant parser built from
scratch (output varies across versions), pure stdlib, no network.

Signals per artefact (all deterministic from the data):
  - snaffler-black-red : {BLACK}/{RED} tagged lines — high-value finding
                         class according to the source tool's taxonomy
                         (credentials/keys) — LEAD (high).
  - snaffler-cred-marker : matched content contains deterministic credential
                         markers (password=, BEGIN PRIVATE KEY,
                         PFX/kdbx/id_rsa/unattend) — corroborator.
  - snaffler-file-class  : the matched file path contains a sensitive-class
                         extension/name (.kdbx/.pem/.pfx/id_rsa/unattend/
                         web.config/.env) — lead.
  - snaffler-low-tier    : ONLY {YELLOW}/{GREEN} tags — low-value finding
                         inventory (low).
Score = number of signals; >= 3 high, == 2 medium, == 1 low, 0 info. A log that
only contains the tool header / clean files without colour tags -> exit 2
(not Snaffler output).

Fail-closed: text without any Snaffler colour tags -> exit 2; missing
file -> exit 2. Findings = LEAD (match values can be false positives from the
source tool — confirm the file before claiming).

Usage:
  python tools/snaffler_log_triage.py --file snaffler.log --out o.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.snaffler-log-triage/1"

_RE_CTX = re.compile(r"\{(BLACK|RED|YELLOW|GREEN)\}", re.I)
_RE_TAG = re.compile(r"\{(BLACK|RED|YELLOW|GREEN)\}([^\r\n]*)", re.I)
_RE_PATH = re.compile(
    r"((?:[A-Za-z]:[\\/]{1,2}|\\\\{1,2}[\w.\-]+[\\/]{1,2})[^\r\n\",]+)")
_RE_CRED = re.compile(
    r"password\s*=|passwd\s*=|BEGIN (?:RSA )?PRIVATE KEY|BEGIN Trusted"
    r"|An unattend|PWD=|pwd lastset", re.I)
_RE_FILE_CLASS = re.compile(
    r"\.(kdbx|pem|pfx|p12|ppk|env)$|id_rsa|unattend|web\.config|"
    r"credentials|vnc\.ini", re.I)


def triage_text(text: str) -> dict:
    """Triage Snaffler output -> result dict. Raises ValueError when
    there is no colour-tag context."""
    if not _RE_CTX.search(text):
        raise ValueError("text contains no Snaffler colour tags "
                         "({BLACK}/{RED}/{YELLOW}/{GREEN})")

    signals: "list[str]" = []
    evidence: dict[str, str] = {}
    tag_counts = {"BLACK": 0, "RED": 0, "YELLOW": 0, "GREEN": 0}
    black_red_lines: "list[str]" = []
    cred_lines: "list[str]" = []
    file_class: "list[str]" = []

    for m in _RE_TAG.finditer(text):
        tag = m.group(1).upper()
        rest = m.group(2)
        tag_counts[tag] += 1
        line = (tag + rest).strip()[:200]
        if tag in ("BLACK", "RED"):
            black_red_lines.append(line)
        if _RE_CRED.search(rest):
            cred_lines.append(line)
        pm = _RE_PATH.search(rest)
        if pm and _RE_FILE_CLASS.search(pm.group(1)):
            file_class.append(line)

    if black_red_lines:
        signals.append("snaffler-black-red")
        evidence["black-red-sample"] = black_red_lines[0][:180]
        evidence["black-red-count"] = str(len(black_red_lines))
    if cred_lines:
        signals.append("snaffler-cred-marker")
        evidence["cred-sample"] = cred_lines[0][:180]
    if file_class:
        signals.append("snaffler-file-class")
        evidence["file-class-sample"] = file_class[0][:180]
    if not black_red_lines and (tag_counts["YELLOW"] + tag_counts["GREEN"]):
        signals.append("snaffler-low-tier")
        evidence["low-tier-count"] = str(tag_counts["YELLOW"] +
                                         tag_counts["GREEN"])

    seen: set[str] = set()
    signals = [s for s in signals if not (s in seen or seen.add(s))]

    score = len(signals)
    severity = ("high" if score >= 3 else
                "medium" if score == 2 else
                "low" if score == 1 else "info")
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    counts[severity] = 1
    return {
        "schema": SCHEMA,
        "score": score,
        "severity": severity,
        "signals": signals,
        "evidence": evidence,
        "tag_counts": tag_counts,
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "snaffler-finding", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "the colour taxonomy belongs to the source tool (the darker, the more "
                "valuable) — matches can be false positives; confirm the original "
                "file before claiming; format-tolerant parser",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True, help="output/log Snaffler")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"ERROR: file not found: {path}", file=sys.stderr)
        return 2
    text = path.read_text(encoding="utf-8", errors="replace")
    try:
        result = triage_text(text)
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    line = json.dumps(result, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(line, encoding="utf-8")
    else:
        print(line)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
