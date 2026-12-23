r"""[SAFETY: read-only] sigma_rule_triage — wave-7 OFFLINE linter for Sigma
(YAML) detection rules — one or many documents (`---`) in
one file — for defects that make a rule silent, brittle, or too
broad (line-structure-based lint, not a general YAML parser; pure
stdlib, no network; subsets outside the patterns -> safely ignored).

Signals per rule document (all deterministic from the data):
  - sigma-no-detection     : no detection: section.
  - sigma-no-condition     : detection: present but `condition:` missing.
  - sigma-condition-broad  : condition pattern "1 of them"/"any of them"/
                             "all of them" — matches ALL selections.
  - sigma-wildcard-value   : a field value that is a single wildcard
                             (`field: '*'`) — matches every value.
  - sigma-status-deprecated: status: deprecated / unsupported.
  - sigma-no-level         : `level:` missing on a rule that has a title.
  - sigma-no-logsource     : `logsource:` missing (cannot be normalised
                             to a backend).
  - sigma-title-placeholder: empty / TODO / placeholder title.
Score = number of signals on the WORST rule; >= 3 high, == 2 medium,
== 1 low, 0 info. A complete rule (specific condition, concrete values,
level+logsource present) -> 0 signals (zero-FP).

Fail-closed: file without any typical Sigma fields (detection:/title:/logsource:)
-> exit 2; missing file -> exit 2. Findings = LEAD
(a wide rule may be intentional; confirm the use case).

Usage:
  python tools/sigma_rule_triage.py --file rules.yml --out result.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.sigma-rule-triage/1"

_RE_DOC_SPLIT = re.compile(r"^---\s*$", re.M)
_RX = {
    "title": re.compile(r"^\s*title\s*:", re.M),
    "detection": re.compile(r"^\s*detection\s*:", re.M),
    "condition": re.compile(r"^\s*condition\s*:", re.M),
    "logsource": re.compile(r"^\s*logsource\s*:", re.M),
    "level": re.compile(r"^\s*level\s*:", re.M),
    "status": re.compile(r"^\s*status\s*:\s*(\S+)", re.M),
    "title_value": re.compile(r"^\s*title\s*:\s*(.*)$", re.M),
    "condition_value": re.compile(r"^\s*condition\s*:\s*(.*)$", re.M),
}
_RE_BROAD = re.compile(r"\b(?:1 of them|any of them|all of them)\b", re.I)
_RE_WILDCARD_VAL = re.compile(
    r"^\s*[A-Za-z_][A-Za-z0-9_.\-]*\s*:\s*['\"]?\*{1,2}['\"]?\s*$", re.M)
_RE_PLACEHOLDER = re.compile(r"\b(?:todo|placeholder|xxx)\b", re.I)


def _lint_doc(text: str) -> "list[str]":
    """Lint one Sigma document (a text chunk). Returns the list of signals."""
    sig: "list[str]" = []
    has_detection = bool(_RX["detection"].search(text))
    has_condition = bool(_RX["condition"].search(text))

    if not has_detection:
        sig.append("sigma-no-detection")
    elif not has_condition:
        sig.append("sigma-no-condition")

    if has_condition:
        cv = _RX["condition_value"].search(text)
        if cv and _RE_BROAD.search(cv.group(1)):
            sig.append("sigma-condition-broad")

    if has_detection and _RE_WILDCARD_VAL.search(text):
        sig.append("sigma-wildcard-value")

    m = _RX["status"].search(text)
    if m and m.group(1).strip().strip('"\'').lower() in (
            "deprecated", "unsupported"):
        sig.append("sigma-status-deprecated")

    has_title = bool(_RX["title"].search(text))
    if has_title and not _RX["level"].search(text):
        sig.append("sigma-no-level")

    if has_detection and not _RX["logsource"].search(text):
        sig.append("sigma-no-logsource")

    if has_title:
        tv = _RX["title_value"].search(text)
        val = (tv.group(1) if tv else "").strip().strip('"\'')
        if not val or _RE_PLACEHOLDER.search(val):
            sig.append("sigma-title-placeholder")

    seen: set[str] = set()
    return [s for s in sig if not (s in seen or seen.add(s))]


def triage_text(text: str) -> dict:
    """Triage a Sigma file -> result dict. Raises ValueError when there is no
    context."""
    if not (_RX["detection"].search(text) or _RX["title"].search(text) or
            _RX["logsource"].search(text)):
        raise ValueError("file contains no typical Sigma fields "
                         "(detection:/title:/logsource:)")

    chunks = [c for c in _RE_DOC_SPLIT.split(text) if c.strip()]
    per_rule: "list[dict]" = []
    all_signals: "list[str]" = []
    for i, c in enumerate(chunks):
        sig = _lint_doc(c)
        tm = _RX["title_value"].search(c)
        title = (tm.group(1) if tm else "").strip().strip('"\'')[:80]
        per_rule.append({"rule": i + 1, "title": title, "signals": sig})
        all_signals.extend(sig)

    seen: set[str] = set()
    uniq = [s for s in all_signals if not (s in seen or seen.add(s))]

    worst = max((len(r["signals"]) for r in per_rule), default=0)
    severity = ("high" if worst >= 3 else
                "medium" if worst == 2 else
                "low" if worst == 1 else "info")
    counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    counts[severity] = 1
    return {
        "schema": SCHEMA,
        "score": worst,
        "severity": severity,
        "signals": uniq,
        "evidence": {"rules": str(len(per_rule)),
                     "worst-rule": str(worst)},
        "rules": per_rule[:20],
        "severity_counts": counts,
        "finding_count": 1 if worst > 0 else 0,
        "findings": ([{"type": "sigma-rule-lint", "severity": severity,
                       "signals": uniq,
                       "evidence": {"rules": str(len(per_rule))}}
                      ] if worst > 0 else []),
        "clean_count": 0 if worst > 0 else 1,
        "note": "static lint — a broad rule may be intentional for wide "
                "detection; confirm the use case; line-structure-based "
                "lint, not a full YAML parser",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--file", required=True,
                    help="Sigma YAML file (one/more documents)")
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
