r"""[SAFETY: read-only] data_class_scan — OFFLINE classification of sensitive data
(PII/financial/credentials) in local text files, in the style of custom data
identifiers. NO network, no S3, no ML.

Input -> mechanism -> output:
  - Input : text files/directories (utf-8; binary files skipped with a note);
            --custom for the organisation's own identifiers (Macie concept:
            name=REGEX[|keyword1|keyword2]); --allow-regex for an allow
            list (Macie allow list concept).
  - Mechanism: built-in detectors per file -> keyword proximity (for SSN/
            custom with keywords, distance <= --max-distance) -> Luhn for
            cards -> a severity ladder per occurrence threshold.
  - Output: findings {check, severity, file, occurrences, sample_masked}
            + summary + notes.

Built-in detectors (minimum severity; rises with the occurrence ladder
1/10/50 -> info/medium/high, the source's severity-levels concept):
  pii-aws-access-key (high)  : AKIA[0-9A-Z]{16} / ASIA[0-9A-Z]{16} —
                               AWS access keys are credential data.
  fin-credit-card    (medium): 13-19 digits (with separators) that pass Luhn;
                               invalid cards are NOT reported (anti-FP).
  pii-ssn-us         (medium): \d{3}-\d{2}-\d{4} ONLY when a keyword
                               (ssn/social security) is within distance —
                               the format is identical to US phone numbers, without context
                               = format-only (counted, not emitted).
  pii-email          (info)  : email addresses (a Macie PII category).
  custom             (info)  : organisation identifiers (--custom).

Important properties:
  - SAMPLES ARE MASKED (first 4 + ... + last 4) — full PII values are never
    echoed into the report (anti-leak in triage artefacts).
  - the allow list is applied BEFORE counting; the suppressed count is recorded
    in summary.suppressed (not silently).
  - binary files (NUL bytes) are skipped + a note; empty files are counted.

Fail-closed: no input -> exit 2; --custom without '=' or an invalid
regex -> exit 2; a scanned directory without text files -> exit 2 (not a
clean claim).

Exit: 0 clean; 1 findings >= --fail-on (default info); 2 invalid
input.

Usage:
  python tools/data_class_scan.py --file dump.csv --file log.txt
  python tools/data_class_scan.py --dir exports/ --fail-on medium
  python tools/data_class_scan.py --dir exports/ \
      --custom "emp-id=EMP-[0-9]{6}|employee|staff" \
      --allow-regex "@example\\.com" --json result.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SEV_ORDER = {"info": 0, "medium": 1, "high": 2}
# the source's Macie severity-levels concept: occurrencesThreshold -> severity
LADDER = ((50, "high"), (10, "medium"), (1, "info"))
MAX_FILE_BYTES = 50_000_000
SSN_KEYWORDS = ("ssn", "social security", "social-security")
EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
SSN_RE = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
CC_CANDIDATE_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
BUILTIN_MIN_SEV = {"pii-aws-access-key": "high", "fin-credit-card": "medium",
                   "pii-ssn-us": "medium", "pii-email": "info"}


def _sev_min(a: str, b: str) -> str:
    """The higher severity of two labels (order info<medium<high)."""
    return a if SEV_ORDER[a] >= SEV_ORDER[b] else b


def _mask(value: str) -> str:
    """Evidence masking: first 4 + ... + last 4 (full value not echoed)."""
    clean = value.strip()
    if len(clean) <= 8:
        return "*" * len(clean)
    return f"{clean[:4]}...{clean[-4:]}"


def luhn_valid(digits: str) -> bool:
    """Standard Luhn check (ISO/IEC 7812-1) — written by us, no library."""
    if len(digits) < 13 or len(digits) > 19 or not digits.isdigit():
        return False
    total = 0
    for i, ch in enumerate(reversed(digits)):
        d = int(ch)
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _keyword_near(text: str, start: int, end: int, keywords: "list[str]",
                  max_distance: int) -> bool:
    """Whether a keyword is within max_distance of the match (Macie's
    maximumMatchDistance Macie)."""
    window = text[max(0, start - max_distance):
                  min(len(text), end + max_distance)].lower()
    return any(k.lower() in window for k in keywords)


def parse_custom(spec: str) -> dict:
    """--custom 'name=REGEX|kw1|kw2' -> {name, regex, keywords} (Macie's
    custom data identifier concept: regex + keywords)."""
    if "=" not in spec:
        raise ValueError(f"invalid --custom: {spec!r} (needs "
                         "name=REGEX[|keyword|...])")
    name, rest = spec.split("=", 1)
    parts = rest.split("|")
    pattern = parts[0]
    keywords = [k for k in parts[1:] if k]
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError(f"--custom {name!r}: invalid regex: {exc}") \
            from None
    name = name.strip()
    if not name or not re.match(r"^[a-zA-Z0-9_.-]+$", name):
        raise ValueError(f"--custom invalid name: {name!r}")
    return {"name": f"custom-{name}", "re": compiled, "keywords": keywords}


def scan_text(text: str, customs: "list[dict]", allow_re: "re.Pattern | None",
              max_distance: int) -> "tuple[dict, dict]":
    """One text -> (counts per check + masked samples, filter stats).
    The final severity emission is done by the caller (per-file ladder)."""
    hits: dict[str, list[str]] = {}
    suppressed = 0
    ssn_format_only = 0

    def record(check: str, value: str) -> None:
        nonlocal suppressed
        if allow_re and allow_re.search(value):
            suppressed += 1
            return
        hits.setdefault(check, []).append(value)

    for m in AWS_KEY_RE.finditer(text):
        record("pii-aws-access-key", m.group(0))

    for m in CC_CANDIDATE_RE.finditer(text):
        digits = re.sub(r"[ -]", "", m.group(0))
        if luhn_valid(digits):
            record("fin-credit-card", m.group(0))

    for m in SSN_RE.finditer(text):
        if _keyword_near(text, m.start(), m.end(), SSN_KEYWORDS,
                         max_distance):
            record("pii-ssn-us", m.group(0))
        else:
            ssn_format_only += 1

    for m in EMAIL_RE.finditer(text):
        record("pii-email", m.group(0))

    for cust in customs:
        for m in cust["re"].finditer(text):
            if cust["keywords"] and not _keyword_near(
                    text, m.start(), m.end(), cust["keywords"],
                    max_distance):
                continue  # Macie concept: the keyword must be within distance
            record(cust["name"], m.group(0))

    return hits, {"suppressed": suppressed, "ssn_format_only": ssn_format_only}


def _ladder_severity(count: int, min_sev: str) -> str:
    sev = min_sev
    for threshold, label in LADDER:
        if count >= threshold and SEV_ORDER[label] > SEV_ORDER[sev]:
            sev = label
    return sev


def scan_files(paths: "list[Path]", customs: "list[dict]",
               allow_re: "re.Pattern | None", max_distance: int,
               findings: list[dict], notes: list[str]) -> dict:
    summary: dict = {"files": 0, "empty_files": 0, "binary_skipped": 0,
                     "suppressed": 0, "ssn_format_only": 0,
                     "custom_identifiers": [c["name"] for c in customs],
                     "occurrences": {}}
    saw_text = False
    for path in paths:
        if path.is_dir():
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                notes.append(f"{path}: skipped (size > "
                             f"{MAX_FILE_BYTES} B)")
                continue
            raw = path.read_bytes()
        except OSError as exc:
            notes.append(f"{path}: failed to read ({exc})")
            continue
        if b"\x00" in raw:
            summary["binary_skipped"] += 1
            notes.append(f"{path}: binary file skipped (NUL bytes)")
            continue
        text = raw.decode("utf-8", errors="replace")
        saw_text = True
        if not text.strip():
            summary["empty_files"] += 1
            continue
        summary["files"] += 1
        hits, stats = scan_text(text, customs, allow_re, max_distance)
        summary["suppressed"] += stats["suppressed"]
        summary["ssn_format_only"] += stats["ssn_format_only"]
        for check, values in hits.items():
            summary["occurrences"][check] = \
                summary["occurrences"].get(check, 0) + len(values)
            min_sev = BUILTIN_MIN_SEV.get(check, "info")
            findings.append({
                "check": check,
                "severity": _ladder_severity(len(values), min_sev),
                "file": str(path),
                "occurrences": len(values),
                "sample_masked": _mask(values[0]),
            })
    if not saw_text:
        raise ValueError("no scannable text files — "
                         "cannot be concluded as clean")
    return summary


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="data_class_scan — OFFLINE classification of sensitive data "
                    "(PII/financial/credentials) in local text files; "
                    "fail-closed; samples are always masked.")
    ap.add_argument("--file", action="append", default=[],
                    help="text file to scan (repeatable)")
    ap.add_argument("--dir", default=None,
                    help="directory to scan (non-recursive; files at "
                         "its root)")
    ap.add_argument("--custom", action="append", default=[],
                    help="organisation identifier, Macie concept: "
                         "name=REGEX[|keyword1|keyword2] (repeatable)")
    ap.add_argument("--allow-regex", action="append", default=[],
                    help="allow list: matching values are ignored (Macie "
                         "allow list concept; repeatable)")
    ap.add_argument("--max-distance", type=int, default=50,
                    help="maximum keyword distance from the match (default 50, "
                         "maximumMatchDistance concept)")
    ap.add_argument("--json", default=None,
                    help="write the JSON report to this path (in addition to stdout)")
    ap.add_argument("--fail-on", choices=sorted(SEV_ORDER), default="info",
                    help="minimum severity that triggers exit 1 (default "
                         "info)")
    args = ap.parse_args(argv)

    if not args.file and not args.dir:
        print("error: at least one input (--file / --dir)", file=sys.stderr)
        return 2
    customs: list[dict] = []
    for spec in args.custom:
        try:
            customs.append(parse_custom(spec))
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    allow_res: "list[re.Pattern]" = []
    for pattern in args.allow_regex:
        try:
            allow_res.append(re.compile(pattern))
        except re.error as exc:
            print(f"error: invalid --allow-regex: {exc}", file=sys.stderr)
            return 2
    allow_re = re.compile("|".join(a.pattern for a in allow_res)) \
        if allow_res else None

    paths: list[Path] = [Path(p) for p in args.file]
    if args.dir:
        d = Path(args.dir)
        if not d.is_dir():
            print(f"error: not a directory: {d}", file=sys.stderr)
            return 2
        paths.extend(sorted(d.iterdir()))
    for p in paths:
        if not p.exists():
            print(f"error: path not found: {p}", file=sys.stderr)
            return 2

    findings: list[dict] = []
    notes: list[str] = []
    try:
        summary = scan_files(paths, customs, allow_re, args.max_distance,
                             findings, notes)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    report = {
        "kind": "data-classification-scan",
        "findings": findings,
        "summary": summary,
        "notes": notes,
    }
    text_out = json.dumps(report, ensure_ascii=False, indent=2)
    if args.json:
        Path(args.json).write_text(text_out + "\n", encoding="utf-8")
    else:
        print(text_out)
    threshold = SEV_ORDER[args.fail_on]
    counted = [f for f in findings
               if SEV_ORDER[f["severity"]] >= threshold]
    if counted:
        print(f"-- {len(counted)} findings >= {args.fail_on} "
              f"(high={sum(1 for f in findings if f['severity'] == 'high')} "
              f"medium={sum(1 for f in findings if f['severity'] == 'medium')} "
              f"info={sum(1 for f in findings if f['severity'] == 'info')})",
              file=sys.stderr)
    else:
        print(f"-- clean: no findings >= {args.fail_on}",
              file=sys.stderr)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    return 1 if counted else 0


if __name__ == "__main__":
    sys.exit(main())
