r"""[SAFETY: read-only] coverage_ledger — wave-9 OFFLINE coverage accounting:
matches the targets that were REALLY touched (from a contract findings.json
or a URL list) against the allowed SCOPE LIST. Main value:
finding findings OUTSIDE the scope (scope violations — the scope-gate concept
of authorised assessments) and scope that has not been touched yet. Built from scratch,
pure stdlib, no network. A different domain from attack_coverage (MITRE)
and scope_gate (runtime gate).

Input:
  --scope   : scope file, one entry per line (domain, *.domain, or a
              full URL — its host is used; # comments are ignored).
  --targets : contract findings.json OR a one-URL-per-line file (option
              may be repeated).

Signals (all deterministic from the data):
  - oos-target-hit    : a target host in the findings does NOT match any
                        scope (exact / suffix ".entry" / wildcard
                        "*.entry") — finding outside the scope (high,
                        a compliance problem, not a vulnerability claim).
  - coverage-thin     : ratio of covered in-scope hosts < --min-ratio
                        (default 0.5) — assessment not complete yet (low).
Inventory (not signals): list of covered in-scope hosts, untouched scope.
Zero-FP: all targets in scope + coverage >= threshold -> clean.

Fail-closed: empty scope / empty targets / missing file -> exit 2.
Usage:
  python tools/coverage_ledger.py --scope scope.txt --targets f.json --out o.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

SCHEMA = "secai.coverage-ledger/1"
_RE_HOST = re.compile(r"^[a-z0-9]([a-z0-9\-_.]*[a-z0-9])?$", re.I)


def _read_lines(path: str) -> "list[str]":
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"file not found: {path}")
    out = []
    for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
        ln = ln.strip()
        if ln and not ln.startswith("#"):
            out.append(ln)
    return out


def _host_of(entry: str) -> str:
    entry = entry.strip()
    if "://" in entry:
        try:
            return (urlparse(entry).hostname or "").lower()
        except ValueError:
            return ""
    # domain wildcard *.example.com -> example.com
    if entry.startswith("*."):
        return entry[2:].lower()
    return entry.lower()


def _hosts_from_targets(path: str) -> "list[str]":
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"file not found: {path}")
    text = p.read_text(encoding="utf-8", errors="replace")
    hosts: "list[str]" = []
    try:
        doc = json.loads(text)
    except json.JSONDecodeError:
        doc = None
    rows: "list[str]" = []
    if isinstance(doc, dict) and "findings" in doc:
        for r in doc.get("findings") or []:
            if not isinstance(r, dict):
                continue
            rows.append(str(r.get("target_url") or r.get("file_path") or ""))
    elif isinstance(doc, list):
        for r in doc:
            if isinstance(r, dict):
                rows.append(str(r.get("target_url") or r.get("file_path") or ""))
            else:
                rows.append(str(r))
    else:
        rows = text.splitlines()
    for t in rows:
        t = t.strip()
        if not t or t.startswith("#"):
            continue
        h = _host_of(t)
        if h and _RE_HOST.match(h) and h not in hosts:
            hosts.append(h)
    return hosts


def _in_scope(host: str, scope_hosts: "list[str]") -> bool:
    for s in scope_hosts:
        if host == s or host.endswith("." + s):
            return True
    return False


def triage(scope_file: str, targets_files: "list[str]", *,
           min_ratio: float = 0.5) -> dict:
    scope_lines = _read_lines(scope_file)
    if not scope_lines:
        raise ValueError("empty scope — no scope to acknowledge")
    scope_hosts = sorted({h for h in (_host_of(x) for x in scope_lines) if h})
    if not scope_hosts:
        raise ValueError("scope contains no valid host")

    target_hosts: "list[str]" = []
    for tf in targets_files:
        for h in _hosts_from_targets(tf):
            if h not in target_hosts:
                target_hosts.append(h)
    if not target_hosts:
        raise ValueError("empty targets — no evidence of anything touched")

    oos = [h for h in target_hosts if not _in_scope(h, scope_hosts)]
    covered = [h for h in target_hosts if _in_scope(h, scope_hosts)]
    scope_covered = [s for s in scope_hosts
                     if any(h == s or h.endswith("." + s)
                            for h in target_hosts)]
    scope_uncovered = [s for s in scope_hosts if s not in scope_covered]
    ratio = len(scope_covered) / len(scope_hosts) if scope_hosts else 0.0

    signals: "list[str]" = []
    evidence: dict[str, str] = {}
    if oos:
        signals.append("oos-target-hit")
        evidence["oos-hosts"] = ", ".join(oos[:10])[:240]
        evidence["oos-count"] = str(len(oos))
    if ratio < min_ratio:
        signals.append("coverage-thin")
        evidence["coverage-ratio"] = "%.2f" % ratio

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
        "scope_hosts": scope_hosts[:60],
        "covered_in_scope": covered[:60],
        "out_of_scope": oos[:40],
        "scope_uncovered": scope_uncovered[:60],
        "coverage_ratio": round(ratio, 2),
        "severity_counts": counts,
        "finding_count": 1 if score > 0 else 0,
        "findings": ([{"type": "coverage-accounting", "severity": severity,
                       "signals": signals,
                       "evidence": evidence}] if score > 0 else []),
        "clean_count": 0 if score > 0 else 1,
        "note": "oos-target-hit = a scope COMPLIANCE problem (not a "
                "vulnerability finding); coverage-thin = work status; "
                "host-level granularity (paths are not counted)",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--scope", required=True, help="scope file (1/line)")
    ap.add_argument("--targets", required=True, action="append",
                    help="findings.json / URL file (repeatable)")
    ap.add_argument("--min-ratio", type=float, default=0.5,
                    help="coverage-thin threshold (default 0.5)")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)
    try:
        result = triage(args.scope, args.targets, min_ratio=args.min_ratio)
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
