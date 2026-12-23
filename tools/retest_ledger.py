r"""[SAFETY: read-only] retest_ledger — wave-9 compares TWO secai contract
findings.json files (old run vs new run) for the retest cycle: which findings
PERSIST, are FIXED, are NEW, and which changed severity/verdict (following
the retest-cycle concept "still reproduces / fixed / cannot confirm";
diff built from scratch, pure stdlib, no network).

Input: two findings.json files (contract: {"ok","data","findings","requests"}
or a bare list). Finding identity = tool + target_url/file_path + title
(title drift = shown as a fixed+new pair — honestly documented).

Output (not finding signals — a LEDGER of states):
  - persisted : present in both; if severity/verdict changed ->
                sub-status "changed".
  - fixed     : present in the old run with verdict >= 1, gone in the new run.
  - new       : new in the new run; with verdict >= 1 = "new-lead",
                verdict 0 = "new-info".
Summary: count per state + the fixed ratio out of the old leads.
No additional CLEAR/vulnerable claims — the ledger is a pure delta between runs.

Fail-closed: missing file / broken JSON / not a findings format ->
exit 2. Usage:
  python tools/retest_ledger.py --old run1.json --new run2.json --out o.json
Exit: 0 success; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "secai.retest-ledger/1"


def _load(path: str) -> list[dict]:
    p = Path(path)
    if not p.is_file():
        raise ValueError(f"file not found: {path}")
    try:
        doc = json.loads(p.read_text(encoding="utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"broken JSON in {path}: {exc}")
    if isinstance(doc, dict) and "findings" in doc:
        rows = doc.get("findings") or []
    elif isinstance(doc, list):
        rows = doc
    else:
        raise ValueError(f"{path} is not a contract findings.json")
    return [r for r in rows if isinstance(r, dict)]


def _key(row: dict) -> str:
    tgt = row.get("target_url") or row.get("file_path") or ""
    return "%s|%s|%s" % (row.get("tool", ""), tgt, row.get("title", ""))


def _load_pairs(path: str) -> dict:
    out = {}
    for row in _load(path):
        out.setdefault(_key(row), row)
    return out


def diff(old_path: str, new_path: str) -> dict:
    old = _load_pairs(old_path)
    new = _load_pairs(new_path)
    ledger: "list[dict]" = []
    counts = {"persisted": 0, "persisted-changed": 0, "fixed": 0,
              "new-lead": 0, "new-info": 0}

    for key, orow in old.items():
        if key in new:
            nrow = new[key]
            changed = (orow.get("severity") != nrow.get("severity") or
                       orow.get("verdict") != nrow.get("verdict"))
            state = "persisted-changed" if changed else "persisted"
            counts[state] += 1
            ledger.append({"state": state,
                           "tool": orow.get("tool", ""),
                           "target": orow.get("target_url") or
                           orow.get("file_path") or "",
                           "title": orow.get("title", "")[:120],
                           "old": {"severity": orow.get("severity"),
                                   "verdict": orow.get("verdict")},
                           "new": {"severity": nrow.get("severity"),
                                   "verdict": nrow.get("verdict")}})
        elif (orow.get("verdict") or 0) >= 1:
            counts["fixed"] += 1
            ledger.append({"state": "fixed",
                           "tool": orow.get("tool", ""),
                           "target": orow.get("target_url") or
                           orow.get("file_path") or "",
                           "title": orow.get("title", "")[:120],
                           "old": {"severity": orow.get("severity"),
                                   "verdict": orow.get("verdict")},
                           "new": None})
    for key, nrow in new.items():
        if key in old:
            continue
        state = "new-lead" if (nrow.get("verdict") or 0) >= 1 else "new-info"
        counts[state] += 1
        ledger.append({"state": state,
                       "tool": nrow.get("tool", ""),
                       "target": nrow.get("target_url") or
                       nrow.get("file_path") or "",
                       "title": nrow.get("title", "")[:120],
                       "old": None,
                       "new": {"severity": nrow.get("severity"),
                               "verdict": nrow.get("verdict")}})

    old_leads = sum(1 for r in old.values() if (r.get("verdict") or 0) >= 1)
    fixed_ratio = (counts["fixed"] / old_leads) if old_leads else 0.0
    return {
        "schema": SCHEMA,
        "old_source": old_path,
        "new_source": new_path,
        "old_count": len(old),
        "new_count": len(new),
        "counts": counts,
        "fixed_ratio": round(fixed_ratio, 2),
        "ledger": ledger,
        "note": "identity = tool+target+title — a changed title "
                "shows up as a fixed+new pair (drift, not a "
                "claim); the delta between runs adds NO new claims",
        "read_only": True,
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--old", required=True, help="findings.json of the old run")
    ap.add_argument("--new", required=True, help="findings.json of the new run")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)
    try:
        result = diff(args.old, args.new)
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
