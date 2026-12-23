"""[ABH-W3: pattern memory] hunt_pattern_db — a knowledge base of
CROSS-SESSION/CROSS-TARGET patterns from confirmed hunt results.

EXPLICIT SCOPE (ABH-PORT mini-programme — anti-collision):
  - session_ledger.py = the PER-SESSION evidence chain (fact/intent) — NOT
    touched; this tool is not a session journal and does not store raw evidence.
  - triage_advisor.py = the PRIORITY learning loop from report outcomes —
    NOT touched; this tool does not assess priority.
  - this tool (W3)    = cross-session/cross-target knowledge: "vuln class
    X via technique Y once worked on tech stack Z".

Entries (JSONL, one line = one pattern):
  target, vuln_class, technique : required non-empty; dedup per triplet
                                  (target, vuln_class, technique)
  tech_stack    : list of technologies (optional); match = a PARTIAL
                  intersection counts (one shared token is enough)
  outcome       : accepted | duplicate | informative | not_applicable |
                  false_positive | pending (default pending; other values
                  are denied — fail-closed)
  evidence_ref  : required non-empty — without an evidence reference the pattern is NOT
                  stored ("no proof, no memory")
  ts            : ISO-8601 UTC, filled in automatically on add

Rotation: automatic on add when the file size is >= --max-bytes (backups
file.1 .. file.N limited by --keep, oldest deleted); the rotate subcommand
triggers rotation with the same threshold. Broken JSONL lines are NEVER
silently ignored: they are counted in meta (lines_corrupt + line &
error details) on EVERY operation. Broken lines cannot collide with dedup
(their key is unreadable), so add still runs — but the count is
always reported.

Subcommands:
  add    --target T --vuln-class K --technique Q [--tech-stack a,b]
         [--outcome accepted] --evidence-ref R [--db F] [--max-bytes N]
         [--keep N]      -> 0 stored; 1 duplicate; 2 broken input
  match  [--vuln-class K] [--tech-stack a,b] [--db F] [--limit N]
                          -> 0 hits; 1 no hits; 2 missing/broken file
  rotate [--db F] [--max-bytes N] [--keep N]
                          -> 0 (rotated true/false per threshold); 2 error
  stats  [--db F]        -> 0; 2 missing file

Usage:
  python tools/hunt_pattern_db.py add --target shop.example.com \
      --vuln-class idor --technique numeric-id-swap \
      --tech-stack python,django --outcome accepted \
      --evidence-ref "findings.json#3"
  python tools/hunt_pattern_db.py match --vuln-class idor \
      --tech-stack django,nginx
  python tools/hunt_pattern_db.py rotate --db hunt-patterns.jsonl
  python tools/hunt_pattern_db.py stats

Zero network: every operation is pure local file I/O.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "hunt_pattern_db/v1"

DEFAULT_DB = "hunt-patterns.jsonl"
DEFAULT_MAX_BYTES = 10 * 1024 * 1024  # 10 MB
DEFAULT_KEEP = 3

REQUIRED_FIELDS = ("target", "vuln_class", "technique")
KNOWN_OUTCOMES = ("accepted", "duplicate", "informative", "not_applicable",
                  "false_positive", "pending")
# Trust order for match sorting (highest first).
OUTCOME_RANK = {"accepted": 4, "pending": 3, "duplicate": 2, "informative": 2,
                "not_applicable": 1, "false_positive": 0}


class InputError(ValueError):
    """Broken/invalid input — mapped to exit 2 (fail-closed)."""


def _norm(s: str) -> str:
    return (s or "").strip().lower()


def dedup_key(entry: dict) -> tuple[str, str, str]:
    """Dedup key: normalised (target, vuln_class, technique)."""
    return (_norm(entry.get("target", "")),
            _norm(entry.get("vuln_class", "")),
            _norm(entry.get("technique", "")))


def validate_entry(target: str, vuln_class: str, technique: str,
                   tech_stack: str, outcome: str,
                   evidence_ref: str) -> dict:
    """Assemble + validate one entry; errors = InputError (exit 2)."""
    vals = {"target": (target or "").strip(),
            "vuln_class": (vuln_class or "").strip(),
            "technique": (technique or "").strip()}
    for k, v in vals.items():
        if not v:
            raise InputError(f"required field '{k}' is empty (fail-closed)")
    stack = [t.strip() for t in (tech_stack or "").split(",") if t.strip()]
    out = (outcome or "pending").strip()
    if out not in KNOWN_OUTCOMES:
        raise InputError(
            f"unknown outcome '{out}' (must be one of "
            f"{', '.join(KNOWN_OUTCOMES)})")
    ref = (evidence_ref or "").strip()
    if not ref:
        raise InputError(
            "evidence_ref must be non-empty — without an evidence reference the pattern "
            "is not stored (no proof, no memory)")
    entry = {"target": vals["target"],
             "vuln_class": vals["vuln_class"],
             "technique": vals["technique"],
             "tech_stack": stack,
             "outcome": out,
             "evidence_ref": ref,
             "ts": datetime.now(timezone.utc)
                   .strftime("%Y-%m-%dT%H:%M:%SZ")}
    return entry


def read_db(path: Path, required: bool = True) -> tuple[list[dict], dict]:
    """Read all JSONL lines + meta.

    Broken lines (not JSON) are counted and reported in meta.corrupt —
    never silently dropped. required=True and a missing file =
    InputError (exit 2, fail-closed).
    """
    meta = {"lines_total": 0, "lines_ok": 0, "lines_corrupt": 0,
            "corrupt": []}
    if not path.exists():
        if required:
            raise InputError(f"pattern base not found: {path}")
        return [], meta
    entries: list[dict] = []
    with open(path, "r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            s = line.strip()
            if not s:
                continue
            meta["lines_total"] += 1
            try:
                e = json.loads(s)
            except json.JSONDecodeError as exc:
                meta["lines_corrupt"] += 1
                meta["corrupt"].append({"line": lineno, "error": str(exc)})
                continue
            if not isinstance(e, dict):
                meta["lines_corrupt"] += 1
                meta["corrupt"].append(
                    {"line": lineno, "error": "line is not a JSON object"})
                continue
            meta["lines_ok"] += 1
            entries.append(e)
    return entries, meta


def needs_rotation(path: Path, max_bytes: int) -> bool:
    try:
        return path.stat().st_size >= max_bytes
    except FileNotFoundError:
        return False


def rotate_file(path: Path, keep: int) -> bool:
    """Shift file -> file.1 -> file.2 ... limited by --keep. True when the file
    was shifted. The caller guarantees this runs in a single process."""
    oldest = Path(str(path) + f".{keep}")
    if oldest.exists():
        oldest.unlink()
    for i in range(keep - 1, 0, -1):
        src = Path(str(path) + f".{i}")
        if src.exists():
            os.replace(src, Path(str(path) + f".{i + 1}"))
    if path.exists():
        os.replace(path, Path(str(path) + ".1"))
        return True
    return False


def list_backups(path: Path, keep: int) -> list[dict]:
    out = []
    for i in range(1, keep + 1):
        bp = Path(str(path) + f".{i}")
        if bp.exists():
            out.append({"path": bp.name, "bytes": bp.stat().st_size})
    return out


def op_add(args: argparse.Namespace) -> tuple[int, dict]:
    path = args.db
    entry = validate_entry(args.target, args.vuln_class, args.technique,
                           args.tech_stack, args.outcome, args.evidence_ref)
    if path.exists():
        entries, meta = read_db(path, required=True)
        if dedup_key(entry) in {dedup_key(e) for e in entries}:
            return 1, {"schema": SCHEMA, "op": "add", "file": str(path),
                       "saved": False, "duplicate": True,
                       "dedup_key": list(dedup_key(entry)),
                       "meta": meta,
                       "note": "duplicate (target, vuln_class, technique) "
                               "— not rewritten"}
    else:
        meta = {"lines_total": 0, "lines_ok": 0, "lines_corrupt": 0,
                "corrupt": []}
        path.parent.mkdir(parents=True, exist_ok=True)
    rotated = False
    if path.exists() and needs_rotation(path, args.max_bytes):
        rotated = rotate_file(path, args.keep)
    line = json.dumps(entry, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")) + "\n"
    with open(path, "a", encoding="utf-8") as f:
        f.write(line)
        f.flush()
    meta["lines_ok"] += 1
    meta["lines_total"] += 1
    return 0, {"schema": SCHEMA, "op": "add", "file": str(path),
               "saved": True, "duplicate": False, "rotated": rotated,
               "entry": entry, "meta": meta}


def op_match(args: argparse.Namespace) -> tuple[int, dict]:
    entries, meta = read_db(args.db, required=True)
    q_class = _norm(args.vuln_class) if args.vuln_class else None
    q_stack: set[str] | None = None
    if args.tech_stack:
        q_stack = {_norm(t) for t in args.tech_stack.split(",")
                   if t.strip()}
    hits: list[dict] = []
    for e in entries:
        if q_class and _norm(e.get("vuln_class", "")) != q_class:
            continue
        matched: list[str] = []
        if q_stack is not None:
            estack = {_norm(t) for t in (e.get("tech_stack") or [])}
            matched = sorted(q_stack & estack)
            if not matched:
                continue  # empty intersection = no hit; partial ones count
        hit = dict(e)
        hit["matched_tech"] = matched
        hits.append(hit)
    hits.sort(key=lambda h: (OUTCOME_RANK.get(h.get("outcome", ""), 0),
                             h.get("ts", "")), reverse=True)
    if args.limit is not None:
        if args.limit < 1:
            raise InputError("--limit must be >= 1")
        hits = hits[:args.limit]
    return (0 if hits else 1), {
        "schema": SCHEMA, "op": "match", "file": str(args.db),
        "query": {"vuln_class": args.vuln_class,
                  "tech_stack": sorted(q_stack) if q_stack else None},
        "matches": hits, "count": len(hits), "meta": meta,
        "note": "match = exact vuln class + partial tech-stack intersection "
                "(one shared token is a hit); sorted by highest outcome "
                "then newest"}


def op_rotate(args: argparse.Namespace) -> tuple[int, dict]:
    path = args.db
    if not path.exists():
        raise InputError(f"pattern base not found: {path}")
    rotated = False
    if needs_rotation(path, args.max_bytes):
        rotated = rotate_file(path, args.keep)
    entries, meta = read_db(path, required=False)
    return 0, {"schema": SCHEMA, "op": "rotate", "file": str(path),
               "rotated": rotated, "max_bytes": args.max_bytes,
               "keep": args.keep, "backups": list_backups(path, args.keep),
               "meta": meta,
               "note": "rotation only when size >= max_bytes; backups "
                       "file.1..file.N limited by keep"}


def op_stats(args: argparse.Namespace) -> tuple[int, dict]:
    entries, meta = read_db(args.db, required=True)
    by_class: dict[str, int] = {}
    by_outcome: dict[str, int] = {}
    by_target: dict[str, int] = {}
    for e in entries:
        by_class[e.get("vuln_class", "?")] = \
            by_class.get(e.get("vuln_class", "?"), 0) + 1
        by_outcome[e.get("outcome", "?")] = \
            by_outcome.get(e.get("outcome", "?"), 0) + 1
        by_target[e.get("target", "?")] = \
            by_target.get(e.get("target", "?"), 0) + 1
    size = args.db.stat().st_size if args.db.exists() else 0
    return 0, {"schema": SCHEMA, "op": "stats", "file": str(args.db),
               "total_entries": len(entries), "bytes": size,
               "by_vuln_class": by_class, "by_outcome": by_outcome,
               "by_target": by_target,
               "backups": list_backups(args.db, args.keep),
               "meta": meta}


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)

    def common(p: argparse.ArgumentParser) -> None:
        p.add_argument("--db", type=Path, default=Path(DEFAULT_DB),
                       help=f"JSONL pattern base file (default "
                            f"{DEFAULT_DB})")
        p.add_argument("--max-bytes", type=int, default=DEFAULT_MAX_BYTES,
                       help="automatic rotation threshold (default 10 MB)")
        p.add_argument("--keep", type=int, default=DEFAULT_KEEP,
                       help="number of rotation backups kept "
                            "(default 3)")
        p.add_argument("--out", type=Path, default=None,
                       help="write the JSON report to a file (default stdout)")

    p_add = sub.add_parser("add", help="store one pattern")
    p_add.add_argument("--target", required=True)
    p_add.add_argument("--vuln-class", required=True, dest="vuln_class")
    p_add.add_argument("--technique", required=True)
    p_add.add_argument("--tech-stack", default="",
                       help="comma-separated technologies, e.g. python,django")
    p_add.add_argument("--outcome", default="pending",
                       help="|".join(KNOWN_OUTCOMES))
    p_add.add_argument("--evidence-ref", required=True, dest="evidence_ref")
    common(p_add)

    p_match = sub.add_parser("match", help="find matching patterns")
    p_match.add_argument("--vuln-class", default=None, dest="vuln_class")
    p_match.add_argument("--tech-stack", default=None,
                         help="partial intersection counts (comma)")
    p_match.add_argument("--limit", type=int, default=None)
    common(p_match)

    p_rot = sub.add_parser("rotate", help="rotate when past the threshold")
    common(p_rot)

    p_stats = sub.add_parser("stats", help="pattern base statistics")
    common(p_stats)
    return ap


OPS = {"add": op_add, "match": op_match, "rotate": op_rotate,
       "stats": op_stats}


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        rc, report = OPS[args.cmd](args)
    except InputError as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if getattr(args, "out", None):
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
