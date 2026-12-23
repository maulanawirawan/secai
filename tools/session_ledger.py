"""[LEGION] Session ledger — three-layer long-term memory for long
work sessions (nightrun, AI operators, handover between sessions).

Inspired by sapper-v2's "History" mechanism (fact-intent graph): the session dies,
its graph survives — the successor reads the graph and gets straight to work without
starting over from scratch. Built from scratch with the secai contract: evidence
is optional but can always be drilled into, and corrupt lines must not silently poison
the graph (fail-closed: counted and reported).

Three recall layers (a library, not a wall of text):
  - title    : ID + one-line title — for clear cues (gist)
  - summary  : + a one-sentence summary — for decisions
  - evidence : + the full evidence payload — for verification

Two entry kinds (append-only JSONL, one file, survives dead sessions):
  fact  : a confirmed observation (the assessment-work version of "the flag
          is in hand": a checked fact, not a guess)
  intent: a unit of work proposed FROM facts — the cycle
          propose → work → done (close with --note)

Usage:
  python tools/session_ledger.py fact "target X responds 200 without auth" \
      --summary "soft surface, worth a full scan" \
      --evidence "headers: server=caddy; length=1204"
  python tools/session_ledger.py intent --from F001 "run a tier0 scan"
  python tools/session_ledger.py recall --layer title --status open
  python tools/session_ledger.py done I001 --note "scan finished, 3 findings"

Default ledger file: `session-ledger.jsonl` in the CWD (not intel/ — that file
is not managed by the intel_sync manifest).
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path

SCHEMA_VERSION = 1
VALID_INTENT_STATUS = ("open", "done", "dropped")


def now_iso() -> str:
    """UTC ISO-8601 timestamp (explicit offset)."""
    import datetime
    return (datetime.datetime.now(datetime.timezone.utc)
            .strftime("%Y-%m-%dT%H:%M:%S+00:00"))


def load_entries(path: Path) -> tuple[list[dict], list[str]]:
    """Read the JSONL ledger -> (valid_entries, corrupt_lines).

    Corrupt lines are NOT silently skipped — they are returned so the reporter can
    show them (broken lines = half-alive evidence data; they must not
    pretend not to exist, but must not kill the graph either).
    """
    if not path.exists():
        return [], []
    entries: list[dict] = []
    corrupt: list[str] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            data = json.loads(line)
            if not isinstance(data, dict) or "type" not in data:
                raise ValueError("not a ledger entry")
            entries.append(data)
        except (json.JSONDecodeError, ValueError):
            corrupt.append(line[:200])
    return entries, corrupt


def next_id(entries: list[dict], prefix: str) -> str:
    """Sequential IDs per prefix (F001, F002, I001...) — purely from the file
    content, not session memory; two processes reading the same file will
    compute the same ID → append-only file + one writer per session."""
    highest = 0
    for entry in entries:
        eid = entry.get("id") or ""
        if eid.startswith(prefix):
            try:
                highest = max(highest, int(eid[len(prefix):]))
            except ValueError:
                continue
    return f"{prefix}{highest + 1:03d}"


def add_fact(path: Path, title: str, summary: str | None = None,
             evidence: str | None = None) -> dict:
    """Record a confirmed fact. It must have at least a title that can
    stand on its own (the title layer must be enough for a cue)."""
    if not title.strip():
        raise ValueError("a fact without a title cannot be recalled — denied")
    entries, _ = load_entries(path)
    fact = {
        "type": "fact", "id": next_id(entries, "F"),
        "at": now_iso(), "title": title.strip(),
        "summary": (summary or "").strip() or None,
        "evidence": (evidence or "").strip() or None,
        "schema": SCHEMA_VERSION,
    }
    append_line(path, fact)
    return fact


def add_intent(path: Path, title: str, from_ids: list[str] | None = None,
               summary: str | None = None) -> dict:
    """Propose work FROM facts — fail-closed: fact IDs that do not
    exist are denied (a floating intent without a basis = a guess, not a graph)."""
    if not title.strip():
        raise ValueError("intent without a title — denied")
    from_ids = list(from_ids or [])
    entries, _ = load_entries(path)
    known = {e["id"] for e in entries if e.get("type") == "fact"}
    unknown = [fid for fid in from_ids if fid not in known]
    if unknown:
        raise ValueError(
            f"intent references facts that are not in the ledger: {unknown}")
    intent = {
        "type": "intent", "id": next_id(entries, "I"),
        "at": now_iso(), "title": title.strip(),
        "summary": (summary or "").strip() or None,
        "from": sorted(from_ids), "status": "open",
        "note": None, "done_at": None,
        "schema": SCHEMA_VERSION,
    }
    append_line(path, intent)
    return intent


def close_intent(path: Path, intent_id: str, status: str,
                 note: str | None = None) -> dict:
    """Close an intent (done/dropped) — appends a closing event; history stays
    intact (append-only: old versions are never overwritten)."""
    if status not in ("done", "dropped"):
        raise ValueError("the closing status must be done/dropped")
    entries, _ = load_entries(path)
    target = next((e for e in entries
                   if e.get("id") == intent_id and e.get("type") == "intent"),
                  None)
    if target is None:
        raise ValueError(f"intent {intent_id} is not in the ledger")
    # effective status: the file is append-only — the original entry is always "open",
    # the closure lives in the close event (fail-closed: double close = denied)
    closes = {e["target"]: e for e in entries if e.get("type") == "close"}
    effective = (closes[intent_id]["status"]
                 if intent_id in closes else target.get("status"))
    if effective != "open":
        raise ValueError(
            f"intent {intent_id} is already {effective} — do not "
            "close it twice")
    event = {
        "type": "close", "id": next_id(entries, "C"),
        "at": now_iso(), "target": intent_id, "status": status,
        "note": (note or "").strip() or None, "schema": SCHEMA_VERSION,
    }
    append_line(path, event)
    return event


def recall(path: Path, layer: str = "title", status: str | None = None,
           entry_type: str | None = None) -> dict:
    """Read the graph per layer; intents are expanded with their effective status
    (close events applied, because the file is append-only)."""
    entries, corrupt = load_entries(path)
    closes = {e["target"]: e for e in entries if e.get("type") == "close"}

    rows: list[dict] = []
    for entry in entries:
        if entry.get("type") == "close":
            continue
        row = dict(entry)
        if entry["type"] == "intent":
            closed = closes.get(entry["id"])
            if closed:
                row["status"] = closed["status"]
                row["note"] = closed.get("note")
                row["done_at"] = closed.get("at")
            if status and row.get("status") != status:
                continue
        elif status:
            continue  # the status filter is only meaningful for intents
        if entry_type and entry["type"] != entry_type:
            continue

        if layer == "title":
            row = {k: row.get(k) for k in
                   ("type", "id", "at", "title", "status")}
        elif layer == "summary":
            row = {k: row.get(k) for k in
                   ("type", "id", "at", "title", "summary", "status",
                    "from", "note", "done_at")}
        # "evidence" layer: all fields
        rows.append(row)
    return {"entries": rows, "corrupt_lines": corrupt,
            "counts": {"facts": sum(1 for r in rows
                                    if r["type"] == "fact"),
                       "intents": sum(1 for r in rows
                                      if r["type"] == "intent")}}


def append_line(path: Path, entry: dict) -> None:
    """Append one JSON line (the path is created if it does not exist)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=False) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Three-layer session ledger (facts / intents / recall) — "
                    "memory that survives across sessions.")
    parser.add_argument("--ledger", default="session-ledger.jsonl",
                        help="file ledger JSONL (default session-ledger.jsonl)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_fact = sub.add_parser("fact", help="record a confirmed fact")
    p_fact.add_argument("title")
    p_fact.add_argument("--summary", default=None)
    p_fact.add_argument("--evidence", default=None)

    p_intent = sub.add_parser("intent", help="propose work from facts")
    p_intent.add_argument("title")
    p_intent.add_argument("--from", dest="from_ids", nargs="*",
                          default=[], help="base fact IDs (F001 ...)")
    p_intent.add_argument("--summary", default=None)

    p_done = sub.add_parser("done", help="close an intent")
    p_done.add_argument("intent_id")
    p_done.add_argument("--note", default=None)
    p_done.add_argument("--dropped", action="store_true",
                        help="mark as dropped, not done")

    p_recall = sub.add_parser("recall", help="read the graph per layer")
    p_recall.add_argument("--layer", choices=("title", "summary", "evidence"),
                          default="title")
    p_recall.add_argument("--status", default=None,
                          help="filter intent: open/done/dropped")
    p_recall.add_argument("--type", dest="entry_type", default=None,
                          choices=("fact", "intent"))
    p_recall.add_argument("--json", action="store_true",
                          help="full JSON output")

    args = parser.parse_args(argv)
    path = Path(args.ledger)

    try:
        if args.cmd == "fact":
            entry = add_fact(path, args.title, args.summary, args.evidence)
            print(f"{entry['id']}  {entry['title']}")
        elif args.cmd == "intent":
            entry = add_intent(path, args.title, args.from_ids, args.summary)
            print(f"{entry['id']}  {entry['title']}  "
                  f"(from {','.join(entry['from']) or '-'})")
        elif args.cmd == "done":
            event = close_intent(path, args.intent_id,
                                 "dropped" if args.dropped else "done",
                                 args.note)
            print(f"{event['id']}  {event['target']} -> {event['status']}")
        elif args.cmd == "recall":
            report = recall(path, args.layer, args.status, args.entry_type)
            if args.json:
                print(json.dumps(report, indent=2, ensure_ascii=False))
                return 0
            for row in report["entries"]:
                if row["type"] == "intent":
                    print(f"{row['id']}  [{row.get('status', 'open'):>7}]  "
                          f"{row.get('title')}")
                else:
                    print(f"{row['id']}  {row.get('title')}")
            if report["corrupt_lines"]:
                print(f"WARNING: {len(report['corrupt_lines'])} corrupt "
                      "lines skipped — check the ledger file", file=sys.stderr)
            print(f"({report['counts']['facts']} facts, "
                  f"{report['counts']['intents']} intent)")
    except ValueError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
