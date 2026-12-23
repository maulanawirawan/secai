r"""[SAFETY: read-only + local-write] log_chain_verify — tamper-evident log
integrity chain: builds a SHA-256 hash-chain ledger over log lines,
verifies the chain, and localises tampered entries. "Blockchain" here
= append-only hash chaining (every chain_hash binds prev_hash +
content_hash), NOT a P2P network — checkpointing to an external timestamp service
= live ops, outside the tool.

DOCUMENTED deviation from the source: the source's chain_hash includes the
ingestion timestamp in the hash; here chain_hash = SHA-256(
prev_hash + "|" + content_hash) — deterministic and re-verifiable
at any time without a side channel, while the ingestion timestamp
is stored as entry METADATA (not in the hash) so verification
does not depend on the collector clock being available.

Neighbouring tool scopes: session_ledger = long-term session memory of an
agent (not target logs); secret_history_scan/zeroize_scan = secret
content. This tool = proof that logs were NOT CHANGED after the ledger was built —
for chain of custody (cf. METHODS section 40) of lab/authorised logs.

Subcommands:
  chain     : --logs FILE[,FILE...] / --dir DIR --out LEDGER.jsonl
              (one log line = one entry: {i, src, line,
              content_hash, prev_hash, chain_hash, ts}; genesis
              prev_hash = 64x'0')
  verify    : --ledger LEDGER.jsonl [--recheck FILE[,FILE...]]
              -> tamper findings (localises the first broken entry)
  checkpoint: --ledger LEDGER.jsonl -> SHA-256 of the last chain_hash
              (input for an external anchor; sending it to a TSA =
              a manual/live ops step)

verify findings (all high, deterministic, zero-FP over the ledger):
  ledger-malformed  : a ledger line is not valid JSON / fields missing
  ledger-gap        : non-contiguous indexes (missing/inserted entries)
  prev-hash-break   : an entry's prev_hash != the previous entry's chain_hash
  chain-hash-break  : chain_hash does not match the recomputation (FIRST
                      TAMPER POINT — everything after it breaks too)
  content-drift     : --recheck: the file content now != content_hash
  source-missing    : --recheck: the source file is missing / truncated

Fail-closed: unreadable input / empty ledger / zero log lines ->
exit 2 (empty evidence is never "clean"). Log files >64MB are refused
(explicitly, not silently parsed in part).

Exit: chain/checkpoint -> 0 success, 2 input error.
      verify -> 0 intact; 1 tamper/drift present; 2 input error.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import time
from pathlib import Path

SCHEMA = "secai.log-chain-verify/1"
GENESIS = "0" * 64
MAX_BYTES = 64 * 1024 * 1024
LEDGER_FIELDS = {"i", "src", "line", "content_hash", "prev_hash",
                 "chain_hash", "ts"}


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _read_lines(path: Path) -> "list[tuple[int, str]]":
    if not path.is_file():
        raise ValueError(f"file not found: {path}")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"exceeds size limit 64MB: {path}")
    text = path.read_text(encoding="utf-8", errors="replace")
    out = []
    for n, raw in enumerate(text.splitlines(), 1):
        out.append((n, raw))
    return out


def _collect_files(logs_arg: "str | None", dir_arg: "str | None") \
        -> "list[Path]":
    files: "list[Path]" = []
    if logs_arg:
        for part in logs_arg.split(","):
            p = Path(part.strip())
            if not p.is_file():
                raise ValueError(f"log file not found: {p}")
            files.append(p)
    if dir_arg:
        d = Path(dir_arg)
        if not d.is_dir():
            raise ValueError(f"not a directory: {d}")
        files.extend(sorted(p for p in d.rglob("*")
                            if p.is_file() and p.suffix.lower()
                            in {".log", ".txt", ".jsonl"}))
    if not files:
        raise ValueError("no log input (fail-closed)")
    return files


def cmd_chain(args: argparse.Namespace) -> int:
    files = _collect_files(args.logs, args.dir)
    prev = GENESIS
    entries: "list[dict]" = []
    ts = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    for f in files:
        for lineno, content in _read_lines(f):
            content_hash = _sha256_hex(content.encode("utf-8"))
            chain_hash = _sha256_hex(
                f"{prev}|{content_hash}".encode("ascii"))
            entries.append({"i": len(entries), "src": str(f),
                            "line": lineno, "content_hash": content_hash,
                            "prev_hash": prev, "chain_hash": chain_hash,
                            "ts": ts})
            prev = chain_hash
    if not entries:
        print(json.dumps({"schema": SCHEMA,
                          "error": "zero log lines — fail-closed"}),
              file=sys.stderr)
        return 2
    out = Path(args.out)
    with out.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps({"schema": SCHEMA, "type": "ledger",
                             "entries": len(entries)}) + "\n")
        for e in entries:
            fh.write(json.dumps(e, ensure_ascii=False) + "\n")
    print(json.dumps({"schema": SCHEMA, "entries": len(entries),
                      "head": prev, "ledger": str(out)},
                     ensure_ascii=False))
    return 0


def _load_ledger(path: Path) -> "list[dict]":
    if not path.is_file():
        raise ValueError(f"ledger not found: {path}")
    if path.stat().st_size > MAX_BYTES:
        raise ValueError(f"exceeds size limit 64MB: {path}")
    entries: "list[dict]" = []
    header_seen = False
    for n, raw in enumerate(path.read_text(
            encoding="utf-8", errors="replace").splitlines(), 1):
        if not raw.strip():
            continue
        try:
            obj = json.loads(raw)
        except json.JSONDecodeError:
            entries.append({"_malformed_line": n, "_raw_len": len(raw)})
            continue
        if isinstance(obj, dict) and obj.get("type") == "ledger":
            header_seen = True
            continue
        if not isinstance(obj, dict) or not LEDGER_FIELDS <= set(obj):
            entries.append({"_malformed_line": n, "_raw_len": len(raw)})
            continue
        entries.append(obj)
    if not entries:
        raise ValueError("empty ledger — empty evidence is not 'clean' "
                         "(fail-closed)")
    if not header_seen:
        raise ValueError("unrecognised ledger header (not secai "
                         "log_chain_verify output)")
    return entries


def cmd_verify(args: argparse.Namespace) -> int:
    entries = _load_ledger(Path(args.ledger))
    findings: "list[dict]" = []

    def add(check: str, i: object, msg: str) -> None:
        findings.append({"check": check, "entry": i, "message": msg})

    prev_chain: "str | None" = None
    expected_i = 0
    for e in entries:
        if "_malformed_line" in e:
            add("ledger-malformed", e["_malformed_line"],
                f"ledger line #{e['_malformed_line']} is not a valid JSON "
                "entry — the ledger was modified/broken.")
            prev_chain = None
            expected_i += 1
            continue
        i = e.get("i")
        if i != expected_i:
            add("ledger-gap", i,
                f"index {i} is not contiguous (expected {expected_i}) "
                "— entries missing or inserted.")
        stored_prev = e.get("prev_hash")
        if prev_chain is not None and stored_prev != prev_chain:
            add("prev-hash-break", i,
                f"prev_hash of entry {i} does not match the previous entry's "
                "chain_hash — the chain is broken here.")
        recomputed = _sha256_hex(
            f"{stored_prev}|{e.get('content_hash')}".encode("ascii"))
        if recomputed != e.get("chain_hash"):
            add("chain-hash-break", i,
                f"chain_hash of entry {i} does not match the recomputation — "
                "FIRST TAMPER POINT (every entry after it breaks "
                "too).")
            prev_chain = None
        else:
            prev_chain = e.get("chain_hash")
        expected_i += 1

    # --recheck: compare the current source content vs the ledger content_hash
    if args.recheck:
        ledger_files: "dict[str, list[dict]]" = {}
        for e in entries:
            if "_malformed_line" in e:
                continue
            ledger_files.setdefault(str(e.get("src")), []).append(e)
        recheck_set = {str(Path(p).resolve())
                       for p in args.recheck.split(",")
                       if p.strip()}
        for src, ents in sorted(ledger_files.items()):
            srcp = Path(src)
            if str(srcp.resolve()) not in recheck_set:
                continue
            if not srcp.is_file():
                add("source-missing", ents[0].get("i"),
                    f"source {src} is missing — evidence lost, the ledger "
                    "entries cannot be accounted for.")
                continue
            try:
                lines = _read_lines(srcp)
            except ValueError as exc:
                add("source-missing", ents[0].get("i"), str(exc))
                continue
            if len(lines) < len(ents):
                add("source-missing", ents[-1].get("i"),
                    f"{src} now has {len(lines)} lines vs {len(ents)} ledger "
                    f"entries — lines were deleted.")
            for e in ents:
                idx = e.get("line")
                if not isinstance(idx, int) or idx > len(lines):
                    continue
                cur = _sha256_hex(lines[idx - 1][1].encode("utf-8"))
                if cur != e.get("content_hash"):
                    add("content-drift", e.get("i"),
                        f"{src}:{idx} changed vs the ledger — the file content "
                        "was modified AFTER the ledger was built.")

    print(json.dumps({"schema": SCHEMA,
                      "entries": len(entries),
                      "tamper": len(findings),
                      "first_break": (findings[0]["entry"]
                                      if findings else None),
                      "findings": findings,
                      "notes": [
                          "verification states the LEDGER is internally "
                          "consistent + (with --recheck) the source content "
                          "matches; the ledger's own authenticity is guarded by an "
                          "external checkpoint (TSA = live ops).",
                      ]}, ensure_ascii=False, indent=2))
    return 1 if findings else 0


def cmd_checkpoint(args: argparse.Namespace) -> int:
    entries = _load_ledger(Path(args.ledger))
    last = None
    for e in entries:
        if isinstance(e, dict) and "chain_hash" in e:
            last = e.get("chain_hash")
    if not last:
        print(json.dumps({"schema": SCHEMA,
                          "error": "no valid chain_hash "
                                   "in the ledger"}),
              file=sys.stderr)
        return 2
    checkpoint = _sha256_hex(last.encode("ascii"))
    print(json.dumps({"schema": SCHEMA, "ledger_head": last,
                      "checkpoint": checkpoint,
                      "note": "anchor this checkpoint to an external timestamp "
                              "service manually "
                              "(live ops, no network from the tool)"},
                     ensure_ascii=False))
    return 0


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Tamper-evident hash-chain ledger for lab logs "
                    "(stdlib, zero network).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_chain = sub.add_parser("chain", help="build a ledger from logs")
    p_chain.add_argument("--logs", default=None,
                         help="comma-separated log files (order = order)")
    p_chain.add_argument("--dir", default=None,
                         help="directory of *.log/*.txt/*.jsonl")
    p_chain.add_argument("--out", required=True)
    p_chain.set_defaults(func=cmd_chain)

    p_verify = sub.add_parser("verify", help="verify a ledger")
    p_verify.add_argument("--ledger", required=True)
    p_verify.add_argument("--recheck", default=None,
                          help="comma-separated source files for drift checks")
    p_verify.set_defaults(func=cmd_verify)

    p_cp = sub.add_parser("checkpoint",
                          help="checkpoint the ledger head hash")
    p_cp.add_argument("--ledger", required=True)
    p_cp.set_defaults(func=cmd_checkpoint)

    args = ap.parse_args(argv)
    try:
        return args.func(args)
    except (ValueError, OSError) as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
