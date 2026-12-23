r"""[SAFETY: read-only] zeek_beacon_scan — detects C2 beacon patterns in Zeek
conn.log OFFLINE (classic TSV or JSON lines, pure stdlib).

Input -> mechanism -> output:
  - Input : a Zeek conn.log file (TSV with a #fields header, or JSON
            lines with the ts/id.orig_h/id.resp_h/id.resp_p fields).
            Read-only, ZERO network — analysis of your own/lab logs.
  - Mechanism: parse each connection -> group per (orig, resp, port) ->
            sort ts -> intervals between connections -> mean, stdev,
            coefficient of variation CV = stdev/mean.
  - Output: beacon candidates {pair, conns, mean_interval_s, stdev_s, cv,
            regularity} — a statistical LEAD, not a C2 claim (legitimate devices
            that poll are regular too; confirmation needs dst/port/URL
            reputation context).

Criteria (all thresholds configurable):
  conns >= --min-conns (default 10)
  cv    <= --max-cv    (default 0.25)   [small CV = consistent intervals]
  mean  >= --min-interval (default 5s; drops concurrency bursts)
  severity: high when conns >= --strong-conns (default 50) AND cv passes;
            otherwise medium.

Fail-closed: missing file -> exit 2; a log without a #fields header that is not
valid JSON -> exit 2; ZERO parsed connections -> exit 2 (empty evidence must not
be reported as "clean"); unparsed lines are recorded (max 10 examples)
and never silently dropped.

Exit: 0 clean; 1 candidate >= --fail-on (default medium); 2 error.

Usage:
  python tools/zeek_beacon_scan.py --log conn.log
  python tools/zeek_beacon_scan.py --log conn.json --format json
  python tools/zeek_beacon_scan.py --log conn.log --min-conns 20 --json
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path

SCHEMA = "secai.zeek-beacon-scan/1"

SEV_ORDER = {"info": 0, "medium": 1, "high": 2}


def _mean(values: "list[float]") -> float:
    return sum(values) / len(values)


def _pstdev(values: "list[float]", mu: float) -> float:
    return math.sqrt(sum((v - mu) ** 2 for v in values) / len(values))


def _parse_tsv_header(lines: "list[str]") -> "tuple[dict[str, int], int] | None":
    """Return the column name -> index mapping + the first data row."""
    for i, line in enumerate(lines[:60]):
        if line.startswith("#fields"):
            parts = line.split("\t")
            # '#fields' '\x09' 'ts' '\x09' 'uid' ...
            names = parts[1:] if len(parts) > 1 else []
            names = [n.strip() for n in names]
            return {n: idx for idx, n in enumerate(names)}, i + 1
    return None


def parse_conn_log(text: str) -> "tuple[list[dict], list[str]]":
    """Parse conn.log content -> (connections [ts, orig, resp, port], failed_lines).

    The format is detected automatically: TSV (has #fields) or JSON lines.
    Comment/unparsed lines are collected (max 10 examples).
    """
    lines = [ln for ln in text.splitlines() if ln.strip()]
    conns: "list[dict]" = []
    bad: "list[str]" = []

    header = _parse_tsv_header(lines)
    if header is not None:
        col, start = header
        need = {"ts", "id.orig_h", "id.resp_h"}
        if not need.issubset(col):
            return [], [f"#fields missing required columns: {need - set(col)}"]
        port_col = col.get("id.resp_p")
        for line in lines[start:]:
            if line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) < len(col):
                bad.append(line[:120])
                continue
            try:
                ts = float(parts[col["ts"]])
            except ValueError:
                bad.append(line[:120])
                continue
            port = 0
            if port_col is not None:
                try:
                    port = int(parts[port_col])
                except ValueError:
                    port = 0
            conns.append({"ts": ts, "orig": parts[col["id.orig_h"]],
                          "resp": parts[col["id.resp_h"]], "port": port})
        return conns, bad

    # JSON lines
    for line in lines:
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            bad.append(line[:120])
            continue
        ident = obj.get("id", obj)
        try:
            ts = float(obj["ts"])
            orig = ident["orig_h"]
            resp = ident["resp_h"]
        except (KeyError, TypeError, ValueError):
            bad.append(line[:120])
            continue
        conns.append({"ts": ts, "orig": str(orig), "resp": str(resp),
                      "port": int(ident.get("resp_p") or 0)})
    return conns, bad


def scan(conns: "list[dict]", *, min_conns: int = 10, max_cv: float = 0.25,
         min_interval: float = 5.0, strong_conns: int = 50) -> dict:
    """Aggregate per pair + interval regularity score. No network."""
    groups: "dict[tuple[str, str, int], list[float]]" = {}
    for c in conns:
        groups.setdefault((c["orig"], c["resp"], c["port"]), []).append(c["ts"])

    candidates: "list[dict]" = []
    for (orig, resp, port), stamps in groups.items():
        if len(stamps) < 3:
            continue
        stamps.sort()
        intervals = [b - a for a, b in zip(stamps, stamps[1:])
                     if b - a > 0]
        if len(intervals) < min_conns - 1:
            continue
        mu = _mean(intervals)
        sd = _pstdev(intervals, mu)
        cv = sd / mu if mu > 0 else float("inf")
        if mu < min_interval or cv > max_cv:
            continue
        candidates.append({
            "orig": orig,
            "resp": resp,
            "port": port,
            "conns": len(stamps),
            "intervals_used": len(intervals),
            "mean_interval_s": round(mu, 3),
            "stdev_s": round(sd, 3),
            "cv": round(cv, 4),
            "regularity": round(1.0 - cv, 4),
            "first_ts": stamps[0],
            "last_ts": stamps[-1],
            "severity": ("high" if len(stamps) >= strong_conns
                         else "medium"),
            "message": (f"{orig} -> {resp}:{port} connected "
                        f"{len(stamps)}x with a mean interval of {mu:.1f}s, "
                        f"CV {cv:.3f} (consistent = beacon candidate)."),
        })

    candidates.sort(key=lambda c: (-c["conns"], c["cv"]))
    all_ts = [c["ts"] for c in conns]
    log_window = (round(max(all_ts) - min(all_ts), 3)
                  if len(all_ts) >= 2 else None)
    return {
        "schema": SCHEMA,
        "connections_total": len(conns),
        "pairs_total": len(groups),
        "log_window_s": log_window,
        "candidates": candidates,
        "verdict": ("BEACON_PATTERN_DETECTED" if candidates
                    else "CLEAN_NO_REGULAR_PAIR"),
        "note": "statistical LEAD — legitimate polling services (update agents, "
                "monitoring) are regular too; confirm with host reputation, "
                "port, and data volume before acting.",
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="zeek_beacon_scan — detects C2 beacon candidates in "
                    "Zeek conn.log (read-only, zero network).")
    ap.add_argument("--log", required=True, help="file conn.log (TSV/JSON)")
    ap.add_argument("--min-conns", type=int, default=10,
                    help="minimum connections per pair (default 10)")
    ap.add_argument("--max-cv", type=float, default=0.25,
                    help="maximum CV (default 0.25; small = consistent)")
    ap.add_argument("--min-interval", type=float, default=5.0,
                    help="minimum mean interval in seconds (default 5; drops "
                         "concurrent bursts)")
    ap.add_argument("--strong-conns", type=int, default=50,
                    help="connections for high severity (default 50)")
    ap.add_argument("--fail-on", choices=["medium", "high"], default="medium")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    path = Path(args.log)
    if not path.is_file():
        print(f"[zeek] file not found: {path}", file=sys.stderr)
        return 2
    conns, bad = parse_conn_log(path.read_text(encoding="utf-8",
                                              errors="replace"))
    if not conns:
        print("[zeek] ZERO connections parsed (fail-closed); sample failed "
              f"lines: {bad[:3]}", file=sys.stderr)
        return 2

    result = scan(conns, min_conns=args.min_conns, max_cv=args.max_cv,
                  min_interval=args.min_interval,
                  strong_conns=args.strong_conns)
    result["unparsed_lines"] = len(bad)
    result["unparsed_examples"] = bad[:10]

    text = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    if args.json or args.out:
        print(text)
    else:
        print(f"verdict       : {result['verdict']}")
        print(f"connections   : {result['connections_total']} "
              f"(pairs={result['pairs_total']}, "
              f"unparsed={result['unparsed_lines']})")
        for c in result["candidates"]:
            print(f"  [{c['severity']:6}] {c['message']}")
        print(f"note          : {result['note']}")

    worst = max((SEV_ORDER[c["severity"]] for c in result["candidates"]),
                default=0)
    return 1 if worst >= SEV_ORDER[args.fail_on] else 0


if __name__ == "__main__":
    sys.exit(main())
