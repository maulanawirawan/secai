r"""[SAFETY: read-only] zeek_front_scan — OFFLINE detection of domain fronting
(T1090.004) from Zeek logs: a mismatch between the SNI (ssl.log server_name) and
the Host header (http.log host) on the SAME connection (join by uid). NO
network.

Scope split (NOT duplicated):
  - beacon conn.log        -> zeek_beacon_scan (B13)
  - lateral SMB/DCE/NTLM   -> zeek_lateral_scan (B15)
  - tunneling dns.log      -> dns_log_triage (B07)
  - here: the ssl.log + http.log pair (SNI vs Host).

Input -> mechanism -> output:
  - Input : Zeek http.log + ssl.log (classic TSV with a #fields header
            OR JSON lines) from your own lab sensor.
  - Mechanism: join records by uid -> match host vs server_name
            (equal, or one is a label suffix of the other
            = same domain; anything else = mismatch).
  - Output: findings {check, severity, uid, orig, resp, sni, host,
            message} + stats (matched/uid-missing) + notes.

Checks:
  sni-host-mismatch  (high) : SNI != Host on the same connection
                              (T1090.004); verify manually: the response IP
                              belongs to the SNI's CDN, not the Host's — without
                              that the finding stays a LEAD.
  fronting-source    (medium): one source (id.orig_h) with
                              >= --min-front mismatched connections
                              (default 3) — per-source summary.

Fail-closed:
  - Both files are required; either one missing -> exit 2.
  - No parsed records in either file -> exit 2.
  - uid not available in one of the logs = join impossible -> recorded
    in notes and stats.uid_missing (not concluded as clean).
  - empty host/server_name ("-") is skipped and counted in stats
    (HTTP/1.0 and empty SNI are common — not findings).

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/zeek_front_scan.py --http http.log --ssl ssl.log
  python tools/zeek_front_scan.py --http http.json --ssl ssl.json \
      --min-front 5 --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "secai.zeek-front-scan/1"
MAX_FILE_BYTES = 256 * 1024 * 1024

HTTP_FIELDS = ("uid", "host", "method", "uri", "id.orig_h", "id.resp_h")
SSL_FIELDS = ("uid", "server_name", "id.orig_h", "id.resp_h")


def _get(rec: dict, field: str) -> str:
    """Take a Zeek field; supports flat 'id.orig_h' and nested id.orig_h."""
    if field in rec:
        v = rec[field]
    else:
        v = rec
        for part in field.split("."):
            if not isinstance(v, dict) or part not in v:
                return ""
            v = v[part]
    if isinstance(v, dict):
        return ""
    return str(v) if v is not None else ""


def _unset(val: str) -> str:
    return "" if val in ("-", "", "(empty)") else val


def load_zeek(path: Path, fields_wanted: "tuple[str, ...]") \
        -> "tuple[list[dict], int]":
    """Read one Zeek log (TSV #fields / JSONL) -> (records, broken
    lines). Only the requested fields are taken."""
    recs: list[dict] = []
    bad = 0
    fmt_tsv = False
    cols: list[str] = []
    for line in path.read_text(encoding="utf-8", errors="replace") \
            .splitlines():
        line = line.rstrip("\n")
        if not line:
            continue
        if line.startswith("#"):
            if line.startswith("#fields"):
                cols = line.split("\t")[1:]
                fmt_tsv = True
            continue
        if line.lstrip().startswith("{"):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                bad += 1
                continue
            recs.append({f: _get(rec, f) for f in fields_wanted})
        elif fmt_tsv and cols:
            parts = line.split("\t")
            if len(parts) < len(cols):
                bad += 1
                continue
            recs.append(dict(zip(cols, parts)))
        else:
            bad += 1
    return recs, bad


def _same_domain(a: str, b: str) -> bool:
    """Exactly equal, or one is a whole-label suffix of the
    other (sub.domain == domain). No PSL list — the direction is deliberately
    conservative (reduces FPs, does not add them)."""
    a = a.lower().rstrip(".")
    b = b.lower().rstrip(".")
    return a == b or a.endswith("." + b) or b.endswith("." + a)


def analyze(http: "list[dict]", ssl: "list[dict]", min_front: int) \
        -> "tuple[list[dict], dict, list[str]]":
    findings: list[dict] = []
    notes: list[str] = []
    sni_by_uid = {}
    for r in ssl:
        uid = _unset(r.get("uid", ""))
        if uid:
            sni_by_uid[uid] = r
    matched = 0
    uid_missing = 0
    per_source: dict[str, list[tuple[str, str, str]]] = {}
    for r in http:
        uid = _unset(r.get("uid", ""))
        if not uid:
            uid_missing += 1
            continue
        s = sni_by_uid.get(uid)
        if s is None:
            continue
        host = _unset(r.get("host", ""))
        sni = _unset(s.get("server_name", ""))
        if not host or not sni:
            continue
        matched += 1
        if _same_domain(host, sni):
            continue
        orig = r.get("id.orig_h") or s.get("id.orig_h") or ""
        resp = r.get("id.resp_h") or s.get("id.resp_h") or ""
        findings.append({
            "check": "sni-host-mismatch", "severity": "high",
            "uid": uid, "orig": orig, "resp": resp, "sni": sni,
            "host": host,
            "message": f"SNI '{sni}' != Host '{host}' on connection "
                       f"{uid} ({orig} -> {resp}) — domain fronting "
                       "candidate (T1090.004); verify that the response IP "
                       "belongs to the SNI's CDN before escalating",
        })
        per_source.setdefault(orig, []).append((uid, sni, host))
    for orig, items in per_source.items():
        if len(items) >= min_front:
            findings.append({
                "check": "fronting-source", "severity": "medium",
                "uid": "", "orig": orig, "resp": "", "sni": "",
                "host": "",
                "message": f"{orig} has {len(items)} SNI-vs-Host "
                           "mismatched connections — per-source "
                           "summary (T1090.004)",
            })
    if uid_missing:
        notes.append(f"{uid_missing} http.log records without a uid — they "
                     "cannot be joined with ssl.log (counted explicitly).")
    if not sni_by_uid:
        notes.append("ssl.log contains no records with a uid — join "
                     "impossible; check the format/export compatibility.")
    stats = {"http_records": len(http), "ssl_records": len(ssl),
             "matched_uid": matched, "uid_missing_http": uid_missing,
             "findings": len(findings)}
    return findings, stats, notes


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="OFFLINE domain fronting detection (SNI vs Host) "
                    "from Zeek http.log + ssl.log — read-only, zero "
                    "network.")
    ap.add_argument("--http", type=Path, required=True,
                    help="file http.log Zeek (TSV/JSONL)")
    ap.add_argument("--ssl", type=Path, required=True,
                    help="file ssl.log Zeek (TSV/JSONL)")
    ap.add_argument("--out", type=Path, help="save the JSON report")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"],
                    default="high")
    ap.add_argument("--min-front", type=int, default=3,
                    help="fronting-source summary threshold per source")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    for p in (args.http, args.ssl):
        if not p.is_file():
            print(f"error: file not found: {p}", file=sys.stderr)
            return 2
        if p.stat().st_size > MAX_FILE_BYTES:
            print(f"error: file too large (> {MAX_FILE_BYTES} B): {p}",
                  file=sys.stderr)
            return 2
    http, bad_h = load_zeek(args.http, HTTP_FIELDS)
    ssl, bad_s = load_zeek(args.ssl, SSL_FIELDS)
    if not http or not ssl:
        print("error: no records parsed (http="
              f"{len(http)}, ssl={len(ssl)}) — not Zeek logs?",
              file=sys.stderr)
        return 2
    findings, stats, notes = analyze(http, ssl, args.min_front)
    stats["bad_lines_http"] = bad_h
    stats["bad_lines_ssl"] = bad_s
    report = {"schema": SCHEMA, "stats": stats, "findings": findings,
              "notes": notes}
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    if args.json or args.out:
        print(text)
    else:
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['check']}: "
                  f"{f['message']}")
        print(f"-- {stats['findings']} findings, "
              f"{stats['matched_uid']} connections joined")
        for n in notes:
            print(f"note: {n}")
    rank = {"info": 0, "low": 1, "medium": 2, "high": 3}
    return 1 if any(rank[f["severity"]] >= rank[args.fail_on]
                    for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
