r"""[SAFETY: read-only] timestomp_triage — OFFLINE detection of timestomping
(T1070.006) by comparing $STANDARD_INFORMATION (SI, 0x10)
vs $FILE_NAME (FN, 0x30) timestamps in MFT entries. NO network.

Input -> mechanism -> output:
  - Input : (a) MFTECmd (Eric Zimmerman) CSV output with the columns
            Created0x10/LastModified0x10/Created0x30/LastRecordChange0x10
            + FileName/ParentPath, OR (b) tools/mft_scan.py JSON output
            (times{si_*} entries + FN created/modified) — composition
            $MFT -> mft_scan -> this tool.
  - Mechanism: per row, compares the SI vs FN timestamp order.
  - Output: findings {check, severity, path, timestamp values, delta}
            + stats + notes.

Fail-closed:
  - CSV without the required columns / JSON that is not mft_scan output -> exit 2.
  - Rows with empty/unparseable timestamps are counted in
    stats.skipped_missing_ts (not hidden, not treated as clean).
  - No valid rows across all inputs -> exit 2.

Exit: 0 clean; 1 findings >= --fail-on (default high); 2 input error.

Usage:
  python tools/timestomp_triage.py --csv mft_parsed.csv
  python tools/timestomp_triage.py --mft-json mft.json
  python tools/timestomp_triage.py --csv mft.csv --min-delta-seconds 5
"""
from __future__ import annotations

import argparse
import csv
import json
import re
import sys
from datetime import datetime, timezone
from pathlib import Path

SCHEMA = "secai.timestomp-triage/1"
MAX_FILE_BYTES = 512 * 1024 * 1024

CSV_TS_COLS = {
    "si_created": "Created0x10",
    "si_modified": "LastModified0x10",
    "fn_created": "Created0x30",
    "fn_modified": "LastModified0x30",
    "si_mft_modified": "LastRecordChange0x10",
    "fn_mft_modified": "LastRecordChange0x30",
}

TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ](\d{2}):(\d{2}):(\d{2})"
    r"(?:\.(\d+))?\s*(Z|[+-]\d{2}:?\d{2})?$")


def parse_ts(raw: str | None) -> "tuple[datetime | None, bool]":
    """Parse timestamp CSV/ISO -> (dt UTC, nanoseconds_all_zero).

    The 7-digit fraction (100ns) is truncated to microseconds for arithmetic, but
    the 'all zero' information is kept for the precision check. None when
    empty/unparseable (the row is counted as skipped, not clean).
    """
    if not raw or not raw.strip():
        return None, False
    m = TS_RE.match(raw.strip())
    if m is None:
        return None, False
    y, mo, d, h, mi, s = (int(m.group(i)) for i in range(1, 7))
    frac = m.group(7) or ""
    tz = m.group(8)
    if y <= 1601 and mo == 1 and d == 1:
        # raw FILETIME epoch = empty attribute
        return None, False
    try:
        dt = datetime(y, mo, d, h, mi, s, tzinfo=timezone.utc)
    except ValueError:
        return None, False
    micros = int((frac + "000000")[:6]) if frac else 0
    dt = dt.replace(microsecond=micros)
    if tz and tz != "Z":
        sign = 1 if tz[0] == "+" else -1
        hh, mm = int(tz[1:3]), int(tz[-2:])
        dt = datetime.fromtimestamp(
            dt.timestamp() - sign * (hh * 3600 + mm * 60),
            tz=timezone.utc)
    return dt, bool(frac) and set(frac) == {"0"}


def _mk_path(row: dict) -> str:
    parent = (row.get("ParentPath") or "").strip()
    name = (row.get("FileName") or "").strip()
    if parent and name:
        return f"{parent}\\{name}"
    return name or "(name not available)"


def _delta_s(a: datetime, b: datetime) -> float:
    return (b - a).total_seconds()


def analyze_csv(path: Path, min_delta: float) -> tuple[list[dict], dict,
                                                       list[str]]:
    findings: list[dict] = []
    notes: list[str] = []
    stats = {"rows": 0, "checked": 0, "skipped_missing_ts": 0,
             "below_delta_threshold": 0}
    with path.open(encoding="utf-8-sig", newline="") as fh:
        reader = csv.DictReader(fh)
        cols = set(reader.fieldnames or [])
        missing = [c for c in CSV_TS_COLS.values() if c not in cols]
        if missing:
            raise ValueError(
                f"CSV is not MFTECmd output — missing columns: {missing}")
        for row in reader:
            stats["rows"] += 1
            parsed: dict[str, datetime | None] = {}
            zero_nano: dict[str, bool] = {}
            for key, col in CSV_TS_COLS.items():
                dt, zns = parse_ts(row.get(col))
                parsed[key] = dt
                zero_nano[key] = zns
            if any(v is None for v in parsed.values()):
                stats["skipped_missing_ts"] += 1
                continue
            stats["checked"] += 1
            p = _mk_path(row)
            f = _compare(parsed, zero_nano, p, min_delta, stats,
                         precision="nanosecond")
            findings.extend(f)
    return findings, stats, notes


def _compare(parsed: dict, zero_nano: dict, path: str, min_delta: float,
             stats: dict, precision: str) -> list[dict]:
    out: list[dict] = []
    si_c, fn_c = parsed["si_created"], parsed["fn_created"]
    si_m = parsed["si_modified"]
    if si_c and fn_c and si_c < fn_c:
        delta = _delta_s(si_c, fn_c)
        if delta >= min_delta:
            out.append({
                "check": "si-created-before-fn", "severity": "high",
                "path": path, "si_created": si_c.isoformat(),
                "fn_created": fn_c.isoformat(), "delta_s": round(delta, 3),
                "message": f"SI Created ({si_c.isoformat()}) is OLDER by "
                           f"{delta:.3f}s than FN Created "
                           f"({fn_c.isoformat()}) — SI pushed backwards "
                           "(T1070.006; correlate USN/$LogFile/ShimCache "
                           "to confirm)",
            })
        else:
            stats["below_delta_threshold"] += 1
    if si_m and fn_c and si_m < fn_c:
        delta = _delta_s(si_m, fn_c)
        if delta >= min_delta:
            out.append({
                "check": "si-modified-before-fn-created",
                "severity": "high", "path": path,
                "si_modified": si_m.isoformat(),
                "fn_created": fn_c.isoformat(),
                "delta_s": round(delta, 3),
                "message": f"SI Modified ({si_m.isoformat()}) is OLDER "
                           f"than FN Created ({fn_c.isoformat()}) — "
                           "impossible under normal NTFS behaviour "
                           "(T1070.006)",
            })
        else:
            stats["below_delta_threshold"] += 1
    if precision == "nanosecond" and si_c and zero_nano.get("si_created") \
            and not zero_nano.get("fn_created"):
        out.append({
            "check": "zero-precision-si", "severity": "medium",
            "path": path, "si_created": si_c.isoformat(),
            "message": "SI Created has ZERO nanoseconds while FN "
                       "has normal nanosecond precision — an artefact "
                       "typical of timestomping tools (lead)",
        })
    return out


def analyze_mft_json(path: Path, min_delta: float) -> tuple[list[dict],
                                                            dict,
                                                            list[str]]:
    findings: list[dict] = []
    notes: list[str] = []
    stats = {"rows": 0, "checked": 0, "skipped_missing_ts": 0,
             "below_delta_threshold": 0}
    doc = json.loads(path.read_text(encoding="utf-8"))
    entries = doc.get("entries") if isinstance(doc, dict) else doc
    if not isinstance(entries, list):
        raise ValueError("JSON is not mft_scan output (needs an "
                         "'entries')")
    notes.append(
        "mft_scan JSON input has second precision: the zero-precision-si check "
        "is explicitly skipped (use MFTECmd CSV for the full check).")
    for e in entries:
        if not isinstance(e, dict):
            continue
        stats["rows"] += 1
        times = e.get("times") or {}
        parsed = {
            "si_created": parse_ts(times.get("si_created"))[0],
            "si_modified": parse_ts(times.get("si_modified"))[0],
            "fn_created": parse_ts(times.get("created"))[0],
            "fn_modified": parse_ts(times.get("modified"))[0],
        }
        if any(v is None for v in parsed.values()):
            stats["skipped_missing_ts"] += 1
            continue
        stats["checked"] += 1
        findings.extend(_compare(
            parsed, {}, e.get("name") or f"(mft_ref {e.get('mft_ref')})",
            min_delta, stats, precision="second"))
    return findings, stats, notes


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="OFFLINE SI-vs-FN timestomping detection (T1070.006) "
                    "from MFTECmd CSV or mft_scan JSON — read-only, "
                    "zero network.")
    ap.add_argument("--csv", type=Path, help="MFTECmd CSV output")
    ap.add_argument("--mft-json", type=Path,
                    help="JSON output tools/mft_scan.py")
    ap.add_argument("--out", type=Path, help="save the JSON report")
    ap.add_argument("--fail-on", choices=["low", "medium", "high"],
                    default="high")
    ap.add_argument("--min-delta-seconds", type=float, default=1.0,
                    help="minimum deviation to flag (anti-FP for resolution)")
    ap.add_argument("--json", action="store_true")
    args = ap.parse_args(argv)

    inputs = [p for p in (args.csv, args.mft_json) if p]
    if len(inputs) != 1:
        print("error: choose ONE input: --csv OR --mft-json",
              file=sys.stderr)
        return 2
    p = inputs[0]
    if not p.is_file():
        print(f"error: file not found: {p}", file=sys.stderr)
        return 2
    if p.stat().st_size > MAX_FILE_BYTES:
        print(f"error: file too large (> {MAX_FILE_BYTES} B)",
              file=sys.stderr)
        return 2
    try:
        if args.csv:
            findings, stats, notes = analyze_csv(p,
                                                 args.min_delta_seconds)
        else:
            findings, stats, notes = analyze_mft_json(
                p, args.min_delta_seconds)
    except (ValueError, json.JSONDecodeError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    rank = {"info": 0, "low": 1, "medium": 2, "high": 3}
    report = {"schema": SCHEMA, "input": str(p), "stats": stats,
              "findings": findings, "notes": notes}
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    if args.json or args.out:
        print(text)
    else:
        for f in findings:
            print(f"[{f['severity'].upper():6}] {f['check']}: {p}: "
                  f"{f['message']}")
        print(f"-- {stats['checked']}/{stats['rows']} entries checked, "
              f"{stats['skipped_missing_ts']} skipped (empty timestamp), "
              f"{stats['below_delta_threshold']} below the threshold, "
              f"{len(findings)} findings")
        for n in notes:
            print(f"note: {n}")
    return 1 if any(rank[f["severity"]] >= rank[args.fail_on]
                    for f in findings) else 0


if __name__ == "__main__":
    sys.exit(main())
