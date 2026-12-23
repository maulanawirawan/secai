"""[SAFETY: read-only] insider_baseline_scan — detects insider data
exfiltration from CSV file activity logs: per-user volume baselines,
3x baseline anomalies, z-scores, activity outside working hours, bulk
downloads, peer group deviation. ZERO network.

Input -> mechanism -> output:
  - Input : CSV with the required columns `timestamp`, `user`, `bytes_transferred`
            (optional: `group` for peer analysis, `file`, `action` —
            other columns ignored). One row = one file access event.
  - Mechanism: aggregation per (user, date) -> daily baseline per user
            (ALL dates except the target day) -> deterministic checks.
            Target day = --day (default: the maximum date in the data).
  - Output: findings {type, severity, user, day, detail, ...} + meta
            (valid/broken rows, users, date range, notes) — deterministic
            sorted JSON. ALL findings = behavioural LEADs, not
            data theft claims (scheduled backups, project migrations,
            role changes can match the same patterns).

Checks (thresholds are echoed in the output meta so they can be audited):
  volume-anomaly   (high)  : total bytes on the target day > --mult x the user's mean
                             daily baseline; only evaluated when the
                             mean baseline >= --min-baseline-bytes
                             (anti-FP for low-volume users) and the user
                             has a baseline.
  zscore-anomaly   (medium): z = (total_day - mean_other_days) /
                             stdev_other_days >= --zscore; needs >= 4 days
                             of activity for the user & stdev > 0 — otherwise
                             the check is skipped + a note (no pretending).
  off-hours        (medium): >= --off-count events outside the working-hours
                             window (default < 06:00 or >= 22:00) on the
                             target day.
  bulk-download    (medium): >= --bulk-events events on the target day.
  peer-deviation   (medium): only when the `group` column exists — the user's
                             total on the target day >= --peer-mult x the median of
                             same-group peers (>= --peer-min users active
                             in that group that day).

Fail-closed: missing file / missing required columns / ZERO valid rows ->
exit 2; broken rows are recorded in meta.bad_rows (max 10 examples) + a note —
never silently counted as clean.

Exit: 0 done (findings still exit 0); 2 input error.

Usage:
  python tools/insider_baseline_scan.py --log file_activity.csv
  python tools/insider_baseline_scan.py --log a.csv --day 2026-03-18 \\
      --mult 3.0 --out triage.json
"""
from __future__ import annotations

import argparse
import csv
import json
import statistics
import sys
from collections import defaultdict
from datetime import date, datetime
from pathlib import Path

SCHEMA = "secai.insider-baseline-scan/1"
MAX_FILE_BYTES = 64 * 1024 * 1024
REQUIRED_COLS = ("timestamp", "user", "bytes_transferred")
MAX_BAD_SAMPLES = 10


def _parse_ts(val: str) -> datetime | None:
    val = (val or "").strip()
    if not val:
        return None
    iso = val.replace("Z", "+00:00").replace(" ", "T", 1)
    try:
        dt = datetime.fromisoformat(iso)
    except ValueError:
        return None
    return dt if dt.tzinfo is None else dt  # local/naive time is still used


def load_activity(path: Path) -> "tuple[list[dict], list[str], list[str]]":
    """Read CSV -> (valid rows, bad_rows, columns). Fail-closed in the caller."""
    with path.open(encoding="utf-8-sig", errors="replace", newline="") as fh:
        reader = csv.DictReader(fh)
        cols = [c for c in (reader.fieldnames or []) if c]
        missing = [c for c in REQUIRED_COLS if c not in cols]
        if missing:
            raise ValueError(f"missing required columns: {', '.join(missing)}")
        rows: list[dict] = []
        bad: list[str] = []
        for i, rec in enumerate(reader, start=2):
            ts = _parse_ts(rec.get("timestamp") or "")
            try:
                nbytes = int(float(rec.get("bytes_transferred") or "0"))
            except ValueError:
                nbytes = 0
                if (rec.get("bytes_transferred") or "").strip():
                    bad.append(f"row {i}: invalid bytes")
                    continue
            if ts is None:
                bad.append(f"row {i}: invalid timestamp")
                continue
            user = (rec.get("user") or "").strip()
            if not user:
                bad.append(f"row {i}: empty user")
                continue
            rows.append({
                "ts": ts, "user": user, "bytes": nbytes,
                "group": (rec.get("group") or "").strip(),
                "file": (rec.get("file") or "").strip(),
                "action": (rec.get("action") or "").strip(),
            })
        return rows, bad, cols


def _d(day: date) -> str:
    return day.isoformat()


def triage(rows: "list[dict]", *, target_day: date | None, mult: float,
           zscore: float, off_start: int, off_end: int, off_count: int,
           bulk_events: int, min_baseline: int, peer_mult: float,
           peer_min: int) -> dict:
    """Aggregation + deterministic checks. ALL findings = LEADs."""
    notes: list[str] = []
    by_user_day: dict[str, dict[str, dict]] = defaultdict(
        lambda: defaultdict(lambda: {"bytes": 0, "events": 0,
                                     "off": 0}))
    has_group = any(r["group"] for r in rows)
    for r in rows:
        d = _d(r["ts"].date())
        cell = by_user_day[r["user"]][d]
        cell["bytes"] += r["bytes"]
        cell["events"] += 1
        if r["ts"].hour < off_start or r["ts"].hour >= off_end:
            cell["off"] += 1

    if target_day is None:
        target_day = max(r["ts"].date() for r in rows)
    tgt = _d(target_day)
    all_days = sorted({d for cells in by_user_day.values()
                       for d in cells})
    if tgt not in all_days:
        notes.append(f"no activity on the target day {tgt} — "
                     "volume/zscore/off-hours/bulk checks skipped")
    users = sorted(by_user_day)
    findings: list[dict] = []

    for u in users:
        cells = by_user_day[u]
        today = cells.get(tgt)
        other = {d: c for d, c in cells.items() if d != tgt}
        base_vals = [c["bytes"] for c in other.values()]
        base_mean = (statistics.fmean(base_vals)
                     if base_vals else 0.0)

        # volume-anomaly (needs an adequate baseline — anti-FP)
        if today is not None and base_vals:
            if base_mean < min_baseline:
                notes.append(f"{u}: mean baseline {base_mean:.0f} byte "
                             f"< {min_baseline} — volume-anomaly "
                             "skipped (small baseline, the ratio is meaningless)")
            elif today["bytes"] > mult * base_mean:
                findings.append({
                    "type": "volume-anomaly", "severity": "high",
                    "user": u, "day": tgt,
                    "detail": f"upload {today['bytes']} byte "
                              f"> {mult}x mean baseline "
                              f"({base_mean:.0f} bytes/day)",
                    "today_bytes": today["bytes"],
                    "baseline_mean_bytes": round(base_mean, 1),
                })
        elif today is not None and not base_vals:
            notes.append(f"{u}: only active on the target day — "
                         "no baseline, volume check skipped")

        # z-score (needs >= 4 days & stdev > 0)
        if today is not None and len(base_vals) >= 3:
            sd = statistics.pstdev(base_vals)
            if sd > 0:
                z = (today["bytes"] - statistics.fmean(base_vals)) / sd
                if z >= zscore:
                    findings.append({
                        "type": "zscore-anomaly", "severity": "medium",
                        "user": u, "day": tgt,
                        "detail": f"z-score {z:.2f} >= {zscore} vs the other "
                                  "days",
                        "z": round(z, 2),
                    })
            else:
                notes.append(f"{u}: zero baseline stdev — z-score "
                             "skipped (identical daily activity)")
        elif today is not None:
            notes.append(f"{u}: {len(base_vals)} baseline days (< 3) — "
                         "z-score skipped")

        if today is None:
            continue

        # off-hours
        if today["off"] >= off_count:
            findings.append({
                "type": "off-hours", "severity": "medium",
                "user": u, "day": tgt,
                "detail": f"{today['off']} events outside working hours "
                          f"(>= {off_count}) — active window "
                          f"{off_start:02d}:00-{off_end:02d}:00",
                "off_hours_events": today["off"],
            })
        # bulk-download
        if today["events"] >= bulk_events:
            findings.append({
                "type": "bulk-download", "severity": "medium",
                "user": u, "day": tgt,
                "detail": f"{today['events']} file access events on the target "
                          f"day (>= {bulk_events}) — mass download "
                          "candidate",
                "events": today["events"],
            })

    # peer-deviation: median of the ACTIVE peers (>= min_baseline) that day,
    # EXCLUDING the user being evaluated — passive users do not make the median meaningful
    if has_group and all_days:
        user_group: dict[str, str] = {}
        for u in users:
            user_group[u] = next((r["group"] for r in rows
                                  if r["user"] == u and r["group"]), "")
        grp_users: dict[str, list[str]] = defaultdict(list)
        for u, g in user_group.items():
            if g:
                grp_users[g].append(u)
        if not grp_users:
            notes.append("the group column exists but is not filled — "
                         "peer-deviation skipped")
        flagged_groups = 0
        for grp, members in sorted(grp_users.items()):
            active = {u: by_user_day[u].get(tgt, {"bytes": 0})["bytes"]
                      for u in members}
            active = {u: t for u, t in active.items()
                      if t >= min_baseline}
            if len(active) < peer_min:
                flagged_groups += 1
                continue
            for u in sorted(members):
                others = [t for u2, t in active.items() if u2 != u]
                # the "others" median is meaningful for >= 2 values (peer_min-1, min 2)
                if len(others) < max(2, peer_min - 1):
                    continue
                med = statistics.median(others)
                tot = by_user_day[u].get(tgt, {"bytes": 0})["bytes"]
                if tot >= peer_mult * med:
                    findings.append({
                        "type": "peer-deviation", "severity": "medium",
                        "user": u, "day": tgt, "group": grp,
                        "detail": f"total {tot} byte >= "
                                  f"{peer_mult}x the median of active group "
                                  f"peers ({med:.0f} bytes)",
                        "user_bytes": tot,
                        "peer_median_bytes": round(med, 1),
                    })
        if flagged_groups:
            notes.append(f"{flagged_groups} groups have < {peer_min} active "
                         "peers (>= min-baseline) on the target day — "
                         "peer-deviation skipped for those groups")
    elif not has_group:
        notes.append("the group column is not available — peer-deviation "
                     "skipped (UEBA peer groups need department attribution)")

    order = {"high": 0, "medium": 1, "info": 2}
    findings.sort(key=lambda f: (order.get(f["severity"], 9), f["type"],
                                 f["user"]))
    meta = {
        "rows_valid": len(rows),
        "users": len(users),
        "days_covered": len(all_days),
        "target_day": tgt,
        "date_range": [all_days[0], all_days[-1]] if all_days else [],
        "thresholds": {
            "volume_mult": mult, "zscore": zscore,
            "off_window": [off_start, off_end], "off_count": off_count,
            "bulk_events": bulk_events, "min_baseline_bytes": min_baseline,
            "peer_mult": peer_mult, "peer_min": peer_min,
        },
        "has_group_column": has_group,
    }
    return {
        "schema": SCHEMA, "meta": meta, "notes": notes,
        "findings": findings,
        "verdict": ("INDICATORS_FOUND" if findings
                    else "CLEAN_NO_BEHAVIORAL_LEAD"),
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Insider behaviour baseline from CSV file activity logs "
                    "(LEAD — not a data theft claim).")
    ap.add_argument("--log", required=True,
                    help="file/upload activity CSV (timestamp, user, "
                         "bytes_transferred[, group, file, action])")
    ap.add_argument("--day", help="target day YYYY-MM-DD "
                                  "(default: the maximum data date)")
    ap.add_argument("--mult", type=float, default=3.0,
                    help="multiplier volume anomaly (default 3.0)")
    ap.add_argument("--zscore", type=float, default=3.0,
                    help="z-score threshold (default 3.0)")
    ap.add_argument("--off-start", type=int, default=6,
                    help="working hours start (default 6)")
    ap.add_argument("--off-end", type=int, default=22,
                    help="working hours end (default 22)")
    ap.add_argument("--off-count", type=int, default=5,
                    help="min off-hours events for a lead (default 5)")
    ap.add_argument("--bulk-events", type=int, default=200,
                    help="min events/day for bulk-download (default 200)")
    ap.add_argument("--min-baseline-bytes", type=int, default=1_000_000,
                    help="minimum baseline mean for the volume check (default "
                         "1 MB/day — anti-FP for small users)")
    ap.add_argument("--peer-mult", type=float, default=10.0,
                    help="peer deviation multiplier (default 10.0)")
    ap.add_argument("--peer-min", type=int, default=3,
                    help="min peers per group (default 3)")
    ap.add_argument("--out", help="write JSON to a file (in addition to stdout)")
    args = ap.parse_args(argv)

    p = Path(args.log)
    try:
        if not p.is_file():
            raise ValueError(f"file not found: {p}")
        if p.stat().st_size > MAX_FILE_BYTES:
            raise ValueError(f"file exceeds {MAX_FILE_BYTES} bytes")
        rows, bad, _ = load_activity(p)
        if not rows:
            raise ValueError(f"{p.name}: zero valid activity rows")
        tday = None
        if args.day:
            try:
                tday = date.fromisoformat(args.day)
            except ValueError:
                raise ValueError(f"--day is not a valid date: {args.day}")
    except ValueError as exc:
        print(f"[insider-baseline-scan] input error: {exc}",
              file=sys.stderr)
        return 2

    result = triage(
        rows, target_day=tday, mult=args.mult, zscore=args.zscore,
        off_start=args.off_start, off_end=args.off_end,
        off_count=args.off_count, bulk_events=args.bulk_events,
        min_baseline=args.min_baseline_bytes, peer_mult=args.peer_mult,
        peer_min=args.peer_min)
    if bad:
        result["meta"]["bad_rows_count"] = len(bad)
        result["meta"]["bad_rows_sample"] = bad[:MAX_BAD_SAMPLES]
        result["notes"].append(
            f"{len(bad)} broken rows NOT analysed — their count is computed "
            "explicitly, not silently treated as clean")
    rendered = json.dumps(result, ensure_ascii=False, indent=2,
                          sort_keys=True)
    print(rendered)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
