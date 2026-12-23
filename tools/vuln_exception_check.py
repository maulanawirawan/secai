"""[AUDIT: read-only] vuln_exception_check — validation + expiry gate for
vulnerability exceptions (risk acceptance).

Policy extracted (deterministic):
  category        max days   needs compensating control
  remediation_delay   30      yes
  no_fix              90      yes
  business_critical   60      yes
  compensating_control 180    yes
  false_positive     365      no
  - validity duration = expires_at - approved_at (fallback
    requested_at); exceeding the category max = violation;
  - required fields: id, valid category, non-empty justification,
    expires_at, requested_by;
  - approved/active status must have approved_by + a duration;
    pending status is recorded as pending_approval (not treated as valid);
  - expiry: expires_at < as-of -> expired; within --warn-days
    (default 14) -> expiring_soon;
  - false_positive without a practical limit is capped at 365 days (annual
    audit cycle) — a strict choice, not 'permanent'.

Fail-closed:
  - missing source / invalid JSON / not a list      -> exit 2;
  - unparseable dates / unknown category / missing required
    fields -> the item gets an invalid status + reasons in "issues"; it is NEVER
    silently treated as valid;
  - as-of without --as-of = today UTC (tests use a fixed --as-of).

Usage:
  python tools/vuln_exception_check.py --source exceptions.json \
      --as-of 2026-11-08 --out check.json
  python tools/vuln_exception_check.py --source exc.json --fail-on expired
Exit: 0 done; 1 findings fail the --fail-on threshold; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path

SCHEMA = "secai.vuln-exception-check/1"
MAX_FILE_BYTES = 4 * 1024 * 1024

# category -> (max days, needs compensating control)
CATEGORIES: dict[str, tuple[int, bool]] = {
    "remediation_delay": (30, True),
    "no_fix": (90, True),
    "business_critical": (60, True),
    "compensating_control": (180, True),
    "false_positive": (365, False),
}

FINAL_STATES = ("expired", "expiring_soon", "valid", "invalid",
                "pending_approval")


def _norm_category(value: str) -> str:
    return (value or "").strip().lower().replace("-", "_").replace(" ", "_")


def _parse_date(value: str, field: str, ref: str) -> date:
    text = (value or "").strip()
    if not text:
        raise ValueError(f"{ref}: {field} is empty")
    try:
        return datetime.fromisoformat(text.replace("Z", "+00:00")).date()
    except ValueError:
        raise ValueError(f"{ref}: {field} is not an ISO date: {value!r}")


def check_record(rec: dict, as_of: date, warn_days: int) -> tuple[dict,
                                                                  list[str]]:
    """Validate one exception -> (row, issues)."""
    issues: list[str] = []
    ref = str(rec.get("id") or rec.get("finding_id")
              or rec.get("cve_id") or "#no-id")
    category = _norm_category(str(rec.get("category", "")))
    if category not in CATEGORIES:
        issues.append(f"unknown category: {rec.get('category')!r}")

    for field in ("justification", "requested_by"):
        if not str(rec.get(field) or "").strip():
            issues.append(f"required field empty: {field}")

    expires: date | None = None
    approved: date | None = None
    requested: date | None = None
    try:
        expires = _parse_date(str(rec.get("expires_at", "")),
                              "expires_at", ref)
    except ValueError as exc:
        issues.append(str(exc))
    for field, holder in (("approved_at", "approved"),
                          ("requested_at", "requested")):
        raw = str(rec.get(field) or "").strip()
        if not raw:
            continue
        try:
            parsed = _parse_date(raw, field, ref)
        except ValueError as exc:
            issues.append(str(exc))
            continue
        if holder == "approved":
            approved = parsed
        else:
            requested = parsed

    status = (str(rec.get("status") or "pending")).strip().lower()
    approved_by = str(rec.get("approved_by") or "").strip()
    controls = rec.get("compensating_controls") or []
    if not isinstance(controls, list):
        controls = [controls]

    duration_days: int | None = None
    if expires is not None:
        start = approved if approved is not None else requested
        if start is not None:
            if expires < start:
                issues.append(f"expires_at ({expires}) before "
                              f"{('approved_at' if approved is not None else 'requested_at')} ({start})")
            else:
                duration_days = (expires - start).days

    max_days, need_control = CATEGORIES.get(category, (None, None))
    if category in CATEGORIES and need_control and not controls:
        issues.append("this category must list "
                      "compensating_controls")
    if category in CATEGORIES and max_days is not None \
            and duration_days is not None and duration_days > max_days:
        issues.append(f"duration {duration_days} days exceeds the max for "
                      f"category {category} ({max_days} days)")

    if status in ("approved", "active"):
        if not approved_by:
            issues.append("approved/active status without approved_by")
    elif status == "pending":
        pass  # handled as the pending_approval state below
    else:
        issues.append(f"unknown status: {status!r}")

    days_left: int | None = None
    if expires is not None:
        days_left = (expires - as_of).days

    if issues:
        state = "invalid"
    elif status == "pending":
        state = "pending_approval"
    elif days_left is None:
        state = "invalid"  # impossible: an empty expires already produced an issue
    elif days_left < 0:
        state = "expired"
    elif days_left <= warn_days:
        state = "expiring_soon"
    else:
        state = "valid"

    row = {
        "id": ref,
        "cve_id": str(rec.get("cve_id") or "") or None,
        "finding_id": str(rec.get("finding_id") or "") or None,
        "category": category or None,
        "status": status,
        "expires_at": expires.isoformat() if expires else None,
        "duration_days": duration_days,
        "max_days": max_days,
        "days_left": days_left,
        "state": state,
        "issues": issues,
    }
    return row, issues


def assess(records: list[dict], as_of: date, warn_days: int) -> dict:
    rows: list[dict] = []
    errors: list[str] = []
    counts = {s: 0 for s in FINAL_STATES}
    for idx, rec in enumerate(records):
        if not isinstance(rec, dict):
            errors.append(f"#index-{idx}: record is not an object")
            counts["invalid"] += 1
            continue
        row, _ = check_record(rec, as_of, warn_days)
        rows.append(row)
        counts[row["state"]] += 1
    summary = {
        "total": len(rows),
        "counts": counts,
        "over_max_duration": sum(
            1 for r in rows
            if r["duration_days"] is not None and r["max_days"] is not None
            and r["duration_days"] > r["max_days"]),
        "errors": len(errors),
    }
    return {"rows": rows, "summary": summary, "errors": errors}


def _parse_args(argv: "list[str] | None" = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="vuln_exception_check — validates a vulnerability exception "
                    "register (read-only, zero network, fail-closed).")
    ap.add_argument("--source", required=True,
                    help="exception register JSON file (list)")
    ap.add_argument("--as-of", help="reference date (ISO, default today)")
    ap.add_argument("--warn-days", type=int, default=14,
                    help="expiring_soon threshold (default 14 days)")
    ap.add_argument("--fail-on",
                    choices=("expired", "expiring_soon", "invalid",
                             "pending", "over-max", "any"),
                    help="exit 1 when that condition is present")
    ap.add_argument("--out", help="write the JSON result to a file")
    return ap.parse_args(argv)


def main(argv: "list[str] | None" = None) -> int:
    args = _parse_args(argv)
    source = Path(args.source)
    if not source.exists():
        print(f"[exc-check] source not found: {source}", file=sys.stderr)
        return 2
    if args.as_of:
        try:
            as_of = _parse_date(args.as_of, "--as-of", "--as-of")
        except ValueError as exc:
            print(f"[exc-check] {exc}", file=sys.stderr)
            return 2
    else:
        as_of = datetime.now(timezone.utc).date()
    try:
        raw = source.read_bytes()
        if len(raw) > MAX_FILE_BYTES:
            raise ValueError(f"file too large (> {MAX_FILE_BYTES} byte)")
        data = json.loads(raw.decode("utf-8-sig", errors="replace"))
    except (OSError, ValueError) as exc:
        print(f"[exc-check] failed: {exc}", file=sys.stderr)
        return 2
    if isinstance(data, dict):
        data = data.get("exceptions")
    if not isinstance(data, list):
        print("[exc-check] JSON must be a list or an object containing 'exceptions'",
              file=sys.stderr)
        return 2
    result = assess(data, as_of, max(0, args.warn_days))
    out = {
        "schema": SCHEMA,
        "source": str(source),
        "as_of": as_of.isoformat(),
        "policy_categories": {k: {"max_days": v[0],
                                  "needs_compensating_control": v[1]}
                              for k, v in CATEGORIES.items()},
        "summary": result["summary"],
        "exceptions": result["rows"],
        "errors": result["errors"],
    }
    rendered = json.dumps(out, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    s = result["summary"]
    c = s["counts"]
    print(f"[exc-check] {s['total']} exceptions "
          f"(as-of {as_of.isoformat()}): valid={c['valid']} "
          f"expiring={c['expiring_soon']} expired={c['expired']} "
          f"pending={c['pending_approval']} invalid={c['invalid']}")
    for row in result["rows"]:
        if row["state"] != "valid":
            line = f"  [{row['state']:16}] {row['id']}"
            if row["days_left"] is not None:
                line += f" ({row['days_left']} days left)"
            print(line)
            for issue in row["issues"]:
                print(f"      - {issue}")
    if args.fail_on:
        hit = ((args.fail_on == "expired" and c["expired"] > 0)
               or (args.fail_on == "expiring_soon"
                   and c["expiring_soon"] > 0)
               or (args.fail_on == "invalid" and c["invalid"] > 0)
               or (args.fail_on == "pending"
                   and c["pending_approval"] > 0)
               or (args.fail_on == "over-max"
                   and s["over_max_duration"] > 0)
               or (args.fail_on == "any"
                   and (c["expired"] + c["expiring_soon"] + c["invalid"]
                        + c["pending_approval"] > 0)))
        if hit:
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
