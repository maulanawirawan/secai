r"""[SAFETY: read-only] ioc_lifecycle_score — lifecycle & disposition score of
IOC indicators from a stored list (exponential decay + hit/FP
quality). ZERO network, read-only, pure stdlib.

Mechanism (deterministic, all times in UTC):
  1. Indicator age = --now - last_seen (fallback created); RFC3339 with an
     offset is honoured, naive = treated as UTC (recorded); a future
     last_seen = entry flagged data-error, NOT silently scored.
  2. Decay: conf_decayed = conf * 0.5 ** (age_days / half_life).
     Half-life per family (skill concept): ip 30 days, domain/url 90,
     mutex 60, email 180, hash (md5/sha1/sha256) 365. Unknown types =
     flagged type-unknown (counted explicitly, no silent score).
  3. FP rate = fp_count / (hit_count + fp_count) when either exists;
     > 0.5 = retirement candidate (poor indicator quality).
  4. State: RETIRE-CANDIDATE when conf_decayed < --expire-threshold
     (default 10) OR fp_rate > 0.5; UNDER-REVIEW when < --review-
     threshold (default 30); otherwise MONITORING.
  5. Recommended disposition (CONTEXT for analysts, not an automatic
     decision — enrichment spirit): >=60 active-watchlist, 30-59
     monitor, <30 contextual-only.
  6. Combined factor = conf_decayed * (1 - fp_rate) when there are hits/FPs.

Verdict: arithmetic over stored data -> status confirmed, evidence_
kind "arithmetic", verdict L3, poc = the decay formula with real numbers.
Severity low/info (intel hygiene, not a vulnerability).

Fail-closed: missing file / not a list / 0 valid indicators -> exit 2;
broken entries are counted as malformed in meta, not silently.

Usage:
  python tools/ioc_lifecycle_score.py --indicators ioc.json --out f.json
  python tools/ioc_lifecycle_score.py --indicators ioc.json --now \
      2026-11-08T00:00:00Z --expire-threshold 15 --out f.json
Exit: 0 no retirement candidates, 1 retirement/FP-heavy candidates present,
2 input error.
"""
from __future__ import annotations

import argparse
import json
import math
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "core"))
from findings import make_finding, write_findings  # noqa: E402

SCHEMA = "secai.ioc-lifecycle-score/1"

# type -> (family, half-life in days)
FAMILIES: dict[str, tuple[str, int]] = {
    "ip": ("ip", 30),
    "ipv4": ("ip", 30),
    "ipv6": ("ip", 30),
    "domain": ("domain", 90),
    "hostname": ("domain", 90),
    "url": ("url", 90),
    "mutex": ("mutex", 60),
    "email": ("email", 180),
    "file-md5": ("hash", 365),
    "md5": ("hash", 365),
    "file-sha1": ("hash", 365),
    "sha1": ("hash", 365),
    "file-sha256": ("hash", 365),
    "sha256": ("hash", 365),
}

FP_RETIRE_RATE = 0.5


def parse_ts(raw: str) -> datetime:
    """RFC3339; naive = UTC (used explicitly). Raises ValueError."""
    s = raw.strip()
    if s.endswith("Z") or s.endswith("z"):
        s = s[:-1] + "+00:00"
    dt = datetime.fromisoformat(s)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def score_indicator(entry: dict, now: datetime, review_th: float,
                    expire_th: float) -> tuple[dict | None, dict | None]:
    """Score one indicator. Returns (result, flag) — flag for broken entries."""
    value = entry.get("value")
    itype = str(entry.get("type", "")).lower()
    if not value or not itype:
        return None, {"value": value, "reason": "no value/type"}
    fam = FAMILIES.get(itype)
    if fam is None:
        return None, {"value": value, "reason": f"type-unknown: {itype}"}
    family, half_life = fam
    conf = entry.get("confidence")
    if not isinstance(conf, (int, float)) or not 0 <= conf <= 100:
        return None, {"value": value, "reason": "confidence is not 0-100"}
    try:
        ts_raw = entry.get("last_seen") or entry.get("created")
        ts = parse_ts(str(ts_raw))
    except (TypeError, ValueError) as exc:
        return None, {"value": value, "reason": f"corrupt timestamp: {exc}"}
    age_days = (now - ts).total_seconds() / 86400.0
    if age_days < 0:
        return None, {"value": value, "reason": "last_seen/created in the "
                                               "future (data-error)"}

    conf_decayed = conf * math.pow(0.5, age_days / half_life)
    hit = entry.get("hit_count")
    fp = entry.get("false_positive_count")
    fp_rate = None
    factor = conf_decayed
    if isinstance(hit, (int, float)) or isinstance(fp, (int, float)):
        h = float(hit or 0)
        f = float(fp or 0)
        if h + f > 0:
            fp_rate = f / (h + f)
            factor = conf_decayed * (1.0 - fp_rate)

    if (fp_rate is not None and fp_rate > FP_RETIRE_RATE) or \
            conf_decayed < expire_th:
        state = "RETIRE-CANDIDATE"
    elif conf_decayed < review_th:
        state = "UNDER-REVIEW"
    else:
        state = "MONITORING"
    if factor >= 60:
        disp = "active-watchlist"
    elif factor >= 30:
        disp = "monitor"
    else:
        disp = "contextual-only"

    result = {
        "type": itype,
        "family": family,
        "half_life_days": half_life,
        "value": value,
        "age_days": round(age_days, 2),
        "confidence_initial": conf,
        "confidence_decayed": round(conf_decayed, 2),
        "fp_rate": round(fp_rate, 3) if fp_rate is not None else None,
        "combined_factor": round(factor, 2),
        "state": state,
        "disposition": disp,
    }
    flag = None
    if state == "RETIRE-CANDIDATE":
        flag = "retire"
    return result, flag


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="[SAFETY: read-only] ioc_lifecycle_score — decay "
                    "confidence + IOC disposition from a stored list "
                    "(ZERO network)")
    ap.add_argument("--indicators", required=True,
                    help="JSON list of indicators (type/value/confidence/"
                         "last_seen|created/hit_count/false_positive_count)")
    ap.add_argument("--out", default="ioc_lifecycle_findings.json")
    ap.add_argument("--now", default=None,
                    help="RFC3339 — override 'now' for deterministic "
                         "reproduction (default: current UTC)")
    ap.add_argument("--review-threshold", type=float, default=30.0)
    ap.add_argument("--expire-threshold", type=float, default=10.0)
    args = ap.parse_args(argv)

    p = Path(args.indicators)
    if not p.is_file():
        print(f"[ioc_lifecycle_score] file not found: {p} (fail-closed)",
              file=sys.stderr)
        return 2
    try:
        entries = json.loads(p.read_text(encoding="utf-8-sig"))
    except json.JSONDecodeError as exc:
        print(f"[ioc_lifecycle_score] corrupt JSON: {exc} (fail-closed)",
              file=sys.stderr)
        return 2
    if not isinstance(entries, list) or not entries:
        print("[ioc_lifecycle_score] input is not a non-empty list (fail-closed)",
              file=sys.stderr)
        return 2
    if args.expire_threshold >= args.review_threshold:
        print("[ioc_lifecycle_score] expire-threshold >= review-threshold "
              "(unreasonable, fail-closed)", file=sys.stderr)
        return 2

    if args.now:
        try:
            now = parse_ts(args.now)
        except ValueError as exc:
            print(f"[ioc_lifecycle_score] invalid --now: {exc} (fail-closed)",
                  file=sys.stderr)
            return 2
    else:
        now = datetime.now(timezone.utc)

    results: list[dict] = []
    flags: list[dict] = []
    for e in entries:
        if not isinstance(e, dict):
            flags.append({"value": None, "reason": "entry is not an object"})
            continue
        res, flag = score_indicator(e, now, args.review_threshold,
                                    args.expire_threshold)
        if res is None:
            flags.append(flag)
        else:
            results.append(res)
            if flag == "retire":
                flags.append({"value": res["value"], "reason": "retire"})

    if not results:
        print(f"[ioc_lifecycle_score] 0 valid indicators out of "
              f"{len(entries)} entries ({len(flags)} flags) — no "
              "conclusion (fail-closed)", file=sys.stderr)
        return 2

    findings: list[dict] = []
    for r in results:
        if r["state"] != "RETIRE-CANDIDATE":
            continue
        fp_txt = (f", fp_rate={r['fp_rate']}" if r["fp_rate"] is not None
                  else "")
        findings.append(make_finding(
            tool="ioc-lifecycle-score",
            title=f"RETIRE-CANDIDATE {r['type']} {r['value'][:48]} "
                  f"(conf {r['confidence_initial']} -> "
                  f"{r['confidence_decayed']})",
            severity="low",
            description=(
                f"Indicator {r['type']} ({r['family']}, half-life "
                f"{r['half_life_days']} days) aged {r['age_days']} days: "
                f"confidence {r['confidence_initial']} decayed to "
                f"{r['confidence_decayed']}{fp_txt} — below the "
                "expire/review threshold or FP-heavy; adversary infrastructure "
                "rotates, stale indicators = analyst noise"),
            recommendation=(
                "Review, then retire/archive the indicator; do not delete it "
                "silently (the lifecycle trail is stored in this result)"),
            param=r["value"],
            poc=f"conf_decayed = {r['confidence_initial']} * 0.5^("
                f"{r['age_days']}/{r['half_life_days']}) = "
                f"{r['confidence_decayed']}",
            evidence_kind="arithmetic",
            finding_class="observation",
            confidence=1.0,
            status="confirmed",
            verdict=2,
            extra={**r, "schema": SCHEMA},
        ))

    states: dict[str, int] = {}
    for r in results:
        states[r["state"]] = states.get(r["state"], 0) + 1
    meta = {
        "schema": SCHEMA,
        "indicators": len(entries),
        "scored": len(results),
        "flags": flags,
        "states": states,
        "now": now.isoformat(),
        "review_threshold": args.review_threshold,
        "expire_threshold": args.expire_threshold,
        "half_lives": {t: hl for t, (_, hl) in sorted(
            {k: v for k, v in FAMILIES.items()}.items())},
        "note": "disposition = CONTEXT for analysts, not an automatic block "
                "decision (enrichment spirit); live VT/Shodan/"
                "AbuseIPDB lookups = network ops outside this tool (cf. intel_sync)",
    }
    write_findings(args.out, findings, meta)
    retire = states.get("RETIRE-CANDIDATE", 0)
    if retire or any(fl.get("reason") == "retire" for fl in flags):
        print(f"[ioc_lifecycle_score] {retire} retirement candidates out of "
              f"{len(results)} indicators -> {args.out}")
        return 1
    print(f"[ioc_lifecycle_score] {len(results)} indicators, no retirement "
          f"candidates -> {args.out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
