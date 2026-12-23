r"""[AUDIT: read-only] asset_criticality_score — a multi-factor asset criticality
scoring model (6 factors 1-5 -> weighted score -> tier 1-5 ->
vulnerability remediation SLA modifier) + an optional join to a vuln list.

Neighbouring tool scopes written out explicitly:
  - vuln_sla_aging : finding aging/status + escalation + KPIs with a flat
    per-severity SLA policy (a single internet-facing + KEV modifier);
    this tool SUPPLIES the missing side there — multi-factor asset
    criticality as an SLA modifier (without changing the aging scope);
  - risk_matrix_80030 : a qualitative likelihood x impact risk matrix
    for an organisational risk register (not asset weighting);
  - cspm_finding_ingest : CSPM finding normalisation -> findings.json.

Input -> mechanism -> output:
  - Input   : --assets FILE (a JSON list / {"assets": [...]} object /
              CSV with an asset_id column + optional factor columns) and
              an optional --vulns FILE (JSON list / {"findings": [...]} /
              CSV with asset_id + severity columns); an optional --weights FILE JSON
              to override weights; --out.
  - Mechanism: factor validation (1-5; missing = default 3 FLAGGED),
              score = round(sum(factor x weight), 2), tier from the
              threshold table, SLA modifier per tier, adjusted SLA =
              ceil(base x (1 + modifier)), minimum 1 day.
  - Output  : JSON {schema, weights_used, tier_table, assets, vulns,
              findings (data quality), summary}.

The base SLA policy follows vuln_sla_aging (critical 14, high 30,
medium 60, low 90 days; info = no SLA). CEIL rounding (deadlines
are not shortened by rounding) — consistent with the facing factor in
vuln_sla_aging.

Fail-closed:
  - missing file / invalid JSON-CSV / invalid --weights (not
    6 factors, negative, sum != 1.0)      -> exit 2;
  - factors outside 1-5 / not numbers / empty asset_id / unknown
    severity / duplicate asset_id -> recorded in findings + THAT
    row is never silently counted (assets: error state and
    excluded from scoring; vulns: not joined);
  - vulns referencing assets missing from --assets -> NOT silently
    treated as Standard: counted at baseline tier 3 + an explicit
    vuln-asset-unmapped (medium).

Usage:
  python tools/asset_criticality_score.py --assets assets.json --out score.json
  python tools/asset_criticality_score.py --assets assets.csv \
      --vulns vulns.csv --weights weights.json
Exit: 0 done; 2 input error.
"""
from __future__ import annotations

import argparse
import csv
import json
import math
import sys
from pathlib import Path

SCHEMA = "secai.asset-criticality-score/1"
MAX_FILE_BYTES = 8 * 1024 * 1024

# Source model: weights of 6 factors (sum = 1.0), score 1-5 per factor.
FACTORS: dict[str, float] = {
    "business_function": 0.25,
    "data_sensitivity": 0.25,
    "regulatory_scope": 0.15,
    "network_exposure": 0.15,
    "recoverability": 0.10,
    "user_population": 0.10,
}
DEFAULT_FACTOR = 3  # a missing factor = the middle (1-5), always FLAGGED
FACTOR_MIN, FACTOR_MAX = 1.0, 5.0

# (score threshold, tier, label, SLA modifier) — from the source model.
TIERS: tuple[tuple[float, int, str, float], ...] = (
    (4.5, 1, "Crown Jewels", -0.50),
    (3.5, 2, "High Value", -0.25),
    (2.5, 3, "Standard", 0.00),
    (1.5, 4, "Low Impact", 0.25),
    (1.0, 5, "Minimal", 0.50),
)
BASELINE_TIER = (2.5, 3, "Standard", 0.00)

# Base SLA = the vuln_sla_aging policy (cross-tool consistency).
BASE_SLA_DAYS = {"critical": 14, "high": 30, "medium": 60, "low": 90}
SEVERITIES = tuple(BASE_SLA_DAYS) + ("info",)
NO_SLA = "info"

TIER_TABLE = [
    {"min_score": t[0], "tier": t[1], "label": t[2], "sla_modifier": t[3]}
    for t in TIERS
]


class InputError(ValueError):
    """Unusable input -> exit 2."""


def load_records(path: Path, list_key: str) -> list[dict]:
    """Read JSON (a list / an object containing list_key) or CSV -> list of records."""
    raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise InputError(f"{path}: file too large (> {MAX_FILE_BYTES} byte)")
    text = raw.decode("utf-8-sig", errors="replace")
    if path.suffix.lower() == ".csv":
        reader = csv.DictReader(text.splitlines())
        if not reader.fieldnames:
            raise InputError(f"{path}: CSV without a header")
        return [dict(row) for row in reader]
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise InputError(f"{path}: invalid JSON: {exc}") from exc
    if isinstance(data, dict):
        data = data.get(list_key)
    if not isinstance(data, list):
        raise InputError(f"{path}: JSON must be a list or an object containing "
                         f"'{list_key}'")
    return data


def _to_factor(value: object) -> float | None:
    """Convert a factor value -> float 1-5; None = not usable."""
    if value is None:
        return None
    if isinstance(value, bool):
        return None
    try:
        num = float(str(value).strip())
    except (TypeError, ValueError):
        return None
    if not (FACTOR_MIN <= num <= FACTOR_MAX):
        return None
    return num


def tier_for(score: float) -> tuple[float, int, str, float]:
    """Tier for a score (the first threshold exceeded)."""
    for row in TIERS:
        if score >= row[0]:
            return row
    return TIERS[-1]


def score_asset(asset_id: str, factors: dict[str, object],
                weights: dict[str, float]) -> dict:
    """Score one asset -> score, tier, modifier; missing factors = FLAGGED.

    Invalid factors are NOT silenced: raises ValueError for the
    caller to record an error state.
    """
    used: dict[str, float] = {}
    defaulted: list[str] = []
    for name in FACTORS:
        raw = factors.get(name)
        if raw is None or (isinstance(raw, str) and not raw.strip()):
            used[name] = DEFAULT_FACTOR
            defaulted.append(name)
            continue
        val = _to_factor(raw)
        if val is None:
            raise ValueError(f"invalid factor {name}: {raw!r}")
        used[name] = val
    total = round(sum(used[f] * weights[f] for f in FACTORS), 2)
    _, tier, label, modifier = tier_for(total)
    return {"asset_id": asset_id, "factors": used, "defaulted": defaulted,
            "score": total, "tier": tier, "label": label,
            "sla_modifier": modifier}


def load_weights(path: Path) -> dict[str, float]:
    """Read a weight override (a JSON object only); strict: 6 factors, >=0,
    sum = 1.0."""
    raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise InputError(f"{path}: file too large (> {MAX_FILE_BYTES} byte)")
    try:
        obj = json.loads(raw.decode("utf-8-sig", errors="replace"))
    except json.JSONDecodeError as exc:
        raise InputError(f"{path}: invalid JSON: {exc}") from exc
    if not isinstance(obj, dict):
        raise InputError(f"{path}: weights must be an object of factor -> number")
    if set(obj) != set(FACTORS):
        raise InputError(f"{path}: weights must contain exactly the factors "
                         f"{sorted(FACTORS)}; got {sorted(obj)}")
    weights: dict[str, float] = {}
    for key, val in obj.items():
        try:
            num = float(val)
        except (TypeError, ValueError):
            raise InputError(f"{path}: weight {key} is not a number: {val!r}")
        if num < 0:
            raise InputError(f"{path}: weight {key} is negative: {num}")
        weights[key] = num
    total = sum(weights.values())
    if abs(total - 1.0) > 1e-9:
        raise InputError(f"{path}: weight sum {total} != 1.0")
    return weights


def assess(assets: list[dict], vulns: list[dict],
           weights: dict[str, float]) -> dict:
    """Score all assets + join vulns -> a JSON report (deterministic)."""
    findings: list[dict] = []
    scored: dict[str, dict] = {}
    excluded = 0
    seen: set[str] = set()

    for idx, rec in enumerate(assets):
        ref = str(rec.get("asset_id", "") or "").strip()
        if not ref:
            excluded += 1
            findings.append({
                "check": "asset-no-id", "severity": "medium",
                "asset_id": None,
                "message": f"asset row #{idx} without an asset_id — skipped"})
            continue
        if ref in seen:
            excluded += 1
            findings.append({
                "check": "asset-duplicate", "severity": "medium",
                "asset_id": ref,
                "message": f"duplicate asset_id {ref!r} (row #{idx}) — "
                           f"later rows ignored"})
            continue
        seen.add(ref)
        try:
            row = score_asset(ref, rec, weights)
        except ValueError as exc:
            excluded += 1
            findings.append({
                "check": "asset-factor-invalid", "severity": "medium",
                "asset_id": ref, "message": f"{exc} — asset not scored"})
            continue
        if row["defaulted"]:
            findings.append({
                "check": "asset-factor-defaulted", "severity": "low",
                "asset_id": ref,
                "message": "missing factors given the default "
                           f"{DEFAULT_FACTOR}: "
                           f"{','.join(row['defaulted'])}"})
        scored[ref] = row

    # A note on uninformative tiering: most assets are "critical".
    tiers = [r["tier"] for r in scored.values()]
    if len(tiers) >= 4:
        top = sum(1 for t in tiers if t <= 2)
        if top / len(tiers) >= 0.8:
            findings.append({
                "check": "tiering-saturation", "severity": "low",
                "asset_id": None,
                "message": f"{top}/{len(tiers)} assets fall into tiers 1-2 — "
                           "tiering is uninformative (everything 'critical' = "
                           "no prioritisation)"})

    joined: list[dict] = []
    mapped = unmapped = 0
    for idx, rec in enumerate(vulns):
        ref = str(rec.get("asset_id", "") or "").strip()
        severity = str(rec.get("severity", "") or "").strip().lower()
        if severity not in SEVERITIES:
            findings.append({
                "check": "vuln-severity-unknown", "severity": "medium",
                "asset_id": ref or None,
                "message": f"vuln #{idx}: unknown severity: "
                           f"{rec.get('severity')!r} — not joined"})
            continue
        if not ref or ref not in scored:
            unmapped += 1
            findings.append({
                "check": "vuln-asset-unmapped", "severity": "medium",
                "asset_id": ref or None,
                "message": f"vuln #{idx} references asset "
                           f"{ref!r} which is not in --assets — "
                           f"baseline tier {BASELINE_TIER[1]} "
                           "(no modifier) + an explicit FLAG"})
            row = {"tier": BASELINE_TIER[1], "label": BASELINE_TIER[2],
                   "sla_modifier": BASELINE_TIER[3]}
        else:
            mapped += 1
            row = scored[ref]
        base = BASE_SLA_DAYS.get(severity)
        if base is None:
            adjusted = None  # info = no SLA
        else:
            adjusted = max(1, math.ceil(base * (1 + row["sla_modifier"])))
        joined.append({
            "asset_id": ref or None, "severity": severity,
            "base_sla_days": base, "tier": row["tier"],
            "label": row["label"], "sla_modifier": row["sla_modifier"],
            "adjusted_sla_days": adjusted})

    tier_counts = {str(t[1]): sum(1 for r in scored.values()
                                  if r["tier"] == t[1]) for t in TIERS}
    return {
        "schema": SCHEMA,
        "weights_used": dict(weights),
        "tier_table": TIER_TABLE,
        "assets": sorted(scored.values(), key=lambda r: r["asset_id"]),
        "vulns": joined,
        "findings": findings,
        "summary": {
            "assets_total": len(assets),
            "assets_scored": len(scored),
            "assets_excluded": excluded,
            "tier_counts": tier_counts,
            "vulns_total": len(vulns),
            "vulns_mapped": mapped,
            "vulns_unmapped": unmapped,
        },
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="Multi-factor asset criticality score -> tier 1-5 -> "
                    "vuln SLA modifier (read-only, zero network).")
    ap.add_argument("--assets", required=True,
                    help="asset JSON/CSV (asset_id column + optional factors)")
    ap.add_argument("--vulns",
                    help="optional vuln JSON/CSV (asset_id + severity) — "
                         "joined for the adjusted SLA")
    ap.add_argument("--weights", help="6-factor weight override JSON "
                                      "(must sum to 1.0)")
    ap.add_argument("--out", help="write the JSON result to this file")
    args = ap.parse_args(argv)

    try:
        weights = dict(FACTORS)
        if args.weights:
            weights = load_weights(Path(args.weights))
        assets = load_records(Path(args.assets), "assets")
        vulns = load_records(Path(args.vulns), "findings") \
            if args.vulns else []
    except (InputError, OSError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    out = assess(assets, vulns, weights)
    text = json.dumps(out, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
    else:
        print(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
