"""[TRIAGE: score] ssvc_triage — vulnerability prioritisation via SSVC
(Stakeholder- Specific Vulnerability Categorization): the official SSVC v2.0
deployer decision table + human impact sub-table, CISA Guide outcome
vocabulary — OFFLINE, zero network, fail-closed.

Why secai needs it: the vulnerability triage family already has cvss_score
(technical CVSS v3.1 score), owasp_risk_rating (web business context),
risk_matrix_80030 (NIST 5x5 register), brocards_triage (report quality
gate), vuln_sla_aging (aging + static severity SLA) — none of them
raises priority from EXPLOITATION STATUS (KEV/PoC/EPSS), system
exposure, automatability and human impact together = SSVC.

Fail-closed:
  - source/kev/epss JSON missing/broken/wrongly structured -> exit 2;
  - decision points outside the vocabulary, automatable not bool/yes/no ->
    entry goes to errors, never assessed;
  - a CVSS vector that IS present but malformed (unknown metric) -> error
    (typo protection), even when automatable is explicit;
  - EPSS not a number 0-1 -> row skipped (counted), a globally broken
    file still exits 2;
  - --fail-on act|attend|track*|track|any -> exit 1.

Usage:
  python tools/ssvc_triage.py --source vulns.json --kev-json kev.json
  python tools/ssvc_triage.py --source v.json --kev-json kev.json \
      --default-exposure open --default-safety marginal \
      --default-mission mef-failure --default-automatable yes \
      --out ssvc.json --fail-on attend
Exit: 0 done; 1 a decision >= --fail-on exists; 2 input error.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.ssvc-triage/1"
MAX_FILE_BYTES = 8 * 1024 * 1024

EXPLOITATION = ("none", "poc", "active")
EXPOSURE = ("small", "controlled", "open")
AUTOMATABLE = ("no", "yes")
SAFETY = ("negligible", "marginal", "critical", "catastrophic")
MISSION = ("degraded", "mef-support-crippled", "mef-failure",
           "mission-failure")
HUMAN = ("low", "medium", "high", "very high")

# official table outcome vocabulary (SSVC v2.0 deployer) -> CISA Guide name
OUTCOME_CISA = {
    "immediate": "act",
    "out-of-cycle": "attend",
    "scheduled": "track*",
    "defer": "track",
}
CISA_ORDER = ("track", "track*", "attend", "act")
CISA_LABEL = {
    "track": "Track — monitor, patch in the normal cycle",
    "track*": "Track* — monitor closely, prioritise the next window",
    "attend": "Attend — escalate, speed up remediation",
    "act": "Act — apply mitigation immediately, executive awareness",
}
# default heuristic SLA, internal reference (not official policy)
CISA_SLA = {"track": "90 days", "track*": "60 days", "attend": "14 days",
            "act": "48 hours"}

# official SSVC v2.0.2 Human Impact sub-table (safety x mission -> human);
# source: CERT/CC SSVC data/csv/ssvc/human_impact_1_0_0.csv (CMU SEI)
HUMAN_TABLE: dict[tuple[str, str], str] = {
    ("negligible", "degraded"): "low",
    ("negligible", "mef-support-crippled"): "low",
    ("negligible", "mef-failure"): "medium",
    ("negligible", "mission-failure"): "very high",
    ("marginal", "degraded"): "low",
    ("marginal", "mef-support-crippled"): "low",
    ("marginal", "mef-failure"): "medium",
    ("marginal", "mission-failure"): "very high",
    ("critical", "degraded"): "medium",
    ("critical", "mef-support-crippled"): "high",
    ("critical", "mef-failure"): "high",
    ("critical", "mission-failure"): "very high",
    ("catastrophic", "degraded"): "very high",
    ("catastrophic", "mef-support-crippled"): "very high",
    ("catastrophic", "mef-failure"): "very high",
    ("catastrophic", "mission-failure"): "very high",
}

# official SSVC v2.0 deployer decision table 'Patch Application Priority'
# (exploitation x system exposure x automatable x human impact ->
# defer|scheduled|out-of-cycle|immediate); source: CERT/CC SSVC
# data/csv/ssvc/deployer_patch_application_priority_1_0_0.csv (CMU SEI);
# key = (exploitation, exposure, automatable, human_impact)
DEPLOYER_TABLE: dict[tuple[str, str, str, str], str] = {}
_TABLE_TEXT = """
none|small|no|low|defer           none|small|no|medium|defer
none|small|no|high|scheduled      none|small|no|very high|scheduled
none|small|yes|low|defer          none|small|yes|medium|scheduled
none|small|yes|high|scheduled     none|small|yes|very high|scheduled
none|controlled|no|low|defer      none|controlled|no|medium|scheduled
none|controlled|no|high|scheduled none|controlled|no|very high|scheduled
none|controlled|yes|low|scheduled none|controlled|yes|medium|scheduled
none|controlled|yes|high|scheduled
none|controlled|yes|very high|scheduled
none|open|no|low|defer            none|open|no|medium|scheduled
none|open|no|high|scheduled       none|open|no|very high|scheduled
none|open|yes|low|scheduled       none|open|yes|medium|scheduled
none|open|yes|high|scheduled      none|open|yes|very high|out-of-cycle
poc|small|no|low|defer            poc|small|no|medium|scheduled
poc|small|no|high|scheduled       poc|small|no|very high|scheduled
poc|small|yes|low|scheduled       poc|small|yes|medium|scheduled
poc|small|yes|high|scheduled      poc|small|yes|very high|scheduled
poc|controlled|no|low|defer       poc|controlled|no|medium|scheduled
poc|controlled|no|high|scheduled  poc|controlled|no|very high|scheduled
poc|controlled|yes|low|scheduled  poc|controlled|yes|medium|scheduled
poc|controlled|yes|high|scheduled poc|controlled|yes|very high|out-of-cycle
poc|open|no|low|scheduled         poc|open|no|medium|scheduled
poc|open|no|high|scheduled        poc|open|no|very high|out-of-cycle
poc|open|yes|low|scheduled        poc|open|yes|medium|scheduled
poc|open|yes|high|out-of-cycle    poc|open|yes|very high|out-of-cycle
active|small|no|low|scheduled     active|small|no|medium|scheduled
active|small|no|high|out-of-cycle active|small|no|very high|out-of-cycle
active|small|yes|low|scheduled    active|small|yes|medium|out-of-cycle
active|small|yes|high|out-of-cycle
active|small|yes|very high|out-of-cycle
active|controlled|no|low|scheduled
active|controlled|no|medium|scheduled
active|controlled|no|high|out-of-cycle
active|controlled|no|very high|out-of-cycle
active|controlled|yes|low|out-of-cycle
active|controlled|yes|medium|out-of-cycle
active|controlled|yes|high|out-of-cycle
active|controlled|yes|very high|out-of-cycle
active|open|no|low|scheduled      active|open|no|medium|out-of-cycle
active|open|no|high|out-of-cycle  active|open|no|very high|immediate
active|open|yes|low|out-of-cycle  active|open|yes|medium|out-of-cycle
active|open|yes|high|immediate    active|open|yes|very high|immediate
"""
_ROW_RE = re.compile(
    r"\b(none|poc|active)\|(small|controlled|open)\|(no|yes)\|"
    r"(low|medium|high|very high)\|"
    r"(defer|scheduled|out-of-cycle|immediate)\b")
for _m in _ROW_RE.finditer(_TABLE_TEXT):
    DEPLOYER_TABLE[(_m[1], _m[2], _m[3], _m[4])] = _m[5]
if len(DEPLOYER_TABLE) != 72:
    raise RuntimeError(
        f"deployer table must have 72 unique rows, got {len(DEPLOYER_TABLE)}")


def human_impact(safety: str, mission: str) -> str:
    """Look up the official human impact sub-table (input already canonical)."""
    return HUMAN_TABLE[(safety, mission)]


def ssvc_outcome(exploitation: str, exposure: str, automatable: str,
                 human: str) -> str:
    """Look up the official deployer table -> defer/scheduled/out-of-cycle/
    immediate (input already canonical)."""
    return DEPLOYER_TABLE[(exploitation, exposure, automatable, human)]


def cisa_decision(outcome: str) -> tuple[str, str, str]:
    """Official SSVC outcome -> (CISA decision, label, default SLA)."""
    dec = OUTCOME_CISA[outcome]
    return dec, CISA_LABEL[dec], CISA_SLA[dec]


def parse_cvss_automatable(vector: str) -> bool:
    """Derive automatable from a CVSS v3.x vector (heuristic of the source
    skill): AV:N + AC:L + UI:N = yes. Malformed vector/unknown
    metric = ValueError (CVSS v4.0 vectors use a different metric
    vocabulary -> rejected, not guessed)."""
    text = (vector or "").strip()
    if not text.startswith("CVSS:"):
        raise ValueError(f"vector does not start with 'CVSS:': {vector!r}")
    metrics: dict[str, str] = {}
    for part in text.split("/")[1:]:
        if ":" not in part:
            raise ValueError(f"invalid vector component: {part!r}")
        key, val = part.split(":", 1)
        if not key or not val or key in metrics:
            raise ValueError(f"invalid vector component: {part!r}")
        metrics[key] = val
    known = {"AV", "AC", "PR", "UI", "S", "C", "I", "A", "E", "RL",
             "RC", "MAV", "MAC", "MPR", "MUI", "MS", "MC", "MI", "MA",
             "CR", "IR", "AR"}
    unknown = set(metrics) - known
    if unknown:
        raise ValueError(f"unknown CVSS metric: {sorted(unknown)}")
    for req in ("AV", "AC", "UI"):
        if req not in metrics:
            raise ValueError(f"vector without metric {req} "
                             f"(AV/AC/UI required for derivation)")
    return (metrics["AV"] == "N" and metrics["AC"] == "L"
            and metrics["UI"] == "N")


def _norm_automatable(value: object) -> str:
    if isinstance(value, bool):
        return "yes" if value else "no"
    text = str(value).strip().lower()
    if text in ("yes", "true"):
        return "yes"
    if text in ("no", "false"):
        return "no"
    raise ValueError(f"invalid automatable (bool/yes/no): {value!r}")


def _resolve_exploitation(entry: dict, kev: "set[str] | None",
                          epss_map: "dict[str, float] | None",
                          threshold: float) -> tuple[str, str]:
    """Exploitation -> (value, source); ValueError when it cannot be
    assessed with evidence."""
    explicit = entry.get("exploitation")
    if explicit is not None:
        val = str(explicit).strip().lower()
        if val not in EXPLOITATION:
            raise ValueError(f"exploitation outside the vocabulary: "
                             f"{explicit!r} ({'|'.join(EXPLOITATION)})")
        return val, "explicit"
    cve = str(entry.get("cve") or "").strip().upper()
    if not cve:
        raise ValueError("exploitation cannot be assessed: no cve "
                         "and no explicit flag")
    if kev is not None and cve in kev:
        return "active", "derived:kev"
    if epss_map is not None and cve in epss_map:
        score = epss_map[cve]
        if score > threshold:
            return "poc", f"derived:epss>{threshold:g}"
        return "none", f"derived:epss<={threshold:g}"
    return "none", "derived:no-evidence"


def resolve_points(entry: dict, defaults: dict,
                   kev: "set[str] | None", epss_map: "dict[str, float] | None",
                   threshold: float) -> dict:
    """Resolve the 5 decision points of one entry -> full dict with the
    source per point. ValueError for wrong input — the caller
    decides error vs continue."""
    ref = str(entry.get("id") or "").strip()
    if not ref:
        raise ValueError("entry without id")

    exploit, exploit_src = _resolve_exploitation(entry, kev, epss_map,
                                                 threshold)

    exposure = entry.get("exposure")
    if exposure is None:
        exposure = defaults.get("exposure")
        exposure_src = "default"
        if exposure is None:
            raise ValueError("exposure required: flag/per-entry "
                             "or --default-exposure")
    else:
        exposure = str(exposure).strip().lower()
        exposure_src = "explicit"
    if exposure not in EXPOSURE:
        raise ValueError(f"exposure outside the vocabulary: {exposure!r} "
                         f"({'|'.join(EXPOSURE)})")

    auto_val = entry.get("automatable")
    if auto_val is None:
        vector = entry.get("cvss_vector")
        if vector is not None:
            auto_val = ("yes" if parse_cvss_automatable(str(vector))
                        else "no")
            auto_src = "derived:cvss"
        else:
            auto_val = defaults.get("automatable")
            auto_src = "default"
            if auto_val is None:
                raise ValueError("automatable required: flag/per-entry, "
                                 "cvss_vector for derivation, or "
                                 "--default-automatable")
    else:
        auto_val = _norm_automatable(auto_val)
        auto_src = "explicit"

    safety = entry.get("safety")
    if safety is None:
        safety = defaults.get("safety")
        safety_src = "default"
        if safety is None:
            raise ValueError("safety required: flag/per-entry "
                             "or --default-safety")
    else:
        safety = str(safety).strip().lower()
        safety_src = "explicit"
    if safety not in SAFETY:
        raise ValueError(f"safety outside the vocabulary: {safety!r} "
                         f"({'|'.join(SAFETY)})")

    mission = entry.get("mission")
    if mission is None:
        mission = defaults.get("mission")
        mission_src = "default"
        if mission is None:
            raise ValueError("mission required: flag/per-entry "
                             "or --default-mission")
    else:
        mission = str(mission).strip().lower()
        mission_src = "explicit"
    if mission not in MISSION:
        raise ValueError(f"mission outside the vocabulary: {mission!r} "
                         f"({'|'.join(MISSION)})")

    human = human_impact(safety, mission)
    outcome = ssvc_outcome(exploit, exposure, auto_val, human)
    dec, label, sla = cisa_decision(outcome)
    row = {
        "id": ref,
        "decision": dec,
        "decision_label": label,
        "ssvc_outcome": outcome,
        "sla_default": sla,
        "human_impact": human,
        "decision_points": {
            "exploitation": {"value": exploit, "source": exploit_src},
            "system_exposure": {"value": exposure, "source": exposure_src},
            "automatable": {"value": auto_val, "source": auto_src},
            "safety_impact": {"value": safety, "source": safety_src},
            "mission_impact": {"value": mission, "source": mission_src},
        },
        "formula": "human_impact=table(safety x mission); "
                   "outcome=SSVC v2.0 deployer table(exploitation x "
                   "exposure x automatable x human); name=CISA "
                   "Guide map; SLA=default heuristic, internal reference",
    }
    if entry.get("cve"):
        row["cve"] = str(entry["cve"]).strip().upper()
    if entry.get("cvss_vector") is not None:
        row["cvss_vector"] = str(entry["cvss_vector"])
    if entry.get("epss") is not None:
        row["epss"] = entry["epss"]
    if entry.get("title") is not None:
        row["title"] = str(entry["title"])
    return row


def assess(entries: list, kev: "set[str] | None",
           epss_map: "dict[str, float] | None", threshold: float,
           defaults: dict) -> dict:
    """Assess all entries; defective entries go to errors (fail-closed per
    entry), the rest are assessed and sorted by severity."""
    ranked: list[dict] = []
    errors: list[str] = []
    for idx, rec in enumerate(entries):
        if not isinstance(rec, dict):
            errors.append(f"#index-{idx}: record is not an object")
            continue
        try:
            ranked.append(resolve_points(rec, defaults, kev, epss_map,
                                         threshold))
        except ValueError as exc:
            ref = str(rec.get("id") or f"#index-{idx}")
            errors.append(f"{ref}: {exc}")
    order = {name: i for i, name in enumerate(CISA_ORDER)}
    ranked.sort(key=lambda r: (-order[r["decision"]], r["id"]))
    by_decision = {name: 0 for name in CISA_ORDER}
    sources: dict[str, int] = {}
    for r in ranked:
        by_decision[r["decision"]] += 1
        for dp in r["decision_points"].values():
            sources[dp["source"]] = sources.get(dp["source"], 0) + 1
    summary = {
        "total": len(ranked),
        "by_decision": by_decision,
        "decision_point_sources": dict(sorted(sources.items())),
        "errors": len(errors),
    }
    return {"ranked": ranked, "summary": summary, "errors": errors}


def _read_json(path: Path, what: str) -> object:
    if not path.exists():
        raise ValueError(f"{what} does not exist: {path}")
    raw = path.read_bytes()
    if len(raw) > MAX_FILE_BYTES:
        raise ValueError(f"{what} too large (> {MAX_FILE_BYTES} b)")
    try:
        return json.loads(raw.decode("utf-8-sig", errors="replace"))
    except ValueError as exc:
        raise ValueError(f"{what} corrupt JSON: {exc}") from exc


def load_kev_set(path: Path) -> set[str]:
    """Offline CISA KEV catalogue (known_exploited_vulnerabilities.json)
    -> set of CVE ids. Wrong structure = ValueError (fail-closed)."""
    data = _read_json(path, "kev-json")
    if not isinstance(data, dict) or not isinstance(
            data.get("vulnerabilities"), list):
        raise ValueError("kev-json is not a CISA KEV catalogue "
                         "(no vulnerabilities[])")
    cves: set[str] = set()
    for item in data["vulnerabilities"]:
        if isinstance(item, dict):
            cve = str(item.get("cveID") or "").strip().upper()
            if cve:
                cves.add(cve)
    if not cves:
        raise ValueError("kev-json contains no cveID")
    return cves


def load_epss_map(path: Path) -> dict[str, float]:
    """Offline FIRST EPSS export ({"data":[{"cve","epss"},...]}) ->
    {cve: float}. Defective rows skipped (counted); wrong structure =
    ValueError."""
    data = _read_json(path, "epss-json")
    if not isinstance(data, dict) or not isinstance(data.get("data"),
                                                   list):
        raise ValueError("epss-json is not a FIRST EPSS export "
                         "(no data[])")
    scores: dict[str, float] = {}
    skipped = 0
    for item in data["data"]:
        if not isinstance(item, dict):
            skipped += 1
            continue
        cve = str(item.get("cve") or "").strip().upper()
        raw = item.get("epss")
        try:
            val = float(raw)
        except (TypeError, ValueError):
            skipped += 1
            continue
        if not cve or not 0.0 <= val <= 1.0:
            skipped += 1
            continue
        scores[cve] = val
    if not scores:
        raise ValueError("epss-json contains no valid EPSS score")
    return scores


def _parse_args(argv: "list[str] | None" = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        description="ssvc_triage — SSVC v2.0 vulnerability prioritisation "
                    "(official CERT/CC deployer table + CISA Guide "
                    "vocabulary; read-only, zero network, fail-closed).")
    ap.add_argument("--source", required=True,
                    help="JSON file of vulnerability entries (list)")
    ap.add_argument("--kev-json",
                    help="offline CISA KEV catalogue "
                         "(known_exploited_vulnerabilities.json)")
    ap.add_argument("--epss-json",
                    help="offline FIRST EPSS export "
                         "({\"data\":[{\"cve\",\"epss\"}]})")
    ap.add_argument("--epss-poc-threshold", type=float, default=0.5,
                    help="EPSS -> poc threshold (default 0.5, heuristic "
                         "internal reference; uses epss > threshold)")
    ap.add_argument("--default-exposure", choices=EXPOSURE,
                    help="default exposure for entries without a value "
                         "(recorded as 'default')")
    ap.add_argument("--default-safety", choices=SAFETY,
                    help="safety impact default")
    ap.add_argument("--default-mission", choices=MISSION,
                    help="mission impact default")
    ap.add_argument("--default-automatable", choices=AUTOMATABLE,
                    help="default automatable for entries without a value/"
                         "cvss_vector")
    ap.add_argument("--fail-on",
                    choices=("act", "attend", "track*", "track", "any"),
                    help="exit 1 when there is a decision that severe "
                         "(any = act|attend)")
    ap.add_argument("--out", help="write the JSON result to a file")
    return ap.parse_args(argv)


def main(argv: "list[str] | None" = None) -> int:
    args = _parse_args(argv)
    for name in ("exposure", "safety", "mission", "automatable"):
        if getattr(args, f"default_{name}") is None:
            print(f"[ssvc] failed: --default-{name} required "
                  f"(fail-closed — decision points are not guessed)",
                  file=sys.stderr)
            return 2
    defaults = {"exposure": args.default_exposure,
                "safety": args.default_safety,
                "mission": args.default_mission,
                "automatable": args.default_automatable}
    kev: "set[str] | None" = None
    epss_map: "dict[str, float] | None" = None
    try:
        data = _read_json(Path(args.source), "source")
        if args.kev_json:
            kev = load_kev_set(Path(args.kev_json))
        if args.epss_json:
            epss_map = load_epss_map(Path(args.epss_json))
        if not 0.0 <= args.epss_poc_threshold <= 1.0:
            raise ValueError("--epss-poc-threshold outside 0-1")
    except ValueError as exc:
        print(f"[ssvc] failed: {exc}", file=sys.stderr)
        return 2
    if isinstance(data, dict):
        data = data.get("vulnerabilities") or data.get("entries")
    if not isinstance(data, list):
        print("[ssvc] JSON must be a list or an object containing "
              "'vulnerabilities'/'entries'", file=sys.stderr)
        return 2
    result = assess(data, kev, epss_map, args.epss_poc_threshold,
                    defaults)
    out = {
        "schema": SCHEMA,
        "source": args.source,
        "model": "SSVC v2.0 deployer Patch Application Priority "
                 "(official CERT/CC table, CMU SEI) + CISA Guide vocabulary "
                 "map",
        "kev_used": kev is not None,
        "epss_used": epss_map is not None,
        "epss_poc_threshold": args.epss_poc_threshold,
        "defaults": defaults,
        "summary": result["summary"],
        "vulnerabilities": result["ranked"],
        "errors": result["errors"],
        "note": "the source of each decision point is recorded in "
                "decision_points[*].source; SLA = default heuristic "
                "internal reference, not official policy.",
    }
    rendered = json.dumps(out, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    s = result["summary"]
    dist = ", ".join(f"{k}={s['by_decision'][k]}" for k in CISA_ORDER
                     if s["by_decision"][k])
    print(f"[ssvc] {s['total']} entries assessed ({dist or 'empty'}); "
          f"error={s['errors']}")
    for row in result["ranked"][:10]:
        dp = row["decision_points"]
        print(f"  [{row['decision']:7}] {row['id']} "
              f"(exploit={dp['exploitation']['value']}, "
              f"exposure={dp['system_exposure']['value']}, "
              f"auto={dp['automatable']['value']}, "
              f"human={row['human_impact']}, SLA={row['sla_default']})")
    if result["errors"]:
        for e in result["errors"][:10]:
            print(f"  [error   ] {e}")
    if args.fail_on:
        if args.fail_on == "any":
            hit = ("act", "attend")
        else:
            idx = CISA_ORDER.index(args.fail_on)
            hit = CISA_ORDER[idx:]
        if any(r["decision"] in hit for r in result["ranked"]):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
