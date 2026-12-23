"""[TRIAGE: gate] brocards_triage — a 7-brocard gate for triaging vulnerability
reports.

Why secai needs this: the secai pipeline produces finding leads that
then get reported; the verification tools (verify_gate, novelty_check,
triage_advisor) assess evidence & duplicates — but there was NO gate that
rejected reports from the triage LOGIC side (missing threat model, exploits
"from the heavens", documented behaviour, etc.) before the report is written.

Input  : one structured report JSON file (see REPORT_FIELDS below;
         absent fields are NOT automatically dismissed — fail-closed: absent = NEEDS-
         MORE-INFO, except explicit negative evidence).
Output : verdict per brocard (PASS / DISMISS / NEEDS-MORE-INFO) + overall
         (DISMISS > NEEDS-MORE-INFO > ACCEPT) + next step. ZERO network,
         read-only.

7 brocards (evaluation order = specification order):
  1. No vulnerability without a threat model — attacker/capability/action/
     impact must be complete and non-empty.
  2. No exploit from the heavens — when the capability NEEDED to
     trigger it >= the capability GAINED from the impact = redundant (DISMISS).
     Compared via the capability ladder (LADDER); unknown tokens =
     NEEDS-MORE-INFO (no guessing).
  3. No vulnerability outside of usage — reachable=false / dead_code=true
     = DISMISS; "unknown"/absent = NEEDS-MORE-INFO.
  4. No vulnerability from standard behavior — behaviour allowed/required
     by the specification = DISMISS, EXCEPT stricter_than_spec (the implementation
     chose a stricter posture and that strict posture is what failed).
  5. No vulnerability from documented behavior — explicitly documented
     = DISMISS (downstream misuse nuance recorded in the rationale).
  6. No cure worse than the disease — fix_cost=high at severity
     low/medium = DISMISS (a downgrade proposal); severity high/critical =
     PASS.
  7. Report is neither necessary nor sufficient — CVE/CVSS WITHOUT technical
     evidence (poc/request/response) = DISMISS "metadata is not evidence";
     technical evidence without metadata = PASS; both empty = NEEDS-MORE-
     INFO.

Exit : 0 ACCEPT; 1 DISMISS; 3 NEEDS-MORE-INFO; 2 input/JSON error.
By default it stops at the first DISMISS; --full evaluates all seven.

Usage:
  python tools/brocards_triage.py --report report.json
  python tools/brocards_triage.py --report report.json --full --json result.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "secai.brocards-triage/1"

# ---------------------------------------------------------------- ladder
# the capability ladder (index = strength). Tokens outside the list are
# unknown -> brocard 2 = NEEDS-MORE-INFO (fail-closed, no guessing).
LADDER: dict[str, int] = {
    "anon": 0, "anonymous": 0, "unauthenticated": 0, "no-auth": 0,
    "user": 1, "auth-user": 1, "authenticated": 1, "regular-user": 1,
    "privileged-user": 2, "power-user": 2, "tenant-admin": 2,
    "app-admin": 3, "admin": 3, "developer": 3, "maintainer": 3,
    "local-user": 4, "local-access": 4, "local-admin": 4, "container": 4,
    "root": 5, "system": 5, "kernel": 5, "cluster-user": 5,
    "cloud-admin": 6, "cluster-admin": 6, "domain-admin": 6,
    "organization-admin": 6,
}
SEVERITY_W = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}
FIXCOST_W = {"low": 0, "medium": 1, "high": 2}
TM_FIELDS = ("attacker", "capability", "action", "impact")
EVIDENCE_FIELDS = ("poc", "request", "response")

PASS, DISMISS, NEEDS = "PASS", "DISMISS", "NEEDS-MORE-INFO"

NAMES = {
    1: "No Vulnerability Without a Threat Model",
    2: "No Exploit from the Heavens",
    3: "No Vulnerability Outside of Usage",
    4: "No Vulnerability from Standard Behavior",
    5: "No Vulnerability from Documented Behavior",
    6: "No Cure Worse Than the Disease",
    7: "The Report Is Neither Necessary nor Sufficient",
}


class InputError(ValueError):
    """Invalid report input (not JSON / not an object)."""


def _s(x: object) -> str:
    return x.strip() if isinstance(x, str) else ""


def _tri(value: object) -> bool | None:
    """Tri-state normalisation: True/False/None (unknown & absent = None)."""
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        v = value.strip().lower()
        if v in ("true", "yes"):
            return True
        if v in ("false", "no"):
            return False
    return None


def brocard_1(rep: dict) -> tuple[str, str]:
    """The threat model must be complete: attacker, capability, action, impact."""
    tm = rep.get("threat_model")
    if not isinstance(tm, dict):
        return NEEDS, ("threat_model missing/not an object — a report without a "
                       "coherent threat model cannot be accepted (needs "
                       + ", ".join(TM_FIELDS) + ")")
    missing = [k for k in TM_FIELDS if not _s(tm.get(k))]
    if missing:
        return NEEDS, "threat_model is incomplete: " + ", ".join(missing)
    return PASS, ("coherent threat model: " + _s(tm["capability"]) + " -> "
                  + _s(tm["action"]) + " -> " + _s(tm["impact"]))


def brocard_2(rep: dict) -> tuple[str, str]:
    """Prerequisite capability >= impact = an exploit from the heavens (redundant)."""
    caps_raw = rep.get("attacker_capabilities")
    granted_raw = rep.get("impact_capability")
    if not isinstance(caps_raw, list) or not caps_raw or not _s(granted_raw):
        return NEEDS, ("needs attacker_capabilities (list) + "
                       "impact_capability to compare on the ladder")
    if _s(granted_raw).lower() not in LADDER:
        return NEEDS, f"unknown impact_capability: {granted_raw!r}"
    granted = LADDER[_s(granted_raw).lower()]
    unknown = [c for c in caps_raw if _s(c).lower() not in LADDER]
    if unknown:
        return NEEDS, "unknown prerequisite capabilities: " + ", ".join(map(str, unknown))
    required = max(LADDER[_s(c).lower()] for c in caps_raw)
    if required >= granted:
        return DISMISS, (f"prerequisite ({required}) >= impact ({granted}) on "
                         f"the capability ladder — the attacker already holds "
                         f"the power that would be granted (redundant)")
    return PASS, f"prerequisite ({required}) < impact ({granted}) — a real gain"


def brocard_3(rep: dict) -> tuple[str, str]:
    """A path unreachable in real usage = not a vuln."""
    if _tri(rep.get("dead_code")) is True:
        return DISMISS, "the code is marked dead_code — unreachable in real usage"
    r = _tri(rep.get("reachable"))
    if r is True:
        return PASS, "the path is reachable in real usage"
    if r is False:
        return DISMISS, "reachable=false — the path is not executed by real users"
    return NEEDS, "reachable is unknown — evidence of a real caller is needed"


def brocard_4(rep: dict) -> tuple[str, str]:
    """Standard behaviour = the target is the specification, not the implementation."""
    stricter = _tri(rep.get("stricter_than_spec")) is True
    spec = _s(rep.get("spec_behavior")).lower()
    if spec in ("spec_permitted", "spec_requires"):
        if stricter:
            return PASS, ("the implementation chose a STRICTER posture than the "
                          "specification and that strict posture is what failed — "
                          "an implementation vuln, not a specification one")
        return DISMISS, (f"the specification {'requires' if spec == 'spec_requires' else 'permits'}"
                         " this behaviour — the target is the standard, not the code")
    if spec == "implementation":
        return PASS, "implementation-specific behaviour (outside what the specification governs)"
    return NEEDS, "spec_behavior is unknown (needs: implementation|spec_permitted|spec_requires)"


def brocard_5(rep: dict) -> tuple[str, str]:
    """Documented behaviour (especially with a warning) = not a vuln."""
    doc = _tri(rep.get("documented"))
    if doc is True:
        warns = _tri(rep.get("doc_warns"))
        nuance = ("the documentation includes a security warning; " if warns
                  else "no explicit warning in the docs; ")
        return DISMISS, nuance + ("documented behaviour — the complaint applies "
                                  "to downstream users who break the "
                                  "guidance, not this component")
    if doc is False:
        return PASS, "undocumented behaviour"
    return NEEDS, "the documentation status of the behaviour is unknown"


def brocard_6(rep: dict) -> tuple[str, str]:
    """Remediation cost exceeds the impact = do not fix (propose a downgrade)."""
    sev = _s(rep.get("severity")).lower()
    cost = _s(rep.get("fix_cost")).lower()
    if sev not in SEVERITY_W or cost not in FIXCOST_W:
        return NEEDS, "needs severity (info..critical) + fix_cost (low|medium|high)"
    if cost == "high" and SEVERITY_W[sev] <= SEVERITY_W["medium"]:
        return DISMISS, (f"a high-cost fix at severity {sev} — the remediation is "
                         f"more damaging than the vuln; consider a "
                         f"downgrade/deprioritisation")
    return PASS, f"severity {sev} with fix_cost {cost} — proportional remediation"


def brocard_7(rep: dict) -> tuple[str, str]:
    """CVE/CVSS is not evidence; technical evidence decides."""
    evidence = [k for k in EVIDENCE_FIELDS if _s(rep.get(k))]
    cve = _s(rep.get("cve_id"))
    cvss = rep.get("cvss")
    has_meta = bool(cve) or isinstance(cvss, (int, float))
    if evidence and has_meta:
        return PASS, f"technical evidence ({', '.join(evidence)}) + metadata {cve or 'CVSS'}"
    if evidence:
        return PASS, "assessed from technical evidence: " + ", ".join(evidence)
    if has_meta:
        return DISMISS, ("CVE/CVSS present WITHOUT technical evidence (poc/request/"
                         "response empty) — metadata is not evidence; "
                         "a description alone is not enough")
    return NEEDS, "no technical evidence and no metadata — cannot be assessed"


BROCARDS = (brocard_1, brocard_2, brocard_3, brocard_4, brocard_5,
            brocard_6, brocard_7)


def triage(report: dict, full: bool = False) -> dict:
    """Evaluate the 7 brocards — by default stop at the first DISMISS (specification)."""
    if not isinstance(report, dict):
        raise InputError("the report must be a JSON object")
    results: list[dict] = []
    overall = "ACCEPT"
    for i, fn in enumerate(BROCARDS, 1):
        verdict, why = fn(report)
        results.append({"n": i, "name": NAMES[i], "verdict": verdict,
                        "rationale": why})
        if verdict == DISMISS:
            overall = DISMISS
            if not full:
                break
        elif verdict == NEEDS and overall != DISMISS:
            overall = NEEDS
    next_step = {
        DISMISS: "close: document the brocard number + reason (may ask for "
                 "clarification when the DISMISS came from a forced NEEDS)",
        NEEDS: "ask for the specific info named in the rationale before continuing",
        "ACCEPT": "proceed to PoC development / exploitability verification",
    }[overall]
    return {
        "schema": SCHEMA,
        "report_id": _s(report.get("id")) or _s(report.get("title")) or "(no-id)",
        "brocards": results,
        "overall": overall,
        "next_step": next_step,
    }


def load_report(path: str) -> dict:
    """Read + validate a report file — fail-closed (not an object = error)."""
    p = Path(path)
    if not p.is_file():
        raise InputError(f"report file not found: {p}")
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        raise InputError(f"invalid report JSON: {e}") from e
    if not isinstance(data, dict):
        raise InputError("the report must be a JSON object")
    return data


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="A 7-brocard gate for triaging vulnerability reports "
                    "(read-only, zero network).")
    ap.add_argument("--report", required=True, help="report JSON file")
    ap.add_argument("--full", action="store_true",
                    help="evaluate all 7 brocards even after a DISMISS")
    ap.add_argument("--json", metavar="OUT",
                    help="write the triage result to a JSON file")
    args = ap.parse_args(argv)

    try:
        result = triage(load_report(args.report), full=args.full)
    except InputError as e:
        print(f"ERROR: {e}", file=sys.stderr)
        return 2

    for b in result["brocards"]:
        print(f"[{b['verdict']:>15}] #{b['n']} {b['name']}: {b['rationale']}")
    print(f"OVERALL: {result['overall']} — {result['next_step']}")

    if args.json:
        Path(args.json).write_text(
            json.dumps(result, ensure_ascii=False, indent=2) + "\n",
            encoding="utf-8")
    return {"ACCEPT": 0, "DISMISS": 1, "NEEDS-MORE-INFO": 3}[result["overall"]]


if __name__ == "__main__":
    sys.exit(main())
