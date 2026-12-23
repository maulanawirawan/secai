r"""[GATE: read-only] submission_gate — 7-question bug bounty pre-submission
gate: one finding is assessed against report discipline before it is
written/sent. One explicit negative answer = KILL; answers whose
data is absent = NEEDS-MORE-INFO (fail-closed — darkness is never
treated as a pass).

EXPLICIT neighbouring domains (not duplicated):
  - verify_gate      = WORK STATUS claims need fresh evidence
  - brocards_triage  = report triage logic (threat model, "sky",
                       documented behaviour) — when --brocards
                       is given, its verdict is USED as the answer to
                       the related question, not re-assessed
  - triage_advisor   = per-class priority learning loop
  - scope_gate       = scope matching (W1, ABH mini-program) — when
                       --scope-verdict is given, the Q3 answer uses it
  - ssvc_triage / owasp_risk_rating = PRIORITY — this gate is not
                       scoring; it asks about SUBMISSION eligibility

Seven questions (source: the triage-validation skill):
  Q1 executable-now  : does the finding carry a request/poc that can be repeated
                       step by step? (no evidence = NEEDS-
                       EVIDENCE; evidence it "cannot" = KILL)
  Q2 impact-listed   : is the finding class in the program's accepted impact
                       list? (in the exclusion list = KILL)
  Q3 in-scope        : is the affected asset in scope? (via --scope-verdict
                       or the profile's scope list; absent = NEEDS-INFO)
  Q4 no-priv-required: does it need privileged access a real attacker
                       could not have? (explicit profile.requires_admin /
                       finding.requires_privileged_access
                       true = KILL; absent = NEEDS-INFO)
  Q5 not-documented  : is the behaviour already stated as intended/documen-
                       ted? (profile.disclosed + --brocards verdict)
  Q6 not-duplicate   : a duplicate/previously disclosed report? (profile.
                       duplicates matching an endpoint/class pattern = KILL)
  Q7 impact-first    : finding severity matches the context (critical
                       severity without an impact narrative = NEEDS-INFO)

Input -> output: --finding FILE (one finding / array / {findings:[...]};
one finding selected via --index) + --program FILE (JSON profile:
{impact_list:{critical:[],high:[]}, exclusions:[], scope:{...}|null,
requires_admin:bool|null, disclosed:[], duplicates:[], known_intended:
[]}) + optional --scope-verdict / --brocards. Output: an answer per
question (PASS/KILL/NEEDS-EVIDENCE/NEEDS-INFO) + overall (SUBMIT /
DO-NOT-SUBMIT when there is a KILL / NEEDS-MORE-INFO) + a next step per
NEEDS; exit 1 on DO-NOT-SUBMIT or NEEDS, 0 on SUBMIT, 2 on
broken input / missing profile (fail-closed — without program data the gate
refuses to assess).

Stdlib json/argparse/re. Zero network.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "submission_gate/v1"

KILL, PASS = "KILL", "PASS"
NEEDS_EV, NEEDS_IN = "NEEDS-EVIDENCE", "NEEDS-INFO"
QIDS = ("q1-executable-now", "q2-impact-listed", "q3-in-scope",
        "q4-no-priv-required", "q5-not-documented", "q6-not-duplicate",
        "q7-impact-first")


def _load(path: Path, what: str) -> dict:
    if not path.exists():
        raise ValueError(f"{what} does not exist: {path}")
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"{what} cannot be parsed: {exc}")


def _pick_finding(data: dict | list, index: int) -> dict:
    if isinstance(data, dict):
        if "findings" in data:
            data = data["findings"]
        elif any(k in data for k in ("tool", "check", "title")):
            data = [data]  # a single plain finding is valid too
        else:
            raise ValueError("object without a 'findings' key and not a "
                             "finding — unrecognised shape (fail-closed)")
    if not isinstance(data, list) or not data:
        raise ValueError("findings empty / not an array")
    try:
        f = data[index]
    except IndexError:
        raise ValueError(f"--index {index} out of range "
                         f"({len(data)} findings)")
    if not isinstance(f, dict):
        raise ValueError(f"finding at index {index} is not an object")
    return f


def _host(target: str) -> str:
    from urllib.parse import urlsplit
    try:
        h = urlsplit(target).hostname
    except ValueError:
        h = None
    return (h or target).lower()


def _wildcard_hit(patterns: "list[str]", host: str) -> "str | None":
    """Scope matching: wildcard '*' = one host label; plain patterns =
    equal/substring. Returns the pattern that hit."""
    for pat in patterns:
        pat_l = pat.lower().strip()
        if "*" in pat_l:
            rx = "^" + ".*".join(re.escape(x)
                                 for x in pat_l.split("*")) + "$"
            # a leading '*.' also accepts the apex (common scope convention)
            if re.match(rx, host) or re.match(
                    rx.replace("^[.*]", "^", 1)
                    if rx.startswith("^[.*]") else rx, host):
                return pat
            if pat_l.startswith("*.") and (host == pat_l[2:]
                                           or host.endswith(
                                               "." + pat_l[2:])):
                return pat
        elif pat_l == host or pat_l in host:
            return pat
    return None


def _text_hit(patterns: "list[str]", *texts: str) -> "str | None":
    """Substring/word patterns for endpoint/class matching — returns
    the pattern that hit (deterministic, case-insensitive)."""
    blob = " ".join(t.lower() for t in texts if t)
    for pat in patterns:
        if pat.lower() in blob:
            return pat
    return None


def evaluate(f: dict, program: dict, scope_verdict: "dict | None",
             brocards: "dict | None") -> dict:
    answers: "list[dict]" = []

    def add(qid, verdict, reason, next_step=""):
        answers.append({"question": qid, "verdict": verdict,
                        "reason": reason, "next_step": next_step})

    # Q1 — repeatable request/poc evidence
    has_evidence = any(
        (f.get(k) or "") for k in ("request", "response", "poc"))
    if has_evidence and f.get("status") == "confirmed":
        add(QIDS[0], PASS, "confirmed finding with a copy-paste-ready "
            "request/poc")
    elif has_evidence:
        add(QIDS[0], NEEDS_EV,
            "evidence exists but status is 'unconfirmed' — reproduce first "
            "until confirmed (L3)", "run the probe + verify_gate")
    else:
        add(QIDS[0], NEEDS_EV,
            "no request/poc — cannot be written step by "
            "step", "record a real request + response first")

    # Q2 — impact list program
    impact = program.get("impact_list") or {}
    exclusions = program.get("exclusions") or []
    fclass = (f.get("check") or f.get("title") or "").lower()
    hit_excl = _text_hit(exclusions, fclass)
    hit_impact = None
    for sev, items in impact.items():
        hit_impact = _text_hit(items, fclass) or hit_impact
    if hit_excl:
        add(QIDS[1], KILL, f"class is in the program's exclusion list "
            f"(pattern '{hit_excl}')", "kill the finding, look for another class")
    elif hit_impact:
        add(QIDS[1], PASS, f"class maps to the impact list "
            f"(pattern '{hit_impact}')")
    else:
        add(QIDS[1], NEEDS_IN, "class does not map to any impact list "
            "entry — needs manual mapping to the program's typology",
            "match the class to the program page / ask the triager")

    # Q3 — scope (via scope_gate when present)
    sv = scope_verdict or program.get("scope_verdict")
    target = f.get("target_url") or f.get("file_path") or ""
    if sv is not None:
        verdicts = sv.get("verdicts") or sv.get("results") or []
        row = next((r for r in verdicts
                    if str(r.get("asset", "")) and
                    str(r.get("asset")) in str(target)), None)
        if row is None:
            add(QIDS[2], NEEDS_IN, "scope-verdict given but the asset "
                "was not found in it",
                "run scope_gate for this asset")
        elif str(row.get("verdict", "")).lower() in ("out-of-scope",
                                                    "out_of_scope"):
            add(QIDS[2], KILL, "asset out-of-scope (from scope_gate)",
                "stop — a single out-of-scope request can break "
                "the program rules")
        else:
            add(QIDS[2], PASS, "asset in-scope (from scope_gate)")
    elif program.get("scope"):
        in_scope = _wildcard_hit(list(program["scope"]), _host(target))
        if in_scope:
            add(QIDS[2], PASS, f"asset matches a profile scope entry "
                f"('{in_scope}')")
        else:
            add(QIDS[2], NEEDS_IN, "asset matches no profile scope entry "
                "— the profile may be incomplete",
                "run scope_gate for wildcard certainty")
    else:
        add(QIDS[2], NEEDS_IN, "no scope data (profile without "
            "'scope' and no --scope-verdict)",
            "run scope_gate with the program policy")

    # Q4 — privileged access
    priv = program.get("requires_admin")
    if priv is None:
        priv = f.get("requires_privileged_access")
    if priv is True:
        add(QIDS[3], KILL,
            "needs admin/privileged access — in most programs this is "
            "centralization risk", "kill it unless the program accepts "
            "this class")
    elif priv is False:
        add(QIDS[3], PASS, "no privileged access needed (stated "
            "explicitly)")
    else:
        add(QIDS[3], NEEDS_IN, "access requirement not stated "
            "(profile.requires_admin and the finding are both absent)",
            "state the finding's access prerequisites")

    # Q5 — already documented / intended
    intended = _text_hit(list(program.get("known_intended") or []),
                         fclass)
    broc = (brocards or {}).get("overall") or (
        (brocards or {}).get("summary") or {}).get("overall")
    if intended:
        add(QIDS[4], KILL, f"behaviour documented as intended "
            f"(pattern '{intended}')", "kill it — design decision")
    elif broc and str(broc).upper().startswith("DISMISS"):
        add(QIDS[4], KILL, f"brocards_triage judged DISMISS "
            f"({broc})", "follow the brocards verdict — do not re-assess")
    elif broc and "NEEDS" in str(broc).upper():
        add(QIDS[4], NEEDS_IN, f"brocards_triage asks for more info "
            f"({broc})", "complete the context brocards asks for")
    else:
        add(QIDS[4], PASS, "no indication of intended behaviour / "
            "brocards verdict positive or absent")

    # Q6 — duplicate / already disclosed
    dup = _text_hit(list(program.get("duplicates") or []),
                    f.get("target_url") or "", fclass)
    disc = _text_hit(list(program.get("disclosed") or []),
                     f.get("target_url") or "", fclass)
    if dup:
        add(QIDS[5], KILL, f"matches the duplicate list (pattern '{dup}')",
            "look for variations/other classes on the same endpoint")
    elif disc:
        add(QIDS[5], KILL, f"already disclosed before (pattern '{disc}')",
            "kill it unless there is a clearly new impact")
    else:
        add(QIDS[5], PASS, "no indication of duplicate/disclosed in the "
            "program profile")

    # Q7 — severity matches impact
    sev = (f.get("severity") or "").lower()
    if sev in ("critical", "high") and not (f.get("poc") or
                                            f.get("response")):
        add(QIDS[6], NEEDS_IN, "high severity without concrete impact "
            "evidence (poc/response empty)",
            "add real impact evidence before claiming the severity")
    elif not sev:
        add(QIDS[6], NEEDS_IN, "finding without severity",
            "set the severity via ssvc_triage/owasp_risk_rating")
    else:
        add(QIDS[6], PASS, f"severity '{sev}' carried by the finding with sufficient "
            "evidence")

    kills = [a for a in answers if a["verdict"] == KILL]
    needs = [a for a in answers if a["verdict"].startswith("NEEDS")]
    overall = ("DO-NOT-SUBMIT" if kills else
               "NEEDS-MORE-INFO" if needs else "SUBMIT")
    return {"answers": answers, "overall": overall,
            "kills": [a["question"] for a in kills],
            "needs": [a["question"] for a in needs]}


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--finding", type=Path, required=True,
                    help="findings.json (one finding selected by --index)")
    ap.add_argument("--index", type=int, default=0)
    ap.add_argument("--program", type=Path, required=True,
                    help="JSON program profile (impact_list, exclusions, "
                         "scope, disclosed, duplicates, requires_admin)")
    ap.add_argument("--scope-verdict", type=Path, default=None,
                    help="optional: scope_gate output")
    ap.add_argument("--brocards", type=Path, default=None,
                    help="optional: brocards_triage output")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)

    try:
        f = _pick_finding(_load(args.finding, "finding"), args.index)
        program = _load(args.program, "program")
        sv = _load(args.scope_verdict, "scope-verdict") \
            if args.scope_verdict else None
        bc = _load(args.brocards, "brocards") if args.brocards else None
    except ValueError as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2
    if not isinstance(program, dict):
        print(json.dumps({"schema": SCHEMA,
                          "error": "program profile is not an object"}),
              file=sys.stderr)
        return 2

    result = evaluate(f, program, sv, bc)
    notes = [
        "one KILL = do not submit (the validity ratio is worth more than "
        "one report); NEEDS = complete it first, not a pass",
        "this tool is not scoring (priority = ssvc_triage / "
        "owasp_risk_rating) nor a technical evidence assessor "
        "(verify_gate) — it is a submission discipline gate",
        "the final decision is always human; the tool prevents weak reports "
        "being sent unknowingly",
    ]
    report = {
        "schema": SCHEMA,
        "finding": {"tool": f.get("tool"), "check": f.get("check"),
                    "severity": f.get("severity"),
                    "title": (f.get("title") or "")[:140]},
        "overall": result["overall"],
        "kills": result["kills"],
        "needs": result["needs"],
        "answers": result["answers"],
        "notes": notes,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0 if result["overall"] == "SUBMIT" else 1


if __name__ == "__main__":
    raise SystemExit(main())
