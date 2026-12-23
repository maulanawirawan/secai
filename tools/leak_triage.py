"""[DEFEND] leak_triage — triage of data leak claims before panicking/acting.

Context November 2026: claims like "N million institution records sold on the dark web" spread
fast on social media, often WITHOUT a verifiable sample, while the
named institutions often deny them. Operators (SecOps/banks/institutions) need a
DISCIPLINED process: a claim without evidence = UNVERIFIED — it must not become the basis of
a report, a public narrative, or an escalation (the "No proof, no report" contract).
The category concepts come from standard IR practice (verifiable sample, official
response, field fingerprint, corroboration); built from scratch.

Strict fail-closed:
  - a claim without sample evidence + without an official source  -> UNVERIFIED
  - a claim with sample evidence    -> VERIFIED-CANDIDATE (not "confirmed"
    — the final confirmation stays with the data owner/responder)
  - a sample proven not to match (fingerprint inconsistent with the declared
    schema)                          -> DEBUNKED-CANDIDATE
Four evidence gates (all counted, none hidden):
  1. sample        : record samples available + reproducible (file/hash)
  2. fingerprint   : the sample's field set matches the accused system's schema
  3. corroboration : >= 2 independent sources report the same (not re-posts)
  4. official      : the data owner's official response (denial OR confirmation)
Score = number of gates passed; the verdict is derived from the score + combination
(MANDATORY-COMBO: without gate 1 = at most UNVERIFIED, whatever the score).

IR runbook (printed in the report, from public IR practice — not secret data):
  UNVERIFIED   : monitor official sources + telemetry; do not amplify the claim
  VERIFIED-CAND: rotate affected credentials, audit access logs, prepare regulator
                 notification per the PDP Law (UU PDP), isolate the exfiltration path
  DEBUNKED-CAND: document the claim's rebuttal; one statement, then silence

Usage:
  python tools/leak_triage.py --claim "10M Coretax records for sale" \
      --records 10000000 --fields "nik,name,npwp,email" \
      --corroborators 1 --official "denial-DJP-2026-11-07" \
      --sample-hash "" --out triage.json
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

SCHEMA = "secai.leak-triage/1"
VERDICTS = ("UNVERIFIED", "VERIFIED-CANDIDATE", "DEBUNKED-CANDIDATE")


def _norm_fields(raw: str) -> list[str]:
    """Normalise a field list: spaces/;/| -> commas, lowercase, unique and sorted."""
    parts = re.split(r"[;|,\s]+", (raw or "").strip().lower())
    return sorted({p for p in parts if p})


def _fingerprint_overlap(claimed_fields: list[str],
                         sample_fields: list[str]) -> "tuple[float, list]":
    """Intersection of the accused fields vs the fields present in the sample.

    Returns (ratio 0..1, list of matching fields). A ratio >= 0.6 is treated as
    consistent (claims often mention a subset of fields).
    """
    if not claimed_fields:
        return 0.0, []
    cs, ss = set(claimed_fields), set(sample_fields)
    overlap = sorted(cs & ss)
    return round(len(overlap) / len(cs), 3), overlap


def triage(claim: str, records: int, fields: str,
           sample_available: bool = False,
           sample_hash: str = "",
           sample_fields: str = "",
           corroborators: int = 0,
           official: str = "") -> dict:
    """Compute the verdict of a leak claim. Fail-closed — see the module docstring."""
    if not claim or not claim.strip():
        raise ValueError("the claim must not be empty")
    if records < 0:
        raise ValueError("the record count must not be negative")
    claimed = _norm_fields(fields)
    sample = _norm_fields(sample_fields)
    official_norm = (official or "").strip().lower()

    gates = {
        "sample": {
            "pass": bool(sample_available),
            "detail": ("sample available" + (f" + hash {sample_hash[:12]}…"
                       if sample_hash else " (no hash)") )
                      if sample_available
                      else "NO verifiable sample",
        },
        "fingerprint": {
            "pass": False,
            "detail": "without a sample, the fingerprint cannot be computed",
        },
        "corroboration": {
            "pass": corroborators >= 2,
            "detail": f"{corroborators} independent sources "
                      f"({'>= 2 passed' if corroborators >= 2 else '< 2'})",
        },
        "official": {
            "pass": bool(official_norm),
            "detail": (f"official response: {official_norm[:80]}"
                       if official_norm else
                       "no official response from the data owner yet"),
        },
    }
    if sample_available and sample:
        ratio, overlap = _fingerprint_overlap(claimed, sample)
        gates["fingerprint"] = {
            "pass": ratio >= 0.6,
            "detail": f"field intersection {len(overlap)}/{len(claimed)} "
                      f"(ratio {ratio}): {','.join(overlap) or '-'}",
        }
        # a sample with an INCONSISTENT fingerprint = a strong rebuttal signal
        if ratio == 0.0 and claimed:
            # the accused fields are not in the sample at all
            gates["fingerprint"]["detail"] += " — NO intersection"

    score = sum(1 for g in gates.values() if g["pass"])

    # verdict: fail-closed with a mandatory combination
    fp_consistent = gates["fingerprint"]["pass"]
    fp_decided = "fingerprint" in gates and sample_available and bool(sample)
    if fp_decided and not fp_consistent and score >= 2:
        verdict = "DEBUNKED-CANDIDATE"
    elif gates["sample"]["pass"] and score >= 3:
        verdict = "VERIFIED-CANDIDATE"
    else:
        verdict = "UNVERIFIED"

    runbook = {
        "UNVERIFIED": [
            "monitor the data owner's official channels + internal telemetry",
            "do not amplify the claim (reposts add panic without evidence)",
            "prepare hunting queries for the indicators named in the claim",
        ],
        "VERIFIED-CANDIDATE": [
            "rotate/reset affected credentials & tokens",
            "audit access logs + look for egress anomalies",
            "prepare regulator notification per the PDP Law + a timeline",
            "final confirmation: the data owner / official responder",
        ],
        "DEBUNKED-CANDIDATE": [
            "document the rebuttal evidence (fingerprint mismatch)",
            "one clarification; no need for repetition",
            "still log the claim for correlation with later repeat claims",
        ],
    }[verdict]

    return {
        "schema": SCHEMA,
        "claim": claim.strip(),
        "records_claimed": records,
        "fields_claimed": claimed,
        "gates": gates,
        "score": score,
        "verdict": verdict,
        "rule": ("without a verifiable sample = at most UNVERIFIED, whatever "
                 "the score" if not gates["sample"]["pass"]
                 else "sample + score >= 3 = VERIFIED-CANDIDATE"),
        "runbook": runbook,
        "disclaimer": "claim triage = a decision aid, not a final legal/forensic "
                      "assessment; the final confirmation belongs to the data "
                      "owner (no proof, no report).",
    }


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(
        description="leak_triage — data leak claim triage "
                    "(fail-closed, no proof no report).")
    ap.add_argument("--claim", required=True, help="short claim text")
    ap.add_argument("--records", type=int, default=0,
                    help="number of records claimed")
    ap.add_argument("--fields", default="",
                    help="fields claimed to be leaked (comma/; separated)")
    ap.add_argument("--sample-available", action="store_true",
                    help="record samples available & verifiable")
    ap.add_argument("--sample-hash", default="",
                    help="sample hash (SHA-256) for reproducibility")
    ap.add_argument("--sample-fields", default="",
                    help="fields visible in the sample")
    ap.add_argument("--corroborators", type=int, default=0,
                    help="number of independent sources (not re-posts)")
    ap.add_argument("--official", default="",
                    help="the data owner's official response (e.g. 'denial-2026-11-07')")
    ap.add_argument("--out", help="write the JSON result to a file")
    args = ap.parse_args(argv)

    try:
        result = triage(args.claim, args.records, args.fields,
                        sample_available=args.sample_available,
                        sample_hash=args.sample_hash,
                        sample_fields=args.sample_fields,
                        corroborators=args.corroborators,
                        official=args.official)
    except ValueError as exc:
        print(f"[leak-triage] invalid input: {exc}", file=sys.stderr)
        return 2
    rendered = json.dumps(result, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(rendered + "\n", encoding="utf-8")
    print(f"[leak-triage] verdict: {result['verdict']} "
          f"(score {result['score']}/4)")
    for name, g in result["gates"].items():
        mark = "PASS" if g["pass"] else "----"
        print(f"  [{mark}] {name}: {g['detail']}")
    for i, step in enumerate(result["runbook"], 1):
        print(f"  {i}. {step}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
