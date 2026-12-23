"""[ABH-W3: report platform] submission_report — per-platform submission report
draft (HackerOne / Bugcrowd / Intigriti / YesWeHack) from
findings.json + one selected finding. AT MOST an L1/L2 DRAFT — text output reviewed
by a human, NOT submission-ready, and NOTHING is sent anywhere (zero
network).

EXPLICIT DOMAIN (ABH-PORT mini-program — anti-collision):
  - report_pack.py / report_pdf.py = evidence packaging + secai report
    rendering — NOT touched; this tool only PRODUCES a text draft.
  - submission_gate.py = 7-question pre-submission gate — NOT
    touched; run the gate FIRST, this tool drafts findings that
    already passed the discipline.
  - this tool (W3) = per-platform draft for the selected finding.

Honest fail-closed (the core of this port):
  - Every impact claim MUST carry an evidence_ref from the finding (field
    'evidence_ref', or a file#index:field reference for
    request/response/poc evidence). Without evidence: the Impact section does NOT
    write a claim — only a NEEDS-EVIDENCE marker.
  - status 'confirmed' + >=1 evidence  -> L2 draft (exit 0)
  - anything else (unconfirmed / false-positive / no evidence) -> L1 draft
    (exit 1) without confirmed-claim language + fix-up markers.
  - The draft NEVER states submission-ready — that is an L3+ claim,
    outside the draft's domain; the submit decision is always human.

Input -> output: --findings FILE (array / {findings:[...]} / one object;
finding selected by --index) + --platform {hackerone,bugcrowd,intigriti,yeswehack}.
Output: markdown (stdout or --out). Exit 0 L2 draft; 1 L1/NEEDS draft;
2 broken input (file missing, JSON unparsable, --index out of
range, unknown --platform).

Usage:
  python tools/submission_report.py --findings findings.json --index 0 \
      --platform hackerone
  python tools/submission_report.py --findings f.json --platform \
      bugcrowd --out draft-bugcrowd.md
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "submission_report/v1"

# How each platform lays out a report. A new platform is one more entry.
LAYOUT = {
    "hackerone": {"heading": "## ", "colon_title": False, "severity_first": True, "score": "CVSS 3.1",
                  "score_hint": "CVSS 3.1 vector", "intro": "Summary", "fix": "Recommended Fix"},
    "bugcrowd": {"heading": "# ", "colon_title": False, "severity_first": False, "score": "VRT",
                 "score_hint": "VRT category", "intro": "Summary", "fix": "Recommended Fix"},
    "intigriti": {"heading": "# ", "colon_title": True, "severity_first": False, "score": "CVSS 3.1",
                  "score_hint": "vector", "intro": "Summary", "fix": "Recommended Fix"},
    "yeswehack": {"heading": "# ", "colon_title": False, "severity_first": False, "score": "CVSS",
                  "score_hint": "CVSS vector", "intro": "Description", "fix": "Remediation"},
}
PLATFORMS = tuple(LAYOUT)
EVIDENCE_FIELDS = ("request", "response", "poc")
IMPACT_KEYS = ("impact", "impact_statement")
FIX_KEYS = ("recommended_fix", "fix", "remediation")

PLACEHOLDER_IMPACT = "[FILL IN MANUALLY: one-sentence impact — what the attacker gains]"
PLACEHOLDER_FIX = "[FILL IN MANUALLY: 1-2 sentence fix, specific]"
PLACEHOLDER_SETUP = "[FILL IN MANUALLY: test accounts A/B, access prerequisites, test date]"


class InputError(ValueError):
    """Broken/invalid input — mapped to exit 2 (fail-closed)."""


def load_findings(path: Path) -> "list[dict] | dict":
    if not path.exists():
        raise InputError(f"findings file does not exist: {path}")
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise InputError(f"findings file cannot be parsed: {exc}")
    return data


def pick_finding(data: "list[dict] | dict", index: int) -> dict:
    """Pick one finding: array / {findings:[...]} / a single finding object."""
    if isinstance(data, dict):
        if "findings" in data:
            data = data["findings"]
        elif any(k in data for k in ("tool", "check", "title")):
            data = [data]
        else:
            raise InputError(
                "object without a 'findings' key and not a finding — "
                "unrecognised shape (fail-closed)")
    if not isinstance(data, list) or not data:
        raise InputError("findings empty / not an array")
    if index < 0 or index >= len(data):
        raise InputError(
            f"--index {index} out of range ({len(data)} findings)")
    f = data[index]
    if not isinstance(f, dict):
        raise InputError(f"finding at index {index} is not an object")
    return f


def _first(f: dict, keys: "tuple[str, ...]") -> str:
    for k in keys:
        v = str(f.get(k) or "").strip()
        if v:
            return v
    return ""


def evidence_refs(f: dict, src_name: str, index: int) -> "list[tuple[str, str]]":
    """List of (field, evidence_ref) for evidence PRESENT in the finding.

    An explicit evidence_ref is used for every field; otherwise the
    reference is built deterministically: {file-name}#{index}:{field}.
    """
    explicit = str(f.get("evidence_ref") or "").strip()
    out = []
    for field in EVIDENCE_FIELDS:
        if str(f.get(field) or "").strip():
            ref = explicit or f"{src_name}#{index}:{field}"
            out.append((field, ref))
    if not out and explicit:
        out.append(("evidence_ref", explicit))
    return out


def build_title(f: dict) -> tuple[str, bool]:
    """Formula '[CLASS] impact via endpoint'. True = complete without
    placeholders (the impact claim comes from the finding, not invented by the tool)."""
    vclass = (_first(f, ("check", "vuln_class")) or "CLASS").upper()
    impact = _first(f, IMPACT_KEYS) or _first(f, ("title",))
    endpoint = _first(f, ("endpoint", "target_url", "file_path")) \
        or "[endpoint]"
    complete = bool(impact) and endpoint != "[endpoint]"
    if not impact:
        impact = PLACEHOLDER_IMPACT
    return f"[{vclass}] {impact} via {endpoint}", complete


def impact_section(f: dict, refs: "list[tuple[str, str]]",
                   draft_l1: bool) -> str:
    """Impact section — a CLAIM only with evidence; without evidence = no
    claim, only a NEEDS-EVIDENCE marker (honest fail-closed)."""
    lines: list[str] = []
    claim = _first(f, IMPACT_KEYS)
    if claim and refs:
        ref_all = "; ".join(r for _, r in refs)
        lines.append(claim)
        lines.append("")
        lines.append(f"(evidence: {ref_all})")
        lines.append("")
    elif claim and not refs:
        # a claim without evidence is NOT written — even a claim from the finding
        lines.append("NEEDS-EVIDENCE — impact text exists in the finding but "
                     "there is no evidence (request/response/poc/evidence_ref) "
                     "to support it; claim not written (fail-closed).")
        lines.append("")
    else:
        lines.append("NEEDS-EVIDENCE — no impact claim can be "
                     "written without evidence (fail-closed).")
        lines.append("")
    for field, ref in refs:
        lines.append(f"- Evidence `{field}` attached to this report "
                     f"(evidence: {ref}).")
    if refs:
        lines.append("")
    if draft_l1:
        lines.append(PLACEHOLDER_IMPACT + "  *(L1 draft — must be completed "
                     "by a human before proceeding)*")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def steps_section(f: dict) -> str:
    lines = ["**Setup:** " + PLACEHOLDER_SETUP, "", "**Steps:**", ""]
    n = 1
    request = str(f.get("request") or "").strip()
    poc = str(f.get("poc") or "").strip()
    response = str(f.get("response") or "").strip()
    if not request and not poc:
        lines.append(f"{n}. NEEDS-EVIDENCE — finding without request/poc; "
                     "reproduction steps cannot be built (fail-closed).")
        lines.append("")
        return "\n".join(lines)
    lines.append(f"{n}. Prepare access as in Setup.")
    n += 1
    if request:
        lines.append(f"{n}. Send the following request (copy-paste-ready):")
        lines.append("")
        lines.append("```http")
        lines.append(request)
        lines.append("```")
        lines.append("")
        n += 1
    if poc:
        lines.append(f"{n}. Run the PoC:")
        lines.append("")
        lines.append("```")
        lines.append(poc)
        lines.append("```")
        lines.append("")
        n += 1
    if response:
        lines.append(f"{n}. Observe the response:")
        lines.append("")
        lines.append("```")
        lines.append(response)
        lines.append("```")
        lines.append("")
    else:
        lines.append(f"{n}. [FILL IN MANUALLY: paste a real response that "
                     "shows the impact]")
        lines.append("")
    return "\n".join(lines)


def build_draft(f: dict, platform: str, src_name: str, index: int) -> "tuple[str, str]":
    """Build the markdown draft. Return (text, level) with level L1|L2."""
    refs = evidence_refs(f, src_name, index)
    status = str(f.get("status") or "").strip()
    confirmed = status == "confirmed"
    has_evidence = bool(refs)
    level = "L2" if (confirmed and has_evidence) else "L1"
    title, _ = build_title(f)
    severity = str(f.get("severity") or "").strip() or \
        "[FILL IN MANUALLY: severity]"

    hdr = [f"<!-- {SCHEMA} | draft {level} | platform: {platform} -->", ""]
    hdr.append("> **DRAFT " + level + "** — generated by "
               "tools/submission_report.py (ABH-W3). Human review REQUIRED; "
               "NOT submission-ready; this tool sends NOTHING "
               "(zero network).")
    hdr.append(f"> Source: {src_name}#{index} | platform: {platform} | "
               f"finding status: {status or '(empty)'} | "
               f"severity: {severity}")
    if status == "false-positive":
        hdr.append("> **WARNING:** finding has status false-positive — "
                   "this draft is NOT to be sent.")
    if level == "L1":
        hdr.append("> **WARNING L1:** finding not yet confirmed and/or "
                   "without evidence — every claim is a skeleton, it must "
                   "not be sent as is.")
    hdr.append("")

    body: list[str] = []
    form = LAYOUT[platform]
    score = f"**{form['score']}:** [FILL IN MANUALLY: {form['score_hint']}]"
    rating = f"**Severity:** {severity}"
    body.append(form["heading"] + (title.replace("] ", "]: ", 1) if form["colon_title"] else title))
    body.append("")
    body.append(" | ".join([rating, score] if form["severity_first"] else [score, rating]))
    body.append("")

    body.append(f"## {form['intro']}")
    body.append("")
    class_txt = _first(f, ("check", "vuln_class")) or "?"
    target_txt = _first(f, ("target_url", "endpoint", "file_path")) or "?"
    body.append(_first(f, ("summary",)) or
                f"[FILL IN MANUALLY: one impact-first paragraph for the title "
                f"above — what the bug is, where, what the attacker can do. "
                f"Class: {class_txt}; target: {target_txt}; access "
                f"needed: [FILL IN MANUALLY].]")
    body.append("")

    body.append("## Steps to Reproduce")
    body.append("")
    body.append(steps_section(f).rstrip())
    body.append("")

    body.append("## Impact")
    body.append("")
    body.append(impact_section(f, refs, level == "L1").rstrip())
    body.append("")

    body.append(f"## {form['fix']}")
    body.append("")
    body.append(_first(f, FIX_KEYS) or PLACEHOLDER_FIX)
    body.append("")

    body.append("---")
    body.append("*W3 note: draft is at most L1/L2 — evidence verification "
                "(verify_gate) and pre-submit discipline (submission_gate) "
                "belong to other tools; evidence packaging via report_pack. "
                "Without evidence, claims are not written.*")
    text = "\n".join(hdr + body)
    return text, level


def main(argv: "list[str] | None" = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--findings", type=Path, required=True,
                    help="findings.json (array / {findings:[...]} / one "
                         "finding); finding selected by --index")
    ap.add_argument("--index", type=int, default=0)
    ap.add_argument("--platform", required=True, choices=PLATFORMS,
                    help="target report shape")
    ap.add_argument("--out", type=Path, default=None,
                    help="write the markdown draft to a file (default stdout)")
    args = ap.parse_args(argv)

    try:
        data = load_findings(args.findings)
        f = pick_finding(data, args.index)
    except InputError as exc:
        print(json.dumps({"schema": SCHEMA, "error": str(exc)}),
              file=sys.stderr)
        return 2

    text, level = build_draft(f, args.platform, args.findings.name,
                              args.index)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    return 0 if level == "L2" else 1


if __name__ == "__main__":
    raise SystemExit(main())
