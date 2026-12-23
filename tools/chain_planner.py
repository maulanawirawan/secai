r"""[PLANNER: read-only] chain_planner — plan A→B→C exploitation chains
from secai findings.json findings: one low finding often becomes
submittable once combined — this tool builds chain candidates
deterministically from a curated chain table that MAPS every step
to a secai tool that actually exists.

Explicit neighbouring domains: merge_findings/secai merge = finding
dedup; verify_gate = work-status claims; brocards_triage = report
triage logic; submission_gate (COORDINATOR, one program) = bug bounty
pre-submission gate; attack_coverage = ATT&CK detection coverage.
This tool does NOT execute anything, does NOT probe targets — it only
plans; probe execution = the gated proof-tier path (exploit_*).

Input -> mechanism -> output:
  - Input   : --findings FILE (findings.json from one tool OR merged;
              array / {"findings": [...]}), optional --tools-dir PATH
              (honest coverage verification: B steps whose tool does not
              exist in the repo are marked tool-missing, not silently
              recommended).
  - Mechanism: classify each finding into a chain class (matching
              tool name + check pattern + CWE — unknown classes go to
              meta unmapped, never silently dropped), then look up
              the curated chain table CHAINS below:
              each row = A-side (class) -> B step (what is
              sought, evidence-carrying tool, probe kind) -> combination
              rule (combined severity + uplift condition).
              B-sides whose evidence ALREADY exists in the input findings =
              "ready to combine" chains (combination computed); the rest
              = "candidate" chains + the next evidence step.
  - Output  : chains per finding (state ready/candidate, steps,
              tool, combined severity, evidence-needed) + summary
              (unmapped, tool-missing) + notes; exit 1 when there are
              ready/candidate chains, 2 on broken input (fail-closed).

Chain table: 12 patterns (SSRF->metadata, redirect->OAuth, JWT->forge,
XSS->priv-esc, bucket->JS-secret->OAuth, takeover->OAuth, prompt-inj
->IDOR, traversal->RCE-signal, IDOR->method-mutation, GraphQL->
mutation-authz, CORS->token-theft, cache-poison->session). Every
combined severity = table DATA (not a tool verdict).

Stdlib json/argparse. Zero network.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

SCHEMA = "chain_planner/v1"
SEV_ORDER = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# ------------------------------------------------------- chain table
# a_tools    : secai tool names that produce finding A (left
#              side; several aliases allowed)
# a_checks   : check-id prefix patterns of finding A (simple regex)
# a_cwes     : CWEs that map to class A
# b_step     : the next step being sought
# b_tool     : secai tool carrying the step-B evidence
# b_probe    : kind of evidence that raises the verdict (probe kind)
# combined   : combined severity declared by the table
# uplift_note: when the combination goes up a class
CHAINS: "list[dict]" = [
    dict(chain_id="ssrf-cloud-metadata",
         b_checks=(r"metadata|169\.254|100\.100\.100",),
         a_tools=("exploit_playbooks",), a_checks=(r"ssrf",),
         a_cwes=("CWE-918",),
         b_step="ssrf to cloud metadata (169.254.169.254 / 100.100.100.200) "
                "from the same host",
         b_tool="exploit_playbooks (SsrfChainPlaybook)",
         b_probe="oob/request-response",
         combined="critical",
         uplift_note="metadata access = instance role credentials -> "
                     "cloud account escalation"),
    dict(chain_id="redirect-oauth-code-theft",
         b_checks=("oauth|redirect-uri",),
         a_tools=("open_redirect_surface", "redirect_chain"),
         a_checks=(r"redirect",), a_cwes=("CWE-601",),
         b_step="OAuth redirect_uri accepts domain variants -> code stolen",
         b_tool="oauth_redirect_audit",
         b_probe="request-response",
         combined="critical",
         uplift_note="open redirect + OAuth without strict validation = "
                     "ATO via code theft"),
    dict(chain_id="jwt-weak-to-forge",
         b_checks=("forge|alg-confusion",),
         a_tools=("jwt_token_audit",), a_checks=(r"jwt",),
         a_cwes=("CWE-347", "CWE-327"),
         b_step="forge token (alg:none / HS256 with a weak secret / "
                "inline jwk) then access admin endpoints",
         b_tool="exploit_playbooks (JwtAlgConfusionPlaybook)",
         b_probe="request-response",
         combined="critical",
         uplift_note="forged token = full auth bypass, not just "
                     "info disclosure"),
    dict(chain_id="xss-stored-privesc",
         b_checks=("stored|priv-esc|privesc",),
         a_tools=("xss_reflect_check", "payload_lab"),
         a_checks=(r"xss",), a_cwes=("CWE-79",),
         b_step="stored payload touched by an admin page (check "
                "viewer role) -> auto-POST role escalation",
         b_tool="payload_lab",
         b_probe="request-response",
         combined="critical",
         uplift_note="stored XSS in admin context = priv-esc, not "
                     "self-XSS"),
    dict(chain_id="bucket-js-secret-oauth",
         b_checks=("js-bundle|client-secret|oauth-secret",),
         a_tools=("cloud_bucket_exposure", "cached_sensitive_files"),
         a_checks=(r"bucket|s3",), a_cwes=("CWE-200",),
         b_step="grepping JS bundles from the bucket -> OAuth client "
                "secret credentials",
         b_tool="js_secret_scanner",
         b_probe="content",
         combined="high",
         uplift_note="bucket listing + secret in bundle = OAuth ATO "
                     "path without victim interaction"),
    dict(chain_id="takeover-oauth-redirect",
         b_checks=("redirect-uri",),
         a_tools=("takeover_fingerprint_checker", "takeover_cname_hygiene"),
         a_checks=(r"takeover",), a_cwes=("CWE-350",),
         b_step="dead subdomain claimed -> register it as the victim app's "
                "OAuth redirect_uri",
         b_tool="oauth_redirect_audit",
         b_probe="request-response",
         combined="critical",
         uplift_note="takeover + OAuth = full ATO (code sent to the "
                     "attacker)"),
    dict(chain_id="prompt-inj-to-idor",
         b_checks=("tool-call|chatbot-idor",),
         a_tools=("prompt_leak_probe",), a_checks=(r"prompt|llm",),
         a_cwes=("CWE-1427",),
         b_step="instruction injection via LLM chatbot -> instructions call "
                "internal APIs on behalf of another user (IDOR)",
         b_tool="exploit_playbooks (IdorOrders/IdorMass)",
         b_probe="request-response",
         combined="high",
         uplift_note="prompt injection that triggers access to another user's data "
                     "becomes a verified IDOR"),
    dict(chain_id="traversal-rce-signal",
         b_checks=("environ|rce",),
         a_tools=("payload_lab",), a_checks=(r"traversal|lfi",),
         a_cwes=("CWE-22",),
         b_step="read /proc/self/environ or a config file holding "
                "credentials -> RCE/credential signal",
         b_tool="repo_secret_scan",
         b_probe="request-response",
         combined="critical",
         uplift_note="traversal reaching environ = server execution context "
                     "readable"),
    dict(chain_id="idor-method-mutation",
         b_checks=("idor-mass|method-mutat|write|delete",),
         a_tools=("exploit_playbooks",), a_checks=(r"idor",),
         a_cwes=("CWE-639",),
         b_step="method mutation on the same path (GET->PUT/DELETE) — the same "
                "object often leaks across methods",
         b_tool="exploit_playbooks (IdorMass)",
         b_probe="probe-pair",
         combined="high",
         uplift_note="IDOR read + write = integrity, not just "
                     "confidentiality"),
    dict(chain_id="graphql-introspect-mutation",
         b_checks=("mutation",),
         a_tools=("graphql_depth_audit", "graphql_schema_map"),
         a_checks=(r"graphql",), a_cwes=("CWE-200",),
         b_step="open introspection -> look for sensitive mutations without "
                "separate authz",
         b_tool="graphql_depth_audit",
         b_probe="request-response",
         combined="high",
         uplift_note="open schema + mutation without authz = mass "
                     "assignment/priv-esc"),
    dict(chain_id="cors-cred-token-theft",
         b_checks=("credentialed",),
         a_tools=("cors_checker",), a_checks=(r"cors",),
         a_cwes=("CWE-942",),
         b_step="credentialed CORS + reflected origin -> attacker page "
                "reads the victim's session token",
         b_tool="payload_lab",
         b_probe="request-response",
         combined="high",
         uplift_note="credentialed reflective CORS = real cross-origin "
                     "data read"),
    dict(chain_id="crlf-cache-poison",
         b_checks=("poison",),
         a_tools=("crlf_inject", "host_header_poison"),
         a_checks=(r"crlf|host-header",), a_cwes=("CWE-93", "CWE-444"),
         b_step="injected header consumed by the cache -> web cache "
                "poisoning for all visitors",
         b_tool="exploit_playbooks (CachePoisonPlaybook)",
         b_probe="differential",
         combined="high",
         uplift_note="single-request injection becomes a wide "
                     "cache-scope rampage"),
]

SEVERITY_LADDER = ("info", "low", "medium", "high", "critical")


def _load_findings(path: Path) -> "list[dict]":
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict):
        if "findings" not in data:
            raise ValueError("object without a 'findings' key — "
                             "unrecognised shape (fail-closed)")
        data = data["findings"]
    if not isinstance(data, list):
        raise ValueError("findings.json is not an array / 'findings' is not an "
                         "array")
    return [f for f in data if isinstance(f, dict)]


def _classify(f: dict) -> "tuple[str, str] | None":
    """Return (chain_id, role) — role 'b' (B-side evidence; specific
    patterns checked first) or 'a' (chain anchor), or None. One
    finding = one role."""
    tool = (f.get("tool") or "").lower()
    check = (f.get("check") or f.get("title") or "").lower()
    cwe = (f.get("cwe") or "").upper()
    for row in CHAINS:
        if any(re_search(p, check) for p in row.get("b_checks", ())):
            return row["chain_id"], "b"
    for row in CHAINS:
        if any(re_search(p, check) for p in row["a_checks"]):
            return row["chain_id"], "a"
    for row in CHAINS:
        if cwe and cwe in row["a_cwes"]:
            return row["chain_id"], "a"
    for row in CHAINS:
        if any(t and tool.startswith(t.lower()) for t in row["a_tools"]):
            return row["chain_id"], "a"
    return None


def re_search(pattern: str, text: str) -> bool:
    import re as _re
    return _re.search(pattern, text) is not None


def _combined(a_sev: str, declared: str, b_present: bool) -> str:
    """Combined severity = max(A severity, table value) when B is present;
    when B is not present yet, return the table declaration as the target."""
    if b_present:
        return declared if SEV_ORDER[declared] >= SEV_ORDER[a_sev] \
            else a_sev
    return declared


def plan(findings: "list[dict]", tools_dir: "Path | None") -> dict:
    by_chain: "dict[str, list[dict]]" = {}
    b_evidence: "dict[str, list[dict]]" = {}
    unmapped: "list[str]" = []
    for f in findings:
        cls = _classify(f)
        if cls is None:
            unmapped.append(f"{f.get('tool', '?')}:{f.get('check', '?')}")
            continue
        cid, role = cls
        (by_chain if role == "a" else b_evidence).setdefault(
            cid, []).append(f)

    present_tools = set()
    if tools_dir is not None and tools_dir.is_dir():
        present_tools = {p.stem for p in tools_dir.glob("*.py")}

    chains_out: "list[dict]" = []
    for row in CHAINS:
        a_hits = by_chain.get(row["chain_id"], [])
        if not a_hits:
            continue
        # is the B-side finding already in the input (B tool match)
        b_present = bool(b_evidence.get(row["chain_id"]))
        b_tool_stem = row["b_tool"].split(" (")[0].strip()
        tool_missing = (tools_dir is not None
                        and b_tool_stem not in present_tools)
        worst = max((f.get("severity") or "info") for f in a_hits)
        worst = worst if worst in SEV_ORDER else "info"
        chains_out.append({
            "chain_id": row["chain_id"],
            "state": "ready-to-combine" if b_present else "candidate",
            "a_findings": [
                {"tool": f.get("tool"), "check": f.get("check"),
                 "severity": f.get("severity"),
                 "title": (f.get("title") or "")[:120]}
                for f in a_hits[:10]
            ],
            "next_step": row["b_step"],
            "evidence_via": row["b_tool"],
            "probe_kind": row["b_probe"],
            "combined_severity": _combined(worst, row["combined"],
                                           b_present),
            "uplift_note": row["uplift_note"],
            "notes": (["evidence-carrying tool not found in "
                       "--tools-dir — verify first before "
                       "recommending"] if tool_missing else []),
        })

    order = {"ready-to-combine": 0, "candidate": 1}
    chains_out.sort(key=lambda c: (order[c["state"]],
                                   -SEV_ORDER.get(c["combined_severity"], 0),
                                   c["chain_id"]))
    return {
        "chains": chains_out,
        "unmapped": unmapped[:50],
        "b_evidence_total": sum(len(v) for v in b_evidence.values()),
        "stats": {
            "findings_in": len(findings),
            "classified": sum(len(v) for v in by_chain.values()),
            "unmapped": len(unmapped),
            "ready": sum(1 for c in chains_out
                         if c["state"] == "ready-to-combine"),
            "candidates": sum(1 for c in chains_out
                              if c["state"] == "candidate"),
        },
    }


def _safe_console() -> None:
    """Never crash on a narrow console (Windows cp1252): unencodable
    characters are escaped instead of raising UnicodeEncodeError."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(errors="backslashreplace")
        except (AttributeError, ValueError):
            pass


def main(argv: "list[str] | None" = None) -> int:
    _safe_console()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--findings", type=Path, required=True,
                    help="findings.json (array / {findings: [...]})")
    ap.add_argument("--tools-dir", type=Path, default=None,
                    help="optional: verify step-B tool coverage")
    ap.add_argument("--out", type=Path)
    args = ap.parse_args(argv)

    if not args.findings.exists():
        print(json.dumps({"schema": SCHEMA,
                          "error": f"file not found: {args.findings}"}),
              file=sys.stderr)
        return 2
    try:
        findings = _load_findings(args.findings)
    except (ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"schema": SCHEMA,
                          "error": f"findings cannot be parsed: {exc}"}),
              file=sys.stderr)
        return 2

    result = plan(findings, args.tools_dir)
    notes = [
        "a plan, not execution: real probes = the gated proof-tier path "
        "(exploit_*) on targets labelled exploit_allowed",
        "combined severity = an audited table declaration, not a new "
        "verdict; verifying each step is still required (verdict ladder)",
        "unknown classes are reported in unmapped — never "
        "silently dropped",
    ]
    if args.tools_dir is None:
        notes.append("--tools-dir not given: step-B tool coverage "
                     "not verified (table only)")
    report = {
        "schema": SCHEMA,
        "summary": result["stats"],
        "chains": result["chains"],
        "unmapped": result["unmapped"],
        "notes": notes,
    }
    text = json.dumps(report, ensure_ascii=False, indent=2)
    if args.out:
        args.out.write_text(text + "\n", encoding="utf-8")
    else:
        print(text)
    hit = result["stats"]["ready"] + result["stats"]["candidates"] > 0
    return 1 if hit else 0


if __name__ == "__main__":
    raise SystemExit(main())
