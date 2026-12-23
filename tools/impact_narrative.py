"""[F17] Impact narrative builder — the cure for "impact not clear" rejections.

A field triage lesson: an SSRF XML-RPC pingback + multicall
amplification report was REJECTED because "demonstrated impact is not clear".
The program demanded: "a clear, high-impact exploitation scenario".

This module builds an IMPACT NARRATIVE per finding class with a CHECKLIST of
EVIDENCE THAT MUST BE MEASURED — reports without a completed checklist are flagged
not-ready-to-send. Not inflation: what is asked for is measured evidence,
not bombastic words.

Usage:
  python tools/impact_narrative.py --class ssrf-amplification \
      --target event.example.id --out narrative.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
sys.path.insert(0, str(Path(__file__).resolve().parent))
from findings import make_finding, write_findings  # noqa: E402
import triage_advisor  # noqa: E402  (F24 learning loop)

# Measured evidence checklist per class (from real triage criteria)
REQUIREMENTS = {
    "ssrf-amplification": {
        "title": "SSRF via XML-RPC pingback / system.multicall",
        "required_evidence": [
            "Evidence that the pingback reaches an INTERNAL HOST (private IP/localhost) "
            "— a captured response or a received callback",
            "A MEASURED amplification factor: 1 request -> N outbound "
            "(measure: 1 system.multicall with k pingbacks = k requests "
            "leaving the target server; report the ratio)",
            "A concrete impact scenario: an internal 10.0.0.0/8 scan via "
            "pingback, SSRF to cloud metadata (169.254.169.254) — "
            "Prove reachability, not theory",
            "Rates & limits: show that this report is NOT a DoS (total "
            "requests + window)",
        ],
        "acceptance_hint": "the program demands a 'clear, high-impact "
                           "exploitation scenario' — include at least 3 "
                           "of the 4 pieces of evidence above",
    },
    "debug-page-exposure": {
        "title": "Debug/verbose page in production",
        "required_evidence": [
            "Debug page markers (Whoops/Ignition/Traceback) + context",
            "Leaked info: absolute paths, versions, env vars, credentials "
            "(blur if sensitive)",
            "Repro: URL + trigger conditions (method/param/error)",
        ],
        "acceptance_hint": "this class was ACCEPTED in real triage (-> Fixing)",
    },
    "rate-limit-missing": {
        "title": "Login without rate limiting / lockout",
        "required_evidence": [
            "Number of attempts (N) + responses (no 429/lockout/captcha)",
            "Timing per attempt (no backoff)",
            "Impact scenario: credential stuffing of N accounts/second",
        ],
        "acceptance_hint": "this class was ACCEPTED in real triage (-> Fixing)",
    },
    "email-posture": {
        "title": "SPF/DMARC posture",
        "required_evidence": [
            "Raw DNS queries (2 independent resolvers)",
            "DUPLICATE-RISK: this class has almost certainly been reported "
            "by others at large orgs — check the program's known list FIRST",
        ],
        "acceptance_hint": "2/5 similar reports were rejected by triage as duplicates in this class",
    },
    # --- new classes (companion skills exist in the registry) ---
    "open-redirect": {
        "title": "Open redirect on a navigation parameter",
        "required_evidence": [
            "A complete reproduction URL with the payload — its host is the TARGET "
            "(not a third-party link), a real redirect observed "
            "(Location header or JS) via an HTTP capture",
            "Evidence the validation is bypassed: a whitelist/regex that is climbed "
            "(//external-host, /\\external-host, double encoding) — one case is enough",
            "A concrete impact scenario: phishing using the target domain's "
            "reputation, or SSO/OAuth tokens in the query carried along",
            "Limits: plain redirects are often rated informative — check "
            "the program policy first; do not claim XSS when the evidence "
            "is only a redirect (zero-FP)",
        ],
        "acceptance_hint": "strengthen it with SSO/OAuth context or position it "
                           "as one link in a chain, not a standalone finding",
    },
    "subdomain-takeover": {
        "title": "Subdomain takeover via a dangling CNAME",
        "required_evidence": [
            "Raw CNAMEs from 2 independent resolvers pointing to a service "
            "that is NOT claimed (NXDOMAIN / the service's not-found page)",
            "A specific service fingerprint from the production response "
            "(the 'no page here' marker typical of that service) — "
            "not a guess from the record name",
            "Claimability evidence: the target side of that service can be claimed "
            "again through an account owned by the researcher — without touching anyone's "
            "pages or data",
            "Limits: ZERO changes to the target — read-only evidence; "
            "without a fingerprint = a LEAD, not a claim (fail-closed)",
        ],
        "acceptance_hint": "L3+ only when the fingerprint + claimability "
                           "are both proven; only one of them = report it as a lead",
    },
    "cors-misconfig": {
        "title": "Insecure CORS (origin reflected + credentials)",
        "required_evidence": [
            "A raw request/response pair: a researcher-controlled Origin "
            "+ an Access-Control-Allow-Origin that reflects "
            "that origin + Access-Control-Allow-Credentials: true",
            "The endpoint read cross-origin contains sensitive "
            "session/cookie-based data — not a public endpoint",
            "A cross-origin read PoC (fetch with credentials) from an "
            "external origin — a captured response, not a claim",
            "Limits: ACAO: * WITHOUT credentials is not a finding (zero-FP) — "
            "do not report it",
        ],
        "acceptance_hint": "the key of this class: a reflective origin + credentials; "
                           "wildcards without credentials are rejected by triage",
    },
    "secret-leakage": {
        "title": "Secret exposed in client artefacts (JS/sourcemap/apk)",
        "required_evidence": [
            "The exact production artefact URL + location (line/regex) + "
            "a snippet of the secret (partially masked when published)",
            "Secret type validation: a real credential vs a placeholder "
            "vs public-by-design — non-destructively test whether it is active when "
            "the program policy allows it",
            "Repro: how to find it again from scratch (path/request)",
            "DUPLICATE-RISK: this class is reported a lot — check "
            "the program's known list FIRST",
        ],
        "acceptance_hint": "public-by-design (e.g. a public OAuth client ID) "
                           "is not a finding — do not report it",
    },
}


def build(finding_class: str, target: str) -> dict:
    req = REQUIREMENTS.get(finding_class)
    if not req:
        return {"ok": False,
                "error": f"class '{finding_class}' has no template yet — "
                         f"available classes: {sorted(REQUIREMENTS)}"}
    return {"ok": True, "finding_class": finding_class, "target": target,
            **req}


def main_with_args(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--class-name", dest="cls", required=True)
    ap.add_argument("--target", default="")
    ap.add_argument("--out", default="impact-narrative.json")
    ap.add_argument("--learning", action="append", default=None,
                    help="outcomes file for the learning loop (default: "
                         f"{triage_advisor.DEFAULT_LEARNING} when present)")
    ap.add_argument("--no-learning", action="store_true",
                    help="turn off the learning loop integration")
    args = ap.parse_args(argv)
    data = build(args.cls, args.target)
    if not data.get("ok"):
        print(data["error"], file=sys.stderr)
        return 2
    # F24 learning loop: classes historically rejected for impact/duplicates
    # get warnings + an automatic acceptance_hint from real outcomes.
    if not args.no_learning:
        if args.learning:
            paths = [Path(p) for p in args.learning]
        else:
            default = triage_advisor.DEFAULT_LEARNING
            paths = [default] if default.exists() else []
        data = triage_advisor.enrich_narrative(data, paths)
    rows = [make_finding(
        tool="impact-narrative",
        title=f"Impact narrative — {data['title']} on {args.target}",
        severity="info",
        description="A measured evidence checklist so the report meets the "
                    "program's acceptance criteria (lesson: SSRF rejected because "
                    "the impact was unclear).",
        target_url=args.target or None,
        evidence_kind="file-manifest", finding_class="posture",
        confidence=1.0, status="confirmed", verdict=0,
        extra={"category": "REPORTING", "safety_class": "read-only",
               "required_evidence": data["required_evidence"],
               "acceptance_hint": data["acceptance_hint"],
               **({"learning": data["learning"]}
                  if data.get("learning") else {})})]
    write_findings(args.out, rows, {"finding_class": args.cls,
                                    "safety_class": "read-only"})
    print(json.dumps(data, indent=2, ensure_ascii=False))
    return 0


def main() -> int:
    return main_with_args(None)


if __name__ == "__main__":
    raise SystemExit(main())
