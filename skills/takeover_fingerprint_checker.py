"""[SAFETY: bounded-requests] takeover-fingerprint-checker — response
fingerprint verification on a dangling CNAME (public concept in the
style of Subzy / can-i-take-over-xyz, small clean-room signatures).

Input: a domain PREVIOUSLY marked dangling by takeover-cname-hygiene
(hygiene only). This skill adds ONE verification step: GET the domain
(max 2 requests: https, then http if https fails) and look for the
response fingerprint of a service that is known to be UNMANAGED (the
edge provider refuses without an ownership claim).

Zero-FP: an L2 lead only when the fingerprint matches EXACTLY (a
provider-specific string) — generic 404 pages / WAF blocks do not
count. L2 = a takeover candidate that MUST be verified manually (this
skill never performs a registration/claim test).

Usage:
  python skills/takeover_fingerprint_checker.py --domain sub.example.com \
      --out f.json
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import not_assessed  # noqa: E402
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()
MAX_REQUESTS = 2

# clean-room signatures: failure strings specific to edge providers
# when an endpoint is unclaimed (public, widely known)
SIGNATURES = [
    ("github-pages", "There isn't a GitHub Pages site here."),
    ("s3-bucket", "NoSuchBucket"),
    ("azure-websites", "404 Web Site not found."),
    ("cloudfront", "Bad request. We can't connect to the server for this application"),
    ("fastly", "Fastly error: unknown domain:"),
    ("heroku", "No such app"),
    ("shopify", "Sorry, this shop is currently unavailable"),
    ("zendesk", "Help Center Closed"),
]


def probe(domain: str, timeout: float = 15.0) -> dict:
    """Max 2 requests (https first)."""
    out = {"requests": 0, "responses": []}
    for scheme in ("https", "http"):
        if out["requests"] >= MAX_REQUESTS:
            break
        url = f"{scheme}://{domain}/"
        req = urllib.request.Request(url, headers={"User-Agent": UA})
        out["requests"] += 1
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                body = r.read(64_000).decode("utf-8", "replace")
                out["responses"].append({"scheme": scheme,
                                         "status": r.status,
                                         "body_head": body[:2000]})
                break  # alive via https — enough
        except urllib.error.HTTPError as e:
            body = (e.read(16_000) or b"").decode("utf-8", "replace")
            out["responses"].append({"scheme": scheme, "status": e.code,
                                     "body_head": body[:2000]})
            break  # the server answered (4xx) — enough
        except Exception as exc:
            out["responses"].append({"scheme": scheme, "status": None,
                                     "error": f"{type(exc).__name__}"})
    return out


def audit(domain: str, probe_result: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    matched = None
    for resp in probe_result.get("responses", []):
        body = resp.get("body_head", "")
        for name, sig in SIGNATURES:
            if sig.lower() in body.lower():
                matched = (name, sig, resp)
                break
        if matched:
            break
    if matched:
        name, sig, resp = matched
        rows.append(make_finding(
            tool="takeover-fingerprint-checker",
            title=f"Unclaimed service fingerprint on {domain} ({name})",
            severity="high",
            description=f"Response {resp.get('scheme')} {resp.get('status')} "
                        f"carries fingerprint '{name}' (a failure string "
                        "specific to the edge provider for an UNCLAIMED "
                        "endpoint) — the domain CNAME points at a service "
                        "that someone else could claim. L2 takeover "
                        "candidate: manual verification is MANDATORY "
                        "(check the provider's claim rules) before "
                        "reporting; this skill does NOT claim or test "
                        "registration.",
            recommendation="Claim/remove the DNS entry or re-register the "
                           "service; enable the provider's ownership "
                           "verification (TXT/ASUID).",
            cwe="CWE-350",
            target_url=f"{resp.get('scheme')}://{domain}/",
            response=f"fingerprint '{name}': {sig} (status "
                     f"{resp.get('status')})",
            evidence_kind="request-response", finding_class="weakness",
            confidence=1.0, status="confirmed", verdict=2,
            extra={"category": "TAKEOVER", "safety_class":
                   "bounded-requests", "service": name,
                   "status": resp.get("status")}))
    elif not any(r.get("status") for r in probe_result.get("responses", [])):
        rows.append(not_assessed(
            "takeover-fingerprint-checker", f"Fetch failed on {domain}", domain,
            f"None of {probe_result.get('requests', 0)} requests was "
            "answered, so no fingerprint could be compared.",
            "bounded-requests"))
    else:
        rows.append(make_finding(
            tool="takeover-fingerprint-checker",
            title=f"No unclaimed fingerprint on {domain}", severity="info",
            description="No unclaimed-service fingerprint in "
                        f"{probe_result.get('requests', 0)} responses — "
                        "not a fingerprint-based takeover candidate "
                        "(CLEAR/inventory).",
            target_url=domain,
            response=json.dumps(probe_result.get("responses", []))[:300],
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "bounded-requests"}))
    return rows, {"domain": domain,
                  "requests": probe_result.get("requests", 0),
                  "matched": matched[0] if matched else None}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--domain", required=True)
    ap.add_argument("--out", default="takeover_fingerprint_findings.json")
    args = ap.parse_args()
    result = probe(args.domain)
    rows, meta = audit(args.domain, result)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "bounded-requests"})
    print(f"takeover-fingerprint-checker: {len(rows)} findings "
          f"(matched={meta.get('matched', '-')}) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
