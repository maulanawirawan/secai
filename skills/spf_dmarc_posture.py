"""[SAFETY: read-only] spf-dmarc-posture — email anti-spoofing posture of
a domain via passive DNS TXT (configuration posture): two read queries
  - TXT apex      -> "v=spf1" record (who is allowed to send)
  - TXT _dmarc.*  -> "v=DMARC1" record (policy on spoofing)
Findings are FACTUAL, from the record contents (SPF missing / DMARC
missing / DMARC p=none = monitoring-only), verdict at most an L1 lead —
not a reportable claim. A DNS failure yields an unconfirmed row (no
claim).
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
import dns_light  # noqa: E402

_P_TAG = re.compile(r"\bp=([a-z]+)\b", re.IGNORECASE)


def probe(domain: str, resolver: str = dns_light.DEFAULT_RESOLVER,
          timeout: float = 5.0) -> dict:
    out: dict = {"txt": None, "dmarc_txt": None, "error": None}
    try:
        out["txt"] = dns_light.txt_lookup(resolver, domain, timeout)
        out["dmarc_txt"] = dns_light.txt_lookup(
            resolver, f"_dmarc.{domain}", timeout)
    except Exception as exc:  # pragma: no cover - dns_light already swallows
        out["error"] = f"{type(exc).__name__}"
    if out["txt"] is None or out["dmarc_txt"] is None:
        out["error"] = out["error"] or "dns-failed"
    return out


def _lead_row(domain: str, title: str, desc: str,
              rec: str) -> dict:
    return make_finding(
        tool="spf-dmarc-posture", title=title, severity="low",
        description=desc, recommendation=rec, cwe=None,
        target_url=f"dns:{domain}",
        evidence_kind="request-response", finding_class="weakness",
        confidence=1.0, status="confirmed", verdict=1,
        extra={"category": "EMAIL-POSTURE",
               "safety_class": "read-only", "domain": domain})


def audit(domain: str, result: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    if result.get("error"):
        rows.append(make_finding(
            tool="spf-dmarc-posture",
            title=f"SPF/DMARC posture on {domain} — cannot be assessed",
            severity="info",
            description=f"DNS query failed ({result['error']}) — email "
                        "posture not assessed (no claim, fail-closed).",
            target_url=f"dns:{domain}",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "read-only",
                   "error": result["error"]}))
        return rows, {"domain": domain, "error": True}

    txts = [s for s in (result.get("txt") or []) if isinstance(s, str)]
    dmarc_txts = [s for s in (result.get("dmarc_txt") or [])
                  if isinstance(s, str)]
    spf = next((s for s in txts if s.lower().startswith("v=spf1")), None)
    dmarc = next((s for s in dmarc_txts
                  if s.lower().startswith("v=dmarc1")), None)

    if spf is None:
        rows.append(_lead_row(domain,
            f"SPF absent on {domain}",
            "No 'v=spf1' record on the domain apex — receiving mail "
            "servers have no authoritative guidance on legitimate "
            "senders, which makes address spoofing easier (factual: apex "
            "TXT without an SPF record).",
            "Publish an SPF record listing the legitimate senders, ending "
            "in -all/~all."))
    if dmarc is None:
        rows.append(_lead_row(domain,
            f"DMARC absent on {domain}",
            "No 'v=DMARC1' record on _dmarc.<domain> — no declared "
            "policy for handling spoofing (factual: _dmarc TXT without a "
            "DMARC record).",
            "Publish a DMARC record (move to p=quarantine/p=reject after "
            "monitoring rua reports)."))
    elif dmarc is not None:
        m = _P_TAG.search(dmarc)
        if m and m.group(1).lower() == "none":
            rows.append(_lead_row(domain,
                f"DMARC p=none on {domain}",
                "A DMARC record exists but the policy is p=none "
                "(monitoring-only) — spoofing is neither rejected nor "
                "quarantined (factual, from the record contents).",
                "Raise it to p=quarantine, then p=reject after analysing "
                "the rua reports."))

    if not rows:
        rows.append(make_finding(
            tool="spf-dmarc-posture",
            title=f"SPF/DMARC posture on {domain}",
            severity="info",
            description="SPF present and DMARC present with a rejecting "
                        "policy (not p=none) — the basic anti-spoofing "
                        "posture is in place (CLEAR/inventory).",
            target_url=f"dns:{domain}",
            response=(f"spf={spf[:120]}\ndmarc={dmarc[:120]}"),
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="confirmed", verdict=0,
            extra={"category": "CLEAR", "safety_class": "read-only"}))
    return rows, {"domain": domain, "spf": bool(spf),
                  "dmarc": bool(dmarc), "requests": 2}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--domain", required=True)
    ap.add_argument("--out", default="spf_dmarc_findings.json")
    ap.add_argument("--resolver", default=dns_light.DEFAULT_RESOLVER)
    ap.add_argument("--timeout", type=float, default=5.0)
    args = ap.parse_args()
    result = probe(args.domain, args.resolver, args.timeout)
    rows, meta = audit(args.domain, result)
    write_findings(args.out, rows, {**meta, "safety_class": "read-only"})
    print(f"spf-dmarc-posture: {len(rows)} rows -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
