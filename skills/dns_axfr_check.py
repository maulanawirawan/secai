"""[SAFETY: bounded-requests] dns-axfr-check — an open zone transfer
(AXFR, RFC 5936) on a domain's nameservers (CWE-200): the whole DNS
zone can be read by anyone. Strictly bounded:
  - 1 NS query to a public resolver;
  - max 2 NS; per NS 1 A query + 1 TCP/53 connection for the AXFR;
  - ZERO attempts against hosts other than that domain's NS; ZERO
    recursion.
A valid transfer (answer bracketed by SOA..SOA, RCODE 0) = an L2 LEAD —
manual verification is REQUIRED (the zone may contain internal hosts).
Denied/refused/timeout = CLEAR or unconfirmed (no claim).
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402  (UA guard consistency across skills)
import dns_light  # noqa: E402

MAX_NS = 2


def probe(domain: str, resolver: str = dns_light.DEFAULT_RESOLVER,
          timeout: float = 5.0) -> dict:
    out: dict = {"ns": None, "ns_error": None, "axfr": {}, "a_error": {},
                 "requests": 1}
    ns = dns_light.ns_lookup(resolver, domain, timeout)
    if ns is None:
        out["ns_error"] = "NS-query-failed"
        return out
    out["ns"] = ns
    for host in ns[:MAX_NS]:
        ips = dns_light.a_lookup(resolver, host, timeout)
        out["requests"] += 1
        if not ips:
            out["a_error"][host] = "NS-resolution-failed"
            continue
        res = dns_light.axfr(ips[0], domain, timeout)
        out["requests"] += 1
        out["axfr"][host] = ({"rcode": res["rcode"],
                              "answers": res["answers"]} if res else None)
    return out


def _zone_valid(answers: list[dict]) -> bool:
    return (len(answers) >= 2
            and answers[0]["type"] == dns_light.QTYPE_SOA
            and answers[-1]["type"] == dns_light.QTYPE_SOA)


def audit(domain: str, result: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    leaked: list[str] = []

    if result.get("ns_error"):
        rows.append(make_finding(
            tool="dns-axfr-check",
            title=f"AXFR check on {domain} — not assessable",
            severity="info",
            description=f"NS query failed ({result['ns_error']}) — AXFR "
                        "was not attempted (no claim, fail-closed).",
            target_url=f"dns:{domain}",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "bounded-requests",
                   "error": result["ns_error"]}))
        return rows, {"domain": domain, "error": True, "leaked": [],
                      "ns_checked": 0}

    for host, res in (result.get("axfr") or {}).items():
        answers = (res or {}).get("answers") or []
        if res is not None and _zone_valid(answers):
            leaked.append(host)
            summary = ", ".join(
                f"{a['name']}({'SOA' if a['type'] == dns_light.QTYPE_SOA else a['type']})"
                for a in answers[:12])
            rows.append(make_finding(
                tool="dns-axfr-check",
                title=f"DNS zone transfer open on {host} ({domain})",
                severity="high",
                description=f"Nameserver '{host}' serves AXFR for zone "
                            f"'{domain}' without restriction — every "
                            f"zone record ({len(answers)} records) is "
                            f"readable: {summary}. A map of internal "
                            "hosts can become an attacker's starting "
                            "map. LEAD — the zone contents must be "
                            "verified manually before reporting.",
                recommendation="Restrict AXFR to explicit transferees "
                               "(secondary IP allowlist), deny the rest.",
                cwe="CWE-200",
                target_url=f"dns:{domain} @ {host}",
                response=summary[:300],
                evidence_kind="request-response",
                finding_class="weakness",
                confidence=1.0, status="confirmed", verdict=2,
                extra={"category": "DNS", "safety_class": "bounded-requests",
                       "ns": host, "records": len(answers)}))
        elif res is None:
            rows.append(make_finding(
                tool="dns-axfr-check",
                title=f"AXFR on {host} — connection/parse failed",
                severity="info",
                description="The TCP/53 connection or the response "
                            "parse failed — transfer status not "
                            "assessed (no claim).",
                target_url=f"dns:{host}",
                evidence_kind="request-response", finding_class="posture",
                confidence=1.0, status="unconfirmed", verdict=1,
                extra={"category": "MISC",
                       "safety_class": "bounded-requests"}))
        else:
            rows.append(make_finding(
                tool="dns-axfr-check",
                title=f"AXFR refused on {host} ({domain})",
                severity="info",
                description="The nameserver refused/emptied the "
                            "transfer (RCODE is not 0 or the answer is "
                            "not bracketed by SOA..SOA) — AXFR is "
                            "enforced (CLEAR).",
                target_url=f"dns:{domain} @ {host}",
                response=f"rcode={(res or {}).get('rcode')} "
                         f"records={len(answers)}",
                evidence_kind="request-response", finding_class="posture",
                confidence=1.0, status="confirmed", verdict=0,
                extra={"category": "CLEAR",
                       "safety_class": "bounded-requests"}))
    for host, err in (result.get("a_error") or {}).items():
        rows.append(make_finding(
            tool="dns-axfr-check",
            title=f"AXFR on {host} — NS resolution failed",
            severity="info",
            description=f"NS address '{host}' could not be resolved — "
                        "AXFR was not attempted (no claim).",
            target_url=f"dns:{host}",
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0, status="unconfirmed", verdict=1,
            extra={"category": "MISC", "safety_class": "bounded-requests",
                   "error": err}))
    return rows, {"domain": domain, "leaked": leaked,
                  "ns_checked": len(result.get("axfr") or {})}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--domain", required=True)
    ap.add_argument("--out", default="axfr_findings.json")
    ap.add_argument("--resolver", default=dns_light.DEFAULT_RESOLVER)
    ap.add_argument("--timeout", type=float, default=5.0)
    args = ap.parse_args()
    _ = user_agent()  # UA guard: the skill still goes through the ua
    # module even though it queries DNS
    result = probe(args.domain, args.resolver, args.timeout)
    rows, meta = audit(args.domain, result)
    write_findings(args.out, rows,
                   {**meta, "requests": result["requests"],
                    "safety_class": "bounded-requests"})
    print(f"dns-axfr-check: {len(rows)} rows "
          f"({len(meta.get('leaked', []))} open transfers) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
