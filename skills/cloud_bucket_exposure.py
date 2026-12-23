"""[SAFETY: bounded-requests] cloud-bucket-exposure — public cloud
buckets whose NAME is derived from the target domain (max 5 GETs:
4 probes + 1 re-verification ONLY when a listable bucket exists).
Strict zero-FP discipline:
  - bucket ownership is NOT VERIFIED from the name alone — an explicit
    manual-verification warning is ALWAYS attached (attribution =
    caveat);
  - only a ListBucketResult XML listing counts (table contents are NOT
    read — this is not data extraction);
  - [F75] a listable bucket confirmed again (re-GET, same XML
    signature) = the lead rises to **L2 REPRODUCED** — the public
    listing itself is proven repeatable; L3 is NOT granted because
    ownership attribution stays unverified (the bucket is a host
    separate from the target);
  - failed verification/different signature = stays L1 + an honest
    note;
  - network failure = unconfirmed (no claim).
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()
MAX_REQUESTS = 4
LISTING_SIGNATURE = "<ListBucketResult"


def bucket_candidates(domain: str) -> list[str]:
    d = domain.lower().strip()
    if d.startswith("www."):
        d = d[4:]
    base = d.rsplit(".", 2)[0] if d.count(".") >= 1 else d
    return list(dict.fromkeys([d.replace(".", "-"), d]))


def fetch_url(url: str, timeout: float = 15.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status,
                    "body": r.read(16_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        return {"status": e.code, "body": ""}
    except Exception as exc:
        return {"status": None, "error": type(exc).__name__, "body": ""}


def verify_listable(result: dict, timeout: float = 15.0) -> dict:
    """Re-GET the FIRST listable bucket — an identical XML signature
    means the public listing is REPRODUCED (deterministic evidence,
    stored)."""
    first = next((u for u, res in (result.get("results") or {}).items()
                  if res.get("status") == 200
                  and LISTING_SIGNATURE in res.get("body", "")), None)
    if first is None:
        return {}
    res2 = fetch_url(first, timeout=timeout)
    match = (res2.get("status") == 200
             and LISTING_SIGNATURE in res2.get("body", ""))
    return {"url": first, "status": res2.get("status"),
            "signature_match": match}


def bucket_candidates(domain: str) -> list[str]:
    d = domain.lower().strip()
    if d.startswith("www."):
        d = d[4:]
    base = d.rsplit(".", 2)[0] if d.count(".") >= 1 else d
    return list(dict.fromkeys([d.replace(".", "-"), d]))


def probe(domain: str, timeout: float = 15.0) -> dict:
    out: dict = {"results": {}}
    for bucket in bucket_candidates(domain)[:2]:
        for url in (f"https://{bucket}.s3.amazonaws.com/",
                    f"https://s3.amazonaws.com/{bucket}/"):
            if len(out["results"]) >= MAX_REQUESTS:
                break
            req = urllib.request.Request(url, headers={"User-Agent": UA})
            try:
                with urllib.request.urlopen(req, timeout=timeout) as r:
                    out["results"][url] = {"status": r.status,
                                           "body": r.read(16_000)
                                           .decode("utf-8", "replace")}
            except urllib.error.HTTPError as e:
                out["results"][url] = {"status": e.code, "body": ""}
            except Exception as exc:
                out["results"][url] = {"status": None,
                                       "error": type(exc).__name__,
                                       "body": ""}
    return out


def audit(domain: str, result: dict) -> tuple[list[dict], dict]:
    rows: list[dict] = []
    listable: list[str] = []
    errors = 0
    for url, res in (result.get("results") or {}).items():
        if res.get("status") is None:
            errors += 1
            continue
        # only the XML listing counts — bucket contents are NOT read
        if res.get("status") == 200 and "<ListBucketResult" in \
                res.get("body", ""):
            listable.append(url)
    if listable:
        verify = result.get("verify") or {}
        reproduced = bool(verify.get("signature_match"))
        if reproduced:
            verdict = 2
            verdict_desc = (
                " REPRODUCED: re-GET "
                f"{verify.get('url')} -> HTTP {verify.get('status')} with "
                "the same XML signature — the public listing is proven "
                "repeatable (L2; L3 is not granted because ownership "
                "attribution stays unverified).")
            req = (f"GET {verify.get('url')} (probe) + re-GET "
                   f"{verify.get('url')} (re-verification)")
            resp = (f"capture-1: 200 ListBucketResult | capture-2: HTTP "
                    f"{verify.get('status')} ListBucketResult"
                    )[:300]
        else:
            verdict = 1
            verdict_desc = (
                "" if not verify else
                f" Re-verification did NOT match (HTTP "
                f"{verify.get('status')}) — stays a lead, verify "
                "manually (fail-closed).")
            req = f"GET {listable[0]} (probe)"
            resp = "; ".join(listable)[:300]
        rows.append(make_finding(
            tool="cloud-bucket-exposure",
            title=f"Publicly listable cloud bucket for {domain}",
            severity="low",
            description=f"A bucket named after the target domain is "
                        f"open to public listing: {listable}. "
                        "zero-FP WARNING: bucket ownership is NOT "
                        "verified from the name alone — manual "
                        "verification (proof of ownership/content "
                        "belonging to the target) is required before any "
                        f"claim. This tool does NOT read bucket "
                        f"contents.{verdict_desc}",
            recommendation="Turn off public listing access "
                           "(least-privilege bucket policy) if the "
                           "bucket really belongs to the target.",
            cwe="CWE-732",
            target_url=f"https://{domain}",
            request=req, response=resp,
            evidence_kind="request-response", finding_class="weakness",
            confidence=1.0, status="confirmed", verdict=verdict,
            extra={"category": "EXPOSURE",
                   "safety_class": "bounded-requests",
                   "listable": listable,
                   "ownership_verified": False,
                   "verify": {k: verify.get(k) for k in
                              ("url", "status", "signature_match")}
                              if verify else None}))
    else:
        rows.append(make_finding(
            tool="cloud-bucket-exposure",
            title=f"Cloud bucket posture on {domain}",
            severity="info",
            description=("No bucket named after the domain is open to "
                         "listing (CLEAR/inventory)." if not errors
                         else f"{errors} checks failed on the network — "
                              "partly unassessable (no claim)."),
            target_url=f"https://{domain}",
            response=json.dumps({u: r.get("status") for u, r in
                                 (result.get("results") or {}).items()})[:300],
            evidence_kind="request-response", finding_class="posture",
            confidence=1.0,
            status="confirmed" if not errors else "unconfirmed",
            verdict=0 if not errors else 1,
            extra={"category": "CLEAR" if not errors else "MISC",
                   "safety_class": "bounded-requests", "errors": errors}))
    return rows, {"domain": domain, "listable": listable,
                  "verify": (result.get("verify") or {}).get("signature_match"),
                  "requests": len(result.get("results") or {})
                              + (1 if result.get("verify") else 0)}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--domain", required=True)
    ap.add_argument("--out", default="bucket_findings.json")
    args = ap.parse_args()
    result = probe(args.domain)
    # [F75] re-verify ONLY when a listable bucket exists (+1 GET, the
    # total stays within the bounded-requests class estimate)
    result["verify"] = verify_listable(result)
    rows, meta = audit(args.domain, result)
    write_findings(args.out, rows,
                   {**meta, "safety_class": "bounded-requests"})
    print(f"cloud-bucket-exposure: {len(meta.get('listable', []))} open "
          f"buckets (reproduced: {meta.get('verify')}) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
