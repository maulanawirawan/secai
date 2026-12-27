"""[SAFETY: bounded-requests] header-reflection-matrix — test whether
the server trusts standard proxy headers (CWE-348/444-adjacent), a port
of the legacy header_reflection: ONE baseline GET + ONE GET per
candidate header (at most 4) carrying a unique canary value:
  X-Forwarded-For, X-Forwarded-Host, X-Original-URL, X-Rewrite-URL

Zero-FP: a lead only when the response changes MEANINGFULLY vs the
baseline AND the canary shows up in the response (body/headers) OR the
status changes — a double differential. A reference access path that
honors these headers is the classic door to an ACL/IP-allowlist bypass
-> L2 lead (manual verification, in scope).
"""
from __future__ import annotations

import argparse
import json
import secrets
import sys
import urllib.error
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings  # noqa: E402
from ua import user_agent  # noqa: E402

UA = user_agent()
HEADERS = ["X-Forwarded-For", "X-Forwarded-Host", "X-Original-URL",
           "X-Rewrite-URL"]


def _get(url: str, extra: dict | None, timeout: float = 15.0) -> dict:
    h = {"User-Agent": UA}
    h.update(extra or {})
    req = urllib.request.Request(url, headers=h)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body = r.read(32_000).decode("utf-8", "replace")
            return {"status": r.status, "len": len(body), "body": body,
                    "headers": {k.lower(): v for k, v in
                                r.headers.items()}}
    except urllib.error.HTTPError as e:
        try:
            body = (e.read(16_000) or b"").decode("utf-8", "replace")
        except Exception:
            body = ""
        return {"status": e.code, "len": len(body), "body": body,
                "headers": {}}
    except Exception as exc:
        return {"status": None, "len": 0, "error": str(exc)[:120],
                "body": "", "headers": {}}


def probe(url: str, canary: str, timeout: float = 15.0) -> dict:
    out = {"baseline": _get(url, None, timeout)}
    for h in HEADERS:
        out[h] = _get(url, {h: canary}, timeout)
    return out


def audit(url: str, results: dict, canary: str) \
        -> tuple[list[dict], dict]:
    rows: list[dict] = []
    base = results.get("baseline", {})
    if base.get("status") is None:
        rows.append(make_finding(
            tool="header-reflection-matrix",
            title=f"Fetch failed on {url}", severity="info",
            description=str(base.get("error"))[:300],
            target_url=url, evidence_kind="request-response",
            finding_class="posture", status="unconfirmed", verdict=1,
            extra={"category": "MISC",
                   "safety_class": "bounded-requests"}))
        return rows, {"url": url, "error": True, "requests": len(results)}
    honored = []
    for h in HEADERS:
        res = results.get(h, {})
        if res.get("status") is None:
            continue
        changed_status = res.get("status") != base.get("status")
        canary_in = canary in res.get("body", "") or \
            any(canary in str(v) for v in res.get("headers", {}).values())
        if (changed_status or canary_in) and res.get("len") != \
                base.get("len"):
            honored.append(h)
            rows.append(make_finding(
                tool="header-reflection-matrix",
                title=f"Proxy header honored on {url}: {h}",
                severity="medium",
                description=f"Response CHANGED when header {h}: "
                            f"{canary} was sent (canary visible/"
                            f"status changed: {base.get('status')} -> "
                            f"{res.get('status')}) — the server trusts a "
                            "proxy header without validating it; this "
                            "combination is the classic door to an "
                            "IP-allowlist/ACL bypass or cache-key "
                            "manipulation (L2 lead, manual verification "
                            "in scope).",
                recommendation="Strip/override proxy headers at the edge; "
                               "never trust X-Forwarded-* straight from "
                               "the client.",
                cwe="CWE-348",
                target_url=url,
                response=f"{h}: {canary[:24]}... -> status "
                         f"{res.get('status')}",
                evidence_kind="request-response",
                finding_class="weakness", confidence=1.0,
                status="confirmed", verdict=2,
                extra={"category": "ACCESS-CONTROL",
                       "safety_class": "bounded-requests",
                       "header": h}))
    rows.append(make_finding(
        tool="header-reflection-matrix",
        title=f"Proxy header posture on {url}", severity="info",
        description=(f"{len(honored)} header(s) honored: {honored}"
                     if honored else
                     "No proxy header changed the response "
                     "(CLEAR/inventory)."),
        target_url=url,
        response=json.dumps({h: results[h].get("status")
                             for h in HEADERS if h in results})[:300],
        evidence_kind="request-response", finding_class="posture",
        confidence=1.0, status="confirmed",
        verdict=1 if honored else 0,
        extra={"category": "ACCESS-CONTROL" if honored else "CLEAR",
               "safety_class": "bounded-requests", "honored": honored,
               "requests": 1 + len(HEADERS)}))
    return rows, {"url": url, "requests": 1 + len(HEADERS),
                  "honored": honored, "canary": canary}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--url", required=True)
    ap.add_argument("--out", default="header_reflection_findings.json")
    args = ap.parse_args()
    canary = "hdr-" + secrets.token_hex(8)
    results = probe(args.url, canary)
    rows, meta = audit(args.url, results, canary)
    write_findings(args.out, rows, {**meta,
                                    "safety_class": "bounded-requests"})
    print(f"header-reflection-matrix: {len(rows)} findings "
          f"({len(meta.get('honored', []))} honored) -> {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
