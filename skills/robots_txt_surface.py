"""[SAFETY: bounded-requests] robots-txt-surface: robots.txt disclosure
surface, MAX 2 GETs: 1 GET of the resource + 1 GET canary differential ONLY
when the resource answers 200 (anti-FP control, pattern F75).

Canary = a deliberately missing path (`.cx-canary-robots-7f3a.txt`) on the same
origin:
  - canary 200 with an IDENTICAL body = a PROVEN wildcard-200 host:
    * an HTML resource (suspicion) -> still cannot be judged, now with
      deterministic evidence (honest fail-closed);
    * a non-HTML resource ("exposes resource") -> the lead is REJECTED L-x
      (status false-positive: a 200 does not mean the resource exists).
  - canary 4xx = a SPECIFIC resource response (not a wildcard) -> the lead
    is kept/strengthened;
  - canary failed/different content = no conclusion (old behaviour).
Fail-closed: 4xx resource = "No resource" (CLEAR), 5xx/failure = cannot
be judged (no claim).
"""
from __future__ import annotations
import argparse, json, sys, urllib.error, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from findings import make_finding, write_findings
from ua import user_agent  # noqa: E402
UA=user_agent()
CANARY_PATH = "/.cx-canary-robots-7f3a.txt"

def fetch(url, timeout=20):
    try:
        req=urllib.request.Request(url, headers={"User-Agent":UA})
        with urllib.request.urlopen(req, timeout=timeout) as r:
            body=r.read(8192).decode(errors="replace")
            return {"status":r.status, "headers":{k.lower():v for k,v in r.headers.items()}, "body":body}
    except urllib.error.HTTPError as e:
        # 4xx = an explicit server answer (the resource does not exist): keep
        # the real status so it takes the "No resource" (CLEAR) path, NOT
        # "fetch failed" (a bug caught by the 2026-10-30 benchmark: a robots
        # 404 used to be reported as "Fetch failed" verdict 1 = noise). 5xx =
        # server error: still fail-closed (status None, cannot be judged).
        try:
            body=e.read(8192).decode(errors="replace")
        except Exception:
            body=""
        hdrs={k.lower():v for k,v in (getattr(e, "headers", None) or {}).items()}
        return ({"status":e.code, "headers":hdrs, "body":body}
                if 400 <= e.code < 500
                else {"status":None, "headers":{},
                      "body":f"__error__ HTTPError: {e.code}"})
    except Exception as e:
        return {"status":None, "headers":{}, "body":f"__error__ {type(e).__name__}: {e}"}

def fetch_canary(target, timeout=20):
    """1 GET of a deliberately missing path on the same origin (control)."""
    from urllib.parse import urlparse
    p = urlparse(target)
    base = f"{p.scheme or 'https'}://{p.netloc}"
    return fetch(base + CANARY_PATH, timeout=timeout)

def _canary_outcome(result):
    """Deterministic differential classification of canary vs resource.
    Return (outcome, note): none|wildcard-proven|specific-404|
    inconclusive|error."""
    c = result.get("canary")
    if not c:
        return "none", ""
    res_body = str(result.get("body", "") or "")
    cst = c.get("status")
    if cst is None:
        return "error", " canary failed at the network level: no conclusion."
    if 200 <= cst < 300:
        if str(c.get("body", "") or "") == res_body:
            return ("wildcard-proven",
                    f" Canary differential: GET {CANARY_PATH} -> 200 with an "
                    "IDENTICAL body: wildcard-200 host PROVEN "
                    "(a 200 response does not prove the resource exists).")
        return ("inconclusive",
                f" Canary differential: GET {CANARY_PATH} -> 200 with different "
                "content: inconclusive.")
    if 400 <= cst < 500:
        return ("specific-404",
                f" Canary differential: GET {CANARY_PATH} -> {cst} (path "
                "deliberately missing): a SPECIFIC resource response, not a "
                "wildcard.")
    return ("inconclusive",
            f" Canary differential: GET {CANARY_PATH} -> {cst}: "
            "inconclusive.")

def audit(target, result):
    rows=[]
    st=result.get("status")
    ct=str((result.get("headers") or {}).get("content-type", ""))
    body=str(result.get("body", "") or "")
    outcome, note = _canary_outcome(result)
    canary_meta = {"outcome": outcome,
                   "path": CANARY_PATH if result.get("canary") else None}
    if st==200 and ("text/html" in ct.lower()
                    or body.lstrip()[:15].lower().startswith("<!doctype html")):
        # zero-FP (soft-404 lesson from microsoft /sitemap.xml): a 200 can
        # be an HTML page from a redirect/error, not the resource.
        # [F75] the canary differential adds deterministic evidence:
        # a proven wildcard-200 = the honest reason it is not judged.
        rows.append(make_finding(tool="robots-txt-surface", title=f"{target} resource not determinable (soft-404 suspicion)", severity="info",
            description=f"GET 200 but HTML content (content-type: {ct or 'none'}): for this non-HTML resource that indicates an error/redirect page (soft-404). Not claimed (fail-closed); verify manually if needed.{note}",
            target_url=target, response=body[:300], evidence_kind="request-response", finding_class="posture", confidence=1.0, status="unconfirmed", verdict=1, extra={"category":"MISC","safety_class":"bounded-requests","canary": canary_meta}))
    elif st==200:
        if outcome == "wildcard-proven":
            # [F75] FP-ELIMINATED: a deliberately missing path answered an
            # identical body -> "200 = the resource exists" PROVEN wrong (the
            # L-x discipline, the F68b dependency reconciliation pattern).
            rows.append(make_finding(tool="robots-txt-surface", title=f"{target} exposes resource: REJECTED (wildcard-200 proven via canary)", severity="info",
                description=f"A non-HTML GET 200 was first recorded as a lead; the canary differential GET {CANARY_PATH} -> 200 with an IDENTICAL body: wildcard-200 host PROVEN, the 'resource exists' claim falls (false positive eliminated with stored evidence).",
                target_url=target,
                response=json.dumps({"resource_status": 200,
                                     "canary_path": CANARY_PATH,
                                     "canary_status": (result.get("canary") or {}).get("status"),
                                     "body_identical": True},
                                    separators=(",", ":"))[:300],
                evidence_kind="request-response", finding_class="posture", confidence=1.0, status="false-positive", verdict=-1, extra={"category":"FP-ELIMINATED","safety_class":"bounded-requests","canary": canary_meta}))
        else:
            rows.append(make_finding(tool="robots-txt-surface", title=f"{target} exposes resource: 1 GET observed", severity="low", description=f"GET 200: the resource exists (lead, SURFACE). Body preview: {result.get('body','')[:200]}{note or ' Canary not run.'}", cwe=None, target_url=target, response=result.get("body","")[:300], evidence_kind="request-response", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"bounded-requests","canary": canary_meta}))
    elif st is None:
        rows.append(make_finding(tool="robots-txt-surface", title=f"Fetch failed for {target} (robots-txt-surface)", severity="info", description=result.get("body","")[:300], target_url=target, evidence_kind="request-response", finding_class="posture", confidence=1.0, status="unconfirmed", verdict=1, extra={"category":"MISC","safety_class":"bounded-requests"}))
    else:
        rows.append(make_finding(tool="robots-txt-surface", title=f"No resource on {target} (robots-txt-surface): {st}", severity="info", description=f"GET {st}: not exposed (CLEAR).", target_url=target, response=f"status {st}", evidence_kind="request-response", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"bounded-requests"}))
    n_req = 1 + (1 if result.get("canary") else 0)
    return rows, {"target":target, "status":st, "canary": outcome,
                  "requests":n_req}

def main():
    ap=argparse.ArgumentParser(description="[SAFETY: bounded-requests] robots-txt-surface")
    ap.add_argument("--url", default=None, help="target URL")
    ap.add_argument("--domain", default=None, help="domain for well-known (becomes https://domain/.well-known/security.txt)")
    ap.add_argument("--target", default=None, help="alias --url")
    ap.add_argument("--no-canary", action="store_true",
                    help="turn off the canary differential (back to 1 GET)")
    ap.add_argument("--out", default="robots_txt_surface_findings.json")
    args=ap.parse_args()
    target=args.url or args.target or (f"https://{args.domain}/robots.txt" if args.domain else None)
    if not target:
        ap.error("--url/--target or --domain is required")
    from urllib.parse import urlparse
    p=urlparse(target)
    if not p.scheme:
        target="https://"+target
    result=fetch(target)
    if result.get("status") == 200 and not args.no_canary:
        result["canary"]=fetch_canary(target)
    rows,meta=audit(target, result)
    meta["safety_class"]="bounded-requests"
    write_findings(args.out, rows, meta)
    print(f"robots-txt-surface: {len(rows)} findings "
          f"(canary: {meta.get('canary')}) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
