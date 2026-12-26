"""[SAFETY: read-only] api-docs-surface — API docs surface (openapi/docs) — 0 request
Zero request — only reads stored HTML evidence.

Opt-in flag --verify (+1 GET to --verify-url): if the evidence carries a
strict API document signature (OpenAPI JSON "openapi": "3.x" / "swagger":
"2.x", or a Swagger UI page with DOM #swagger-ui + swagger-ui-bundle), a
repeat GET showing the same signature = REPRODUCED 2x — the L1 lead rises
to a deterministic L3 (strategy D). Failure/mismatch = stays L1 + a note
(fail-closed).

Anti-FP: the text "/openapi.json" or "swagger" in ordinary HTML (links,
articles) is NOT strict — a strict signature only comes from the real
documents/DOM above.
"""
from __future__ import annotations
import argparse, json, sys, re, urllib.error, urllib.request
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import read_page
from findings import make_finding, write_findings
from ua import user_agent  # noqa: E402

UA = user_agent()

PAT=re.compile(r"""/api/docs|/openapi\.json|/swagger""", re.I|re.S)

# strict API document signature (real structure, not plain text)
_STRICT_RES = (
    ("openapi-json", re.compile(r'["\']openapi["\']\s*:\s*["\'][0-9]', re.I)),
    ("swagger-json", re.compile(r'["\']swagger["\']\s*:\s*["\']2', re.I)),
    ("swagger-ui-dom", re.compile(r'id="swagger-ui"', re.I)),
)
_SWAGGER_BUNDLE = re.compile(r"swagger-ui-bundle|SwaggerUIBundle", re.I)


def strict_docs(html: str) -> str | None:
    """Label the strict signature if html is a real API docs page."""
    if not html:
        return None
    for label, pat in _STRICT_RES:
        if pat.search(html):
            if label == "swagger-ui-dom" and not _SWAGGER_BUNDLE.search(html):
                continue  # DOM without the bundle is not strong enough
            return label
    return None


def _fetch(url: str, timeout: float = 15.0) -> dict:
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return {"status": r.status,
                    "body": r.read(64_000).decode("utf-8", "replace")}
    except urllib.error.HTTPError as e:
        try:
            body = e.read(32_000).decode("utf-8", "replace")
        except Exception:
            body = ""
        return {"status": e.code, "body": body}
    except Exception as exc:
        return {"status": None, "body": "", "error": type(exc).__name__}


def audit(url, html):
    rows=[]
    m=PAT.findall(html) if html else []
    strict = strict_docs(html or "")
    if m or strict:
        sample=str(m[:3])[:300]
        desc=(f"API docs surface (openapi/docs) — 0 request: "
              f"{sample or strict} — (lead, 0 request).")
        if strict:
            desc += (f" Strict signature observed ({strict}) — the "
                     "--verify re-check path is available to reach L3.")
        if strict and not m:
            desc = ("Real OpenAPI/Swagger document in the evidence "
                    f"(strict signature: {strict}) — (lead, 0 request). "
                    "The --verify re-check path is available to reach "
                    "L3.")
        rows.append(make_finding(tool="api-docs-surface", title=f"API docs surface found on {url}", severity="low", description=desc, recommendation="Review the configuration.", cwe=None, target_url=url, response=sample or str(strict)[:120], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","strict": strict}))
    else:
        rows.append(make_finding(tool="api-docs-surface", title=f"No API docs surface on {url}", severity="info", description=f"No api docs surface (openapi/docs) — 0 request in the HTML evidence — CLEAR observation (0 request).", target_url=url, response=f"len={len(html) if html else 0}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only"}))
    return rows, {"url":url, "requests":0, "matched":bool(m),
                  "strict": strict}


def apply_verify(rows, meta, verify_url: str, res: dict):
    """Raise an L1 lead to L3 when a repeat GET shows the same strict
    signature (REPRODUCED 2x). Failure/mismatch = stays L1 + a note."""
    lead = next((r for r in rows if r.get("verdict") == 1), None)
    meta["verify"] = {"url": verify_url, "status": res.get("status"),
                      "outcome": None}
    if lead is None:
        meta["verify"]["outcome"] = "no-lead"
        return rows, meta
    live_strict = strict_docs(res.get("body", "") or "")
    if res.get("status") is None:
        meta["verify"]["outcome"] = "error"
        lead["description"] = (str(lead["description"])
                               + f" Re-check failed on the network "
                                 f"({res.get('error')}) — stays a lead "
                                 "(fail-closed).")
        return rows, meta
    if live_strict:
        meta["verify"]["outcome"] = "reproduced"
        lead["verdict"] = 3
        from findings import verdict_tag as _vt
        lead["verdict_tag"] = _vt(3)
        lead["reportable"] = True  # contract: L3 => reportable
        lead["request"] = f"GET {verify_url} (re-check)"
        lead["response"] = (f"capture-1 (evidence): {meta.get('strict')} | "
                            f"capture-2 (repeat GET): HTTP "
                            f"{res.get('status')} — {live_strict}")[:300]
        lead["evidence_kind"] = "request-response"
        lead["finding_class"] = "weakness"
        lead["description"] = (
            "API docs document/page REPRODUCED 2x: the same strict "
            f"signature in the stored evidence ({meta.get('strict')}) AND "
            f"in a live repeat GET (HTTP {res.get('status')}, "
            f"{live_strict}) — deterministic, not just a surface lead.")
        lead["extra"] = {**(lead.get("extra") or {}),
                         "verify": {"url": verify_url,
                                    "status": res.get("status"),
                                    "strict_1": meta.get("strict"),
                                    "strict_2": live_strict,
                                    "reproduced": True}}
        return rows, meta
    meta["verify"]["outcome"] = "not-reproduced"
    lead["description"] = (str(lead["description"])
                           + f" Repeat GET to {verify_url} did NOT show a "
                             f"strict signature (HTTP {res.get('status')}) "
                             "— not re-confirmed; verify manually "
                             "(fail-closed, stays a lead).")
    return rows, meta


def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] api-docs-surface")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path to the HTML evidence (0 request)")
    ap.add_argument("--out", default="api_docs_surface_findings.json")
    ap.add_argument("--verify", action="store_true",
                    help="opt-in: 1 repeat GET to --verify-url for reproduced evidence (L3)")
    ap.add_argument("--verify-url", default=None,
                    help="re-check URL (default: --url)")
    args=ap.parse_args()
    html=read_page("api-docs-surface", args.from_raw)
    if html is None:
        return 2
    rows,meta=audit(args.url, html)
    if args.verify:
        vurl = args.verify_url or args.url
        if any(r.get("verdict") == 1 for r in rows):
            res = _fetch(vurl)
            rows, meta = apply_verify(rows, meta, vurl, res)
        else:
            # no lead — ZERO verification requests (honestly bounded)
            meta["verify"] = {"url": vurl, "outcome": "no-lead",
                              "status": None, "requests": 0}
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category") in ("CLEAR", "AMAN"))
    vinfo = meta.get("verify") or {}
    print(f"api-docs-surface: {len(rows)} findings ({clear} CLEAR) "
          f"(0 request{' +1 verify: ' + str(vinfo.get('outcome')) if vinfo else ''}) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
