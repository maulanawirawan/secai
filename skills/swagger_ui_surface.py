"""[SAFETY: read-only] swagger-ui-surface — Swagger UI surface — 0 request
Zero requests: only reads stored HTML evidence.
"""
from __future__ import annotations
import argparse, json, sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import read_page
from findings import make_finding, write_findings

PAT=re.compile(r"""swagger-ui|swagger\.json|openapi""", re.I|re.S)

def audit(url, html):
    rows=[]
    m=PAT.findall(html) if html else []
    if m:
        sample=str(m[:3])[:300]
        rows.append(make_finding(tool="swagger-ui-surface", title=f"Swagger UI surface found on {url}", severity="low", description=f"Swagger UI surface — 0 request: {sample} — (lead, 0 request).", recommendation="Review the configuration.", cwe=None, target_url=url, response=sample, evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only"}))
    else:
        rows.append(make_finding(tool="swagger-ui-surface", title=f"No Swagger UI surface on {url}", severity="info", description=f"No Swagger UI surface in the HTML evidence: CLEAR observation (0 request).", target_url=url, response=f"len={len(html) if html else 0}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only"}))
    return rows, {"url":url, "requests":0, "matched":bool(m)}

def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] swagger-ui-surface")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path HTML evidence (0 request)")
    ap.add_argument("--out", default="swagger_ui_surface_findings.json")
    args=ap.parse_args()
    html=read_page("swagger-ui-surface", args.from_raw)
    if html is None:
        return 2
    rows,meta=audit(args.url, html)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category") in ("CLEAR","AMAN"))
    print(f"swagger-ui-surface: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
