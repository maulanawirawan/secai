"""[SAFETY: read-only] sri-checker — SRI integrity missing on external script/link (CWE-829) — 0 request
Zero requests — only reads stored HTML evidence.
"""
from __future__ import annotations
import argparse, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import other_host, read_page, tags
from findings import make_finding, write_findings
def audit(url, html):
    rows=[]
    scripts=[a for _, a in tags(html, "script") if other_host(url, a.get("src", ""))]
    # also link rel stylesheet cross-origin
    styles=[a for _, a in tags(html, "link") if "stylesheet" in a.get("rel", "").lower().split() and other_host(url, a.get("href", ""))]
    unsafe=[a.get("src") or a["href"] for a in scripts + styles if not a.get("integrity")]
    if unsafe:
        sample=str(unsafe[0])[:300]
        rows.append(make_finding(tool="sri-checker", title=f"SRI missing on external resource on {url}", severity="low", description=f"External script/link without integrity: {sample} (lead, CWE-829).", recommendation="Add integrity+SRI and crossorigin anonymous for cross-origin resources.", cwe="CWE-829", target_url=url, response=sample, evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","count":len(unsafe)}))
    else:
        rows.append(make_finding(tool="sri-checker", title=f"SRI posture OK on {url}", severity="info", description="No external script/link without SRI — CLEAR.", target_url=url, response=f"scripts {len(scripts)}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only"}))
    return rows, {"url":url, "requests":0, "unsafe":len(unsafe) if unsafe else 0}
def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] sri-checker")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True)
    ap.add_argument("--out", default="sri_findings.json")
    args=ap.parse_args()
    html=read_page("sri-checker", args.from_raw)
    if html is None:
        return 2
    rows,meta=audit(args.url, html)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category")=="CLEAR")
    print(f"sri-checker: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
