"""[SAFETY: read-only] http-method-allow-checker — HTTP Allow header posture — 0 request
Zero requests: only reads the sibling headers JSON evidence (.headers).
"""
from __future__ import annotations
import argparse, sys, re
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "core"))
from evidence import read_headers
from findings import make_finding, write_findings


def audit(url, headers):
    rows=[]
    low={k.lower():v for k,v in headers.items()}
    val=low.get("allow")
    sval=str(val).strip() if val else ""
    if sval:
        rows.append(make_finding(tool="http-method-allow-checker", title=f"Allow header present on {url}", severity="info", description=f"Allow header: {sval[:200]}", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"allow"}))
    else:
        rows.append(make_finding(tool="http-method-allow-checker", title=f"Allow header absent on {url}", severity="info", description="No Allow header: surface inventory (SURFACE), not a vulnerability.", target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"SURFACE","safety_class":"read-only","header":"allow"}))
    return rows, {"url":url, "requests":0, "checked":"allow"}


def main(url, headers):
    rows=[]
    low={k.lower():v for k,v in headers.items()}
    val=low.get("allow")
    has=bool(val and str(val).strip())
    if has:
        rows.append(make_finding(tool="http-method-allow-checker", title=f"Allow header present on {url}", severity="info", description=f"{check_desc}: {str(val)[:200]}", target_url=url, response=str(val)[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"allow"}))
    else:
        rows.append(make_finding(tool="http-method-allow-checker", title=f"Allow header absent on {url}", severity="low", description=f"Allow missing: not configured (lead).", recommendation="Set the Allow header", cwe=None, target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"allow"}))
    return rows, {"url":url, "requests":0, "checked":"allow"}

def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] http-method-allow-checker")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path HTML evidence (sibling .headers)")
    ap.add_argument("--headers-file", default=None)
    ap.add_argument("--out", default="http_method_allow_checker_findings.json")
    args=ap.parse_args()
    headers=read_headers("http-method-allow-checker", args.from_raw, args.headers_file)
    if headers is None:
        return 2
    rows,meta=audit(args.url, headers)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category") in ("CLEAR","AMAN"))
    print(f"http-method-allow-checker: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
