"""[SAFETY: read-only] waf-fingerprint — WAF fingerprint — 0 request
Zero request - only reads the sibling headers JSON evidence (.headers).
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
    val=low.get("x-sucuri-id")
    sval=str(val).strip() if val else ""
    if sval:
        rows.append(make_finding(tool="waf-fingerprint", title=f"WAF header present on {url}", severity="info", description=f"WAF header: {sval[:200]}", target_url=url, response=sval[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"x-sucuri-id"}))
    else:
        rows.append(make_finding(tool="waf-fingerprint", title=f"WAF header absent on {url}", severity="info", description="No WAF header — surface inventory (SURFACE), not a vulnerability.", target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"SURFACE","safety_class":"read-only","header":"x-sucuri-id"}))
    return rows, {"url":url, "requests":0, "checked":"x-sucuri-id"}


def main(url, headers):
    rows=[]
    low={k.lower():v for k,v in headers.items()}
    val=low.get("x-sucuri-id")
    has=bool(val and str(val).strip())
    if has:
        rows.append(make_finding(tool="waf-fingerprint", title=f"WAF header present on {url}", severity="info", description=f"{check_desc}: {str(val)[:200]}", target_url=url, response=str(val)[:300], evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=0, extra={"category":"CLEAR","safety_class":"read-only","header":"x-sucuri-id"}))
    else:
        rows.append(make_finding(tool="waf-fingerprint", title=f"No WAF header on {url}", severity="low", description=f"No WAF header — not configured yet (lead).", recommendation="WAF posture", cwe=None, target_url=url, response=f"headers present: {sorted(low.keys())}", evidence_kind="header", finding_class="posture", confidence=1.0, status="confirmed", verdict=1, extra={"category":"MISC","safety_class":"read-only","header":"x-sucuri-id"}))
    return rows, {"url":url, "requests":0, "checked":"x-sucuri-id"}

def main():
    ap=argparse.ArgumentParser(description="[SAFETY: read-only] waf-fingerprint")
    ap.add_argument("--url", required=True)
    ap.add_argument("--from-raw", required=True, help="path HTML evidence (sibling .headers)")
    ap.add_argument("--headers-file", default=None)
    ap.add_argument("--out", default="waf_fingerprint_findings.json")
    args=ap.parse_args()
    headers=read_headers("waf-fingerprint", args.from_raw, args.headers_file)
    if headers is None:
        return 2
    rows,meta=audit(args.url, headers)
    meta["safety_class"]="read-only"
    write_findings(args.out, rows, meta)
    clear=sum(1 for r in rows if r.get("category")=="CLEAR")
    print(f"waf-fingerprint: {len(rows)} findings ({clear} CLEAR) (0 request) -> {args.out}")
    return 0
if __name__=="__main__":
    raise SystemExit(main())
